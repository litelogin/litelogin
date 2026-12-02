package console

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/store"
)

// Identity provider pages: a pool's Identity providers tab lists them,
// with the callback URLs to register with a provider;
// /pools/{pool}/new-idp adds one (not under /idps/, where "new" would be
// a valid provider ID); /pools/{pool}/idps/{idp} is one provider's page.
// Secrets are write-only: the pages only say whether one is set, and a
// form shown again never carries one back.

// idpTypeNames are the provider types as the pages name them.
var idpTypeNames = map[string]string{
	store.IDPTypeOIDC:   "OpenID Connect",
	store.IDPTypeGitHub: "GitHub",
	store.IDPTypeApple:  "Sign in with Apple",
}

func idpTypeName(t string) string {
	if n, ok := idpTypeNames[t]; ok {
		return n
	}
	return t
}

// idpForm is an identity provider's settings as a form has them. Lists
// are space-separated.
type idpForm struct {
	ID, Type, Name, Issuer, ClientID string
	AppleTeamID, AppleKeyID          string
	Scopes, MFAAMR, MFAACR           string
	TrustEmailVerified, Enabled      bool
	Version                          int64
}

func formFromIDP(p *admin.IDP) idpForm {
	return idpForm{ID: p.ID, Type: p.Type, Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID,
		AppleTeamID: p.AppleTeamID, AppleKeyID: p.AppleKeyID,
		Scopes: strings.Join(p.Scopes, " "), MFAAMR: strings.Join(p.MFAAMR, " "), MFAACR: strings.Join(p.MFAACR, " "),
		TrustEmailVerified: p.TrustEmailVerified, Enabled: p.Status == store.IDPActive, Version: p.Version}
}

// readIDPForm reads the settings form. The type comes from the provider
// (or, for a new one, the form), and decides which fields apply.
func readIDPForm(r *http.Request, typ string) idpForm {
	f := idpForm{ID: strings.TrimSpace(r.PostFormValue("id")), Type: typ,
		Name: strings.TrimSpace(r.PostFormValue("name")), ClientID: strings.TrimSpace(r.PostFormValue("client_id")),
		Scopes:             strings.Join(strings.Fields(r.PostFormValue("scopes")), " "),
		MFAAMR:             strings.Join(strings.Fields(r.PostFormValue("mfa_amr")), " "),
		MFAACR:             strings.Join(strings.Fields(r.PostFormValue("mfa_acr")), " "),
		TrustEmailVerified: r.PostFormValue("trust_email_verified") != "", Enabled: r.PostFormValue("enabled") != "",
		Version: formVersion(r)}
	switch typ {
	case store.IDPTypeOIDC:
		f.Issuer = strings.TrimSpace(r.PostFormValue("issuer"))
	case store.IDPTypeApple:
		f.AppleTeamID = strings.TrimSpace(r.PostFormValue("apple_team_id"))
		f.AppleKeyID = strings.TrimSpace(r.PostFormValue("apple_key_id"))
	}
	return f
}

// input is the settings as the service takes them, without the ID and
// type, which only creating sets.
func (f idpForm) input() admin.IDPInput {
	fields := func(v string) *[]string {
		l := strings.Fields(v)
		if l == nil {
			l = []string{}
		}
		return &l
	}
	status := store.IDPDisabled
	if f.Enabled {
		status = store.IDPActive
	}
	in := admin.IDPInput{Name: &f.Name, ClientID: &f.ClientID, Scopes: fields(f.Scopes),
		MFAAMR: fields(f.MFAAMR), MFAACR: fields(f.MFAACR), TrustEmailVerified: &f.TrustEmailVerified, Status: &status}
	switch f.Type {
	case store.IDPTypeOIDC:
		in.Issuer = &f.Issuer
	case store.IDPTypeApple:
		in.AppleTeamID, in.AppleKeyID = &f.AppleTeamID, &f.AppleKeyID
	}
	return in
}

// readIDPSecret sets the secret the form sent, if any: a client secret,
// or for Apple the private key.
func readIDPSecret(r *http.Request, typ string, in *admin.IDPInput) bool {
	name := "client_secret"
	if typ == store.IDPTypeApple {
		name = "apple_private_key"
	}
	v := strings.TrimSpace(r.PostFormValue(name))
	if v == "" {
		return false
	}
	if typ == store.IDPTypeApple {
		in.ApplePrivateKey = &v
	} else {
		in.ClientSecret = &v
	}
	return true
}

// formVersion is the version a form was read at.
func formVersion(r *http.Request) int64 {
	v, _ := strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	return v
}

func idpChanges(sent, now idpForm) []fieldChange {
	yes := map[bool]string{true: "on", false: "off"}
	var out []fieldChange
	for _, f := range []struct{ label, a, b string }{
		{"Name", sent.Name, now.Name},
		{"Issuer", sent.Issuer, now.Issuer},
		{"Client ID", sent.ClientID, now.ClientID},
		{"Team ID", sent.AppleTeamID, now.AppleTeamID},
		{"Key ID", sent.AppleKeyID, now.AppleKeyID},
		{"Scopes", sent.Scopes, now.Scopes},
		{"Two-factor methods", sent.MFAAMR, now.MFAAMR},
		{"Two-factor levels", sent.MFAACR, now.MFAACR},
		{"Trust verified emails", yes[sent.TrustEmailVerified], yes[now.TrustEmailVerified]},
		{"Enabled", yes[sent.Enabled], yes[now.Enabled]},
	} {
		if f.a != f.b {
			now := f.b
			if now == "" {
				now = "(empty)"
			}
			out = append(out, fieldChange{Label: f.label, Now: now})
		}
	}
	return out
}

// idpView is an identity provider's page.
type idpView struct {
	*admin.IDP
	Pool *admin.Pool
	Org  *admin.Org
	Form idpForm
	// Changes is what another admin changed, if a save crossed theirs.
	Changes []fieldChange
	// Hosts are the pool's login hosts whose sign-in page shows the
	// provider. It can't be deleted while any do.
	Hosts   []string
	Confirm string
}

func (s *Server) loadIDP(ctx context.Context, p admin.Principal, poolID, id string) (*idpView, error) {
	pool, org, err := s.loadPool(ctx, p, poolID)
	if err != nil {
		return nil, err
	}
	idp, err := s.Service.GetIDP(ctx, p, poolID, id)
	if err != nil {
		return nil, err
	}
	hosts, err := s.Service.ListOrgHosts(ctx, p, org.ID)
	if err != nil {
		return nil, err
	}
	iv := &idpView{IDP: idp, Pool: pool, Org: org, Form: formFromIDP(idp)}
	for _, h := range hosts {
		if h.UserPoolID == pool.ID && slices.Contains(h.IDPs, id) {
			iv.Hosts = append(iv.Hosts, h.Host)
		}
	}
	return iv, nil
}

func (s *Server) renderIDP(w http.ResponseWriter, r *http.Request, v *viewer, status int, iv *idpView, d pageData) {
	d.Title, d.Org, d.IDPPage = iv.Name+" · "+iv.Pool.Name, iv.Org, iv
	s.render(w, r, v, status, "idp", d)
}

// idpPage shows an identity provider.
func (s *Server) idpPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	iv, err := s.loadIDP(r.Context(), v.principal(), r.PathValue("pool"), r.PathValue("idp"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	var d pageData
	// Notices are fixed text: a link can't make the page say anything
	// else.
	switch r.URL.Query().Get("done") {
	case "added":
		d.Notice = "The identity provider was added. To offer it at sign-in, turn it on in a login host's Sign-in options."
	case "saved":
		d.Notice = "Saved."
	case "secret":
		d.Notice = "The secret was replaced."
	}
	if r.URL.Query().Get("confirm") == "delete" && len(iv.Hosts) == 0 {
		iv.Confirm = "delete"
	}
	s.renderIDP(w, r, v, http.StatusOK, iv, d)
}

// idpMessage shows an identity provider's page again, with what's wrong.
func (s *Server) idpMessage(w http.ResponseWriter, r *http.Request, v *viewer, msg string, keep func(*idpView)) {
	iv, err := s.loadIDP(r.Context(), v.principal(), r.PathValue("pool"), r.PathValue("idp"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if keep != nil {
		keep(iv)
	}
	s.renderIDP(w, r, v, http.StatusUnprocessableEntity, iv, pageData{Error: msg})
}

// idpError is a service error as a page shows it, or "" for a failure
// on our side. Not being able to seal secrets (501) is the deployment's
// setup, so it's shown too.
func idpError(err error) string {
	ae := admin.AsError(err)
	switch {
	case ae.Status >= 500 && ae.Status != http.StatusNotImplemented:
		return ""
	case ae.Code == "version_mismatch":
		return "Another admin changed this identity provider since you opened the page, so nothing was changed. Check it and try again."
	}
	return sentence(ae.Message)
}

// saveIDP saves an identity provider's settings, with its version.
func (s *Server) saveIDP(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, poolID, id := r.Context(), v.principal(), r.PathValue("pool"), r.PathValue("idp")
	cur, err := s.Service.GetIDP(ctx, p, poolID, id)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	f := readIDPForm(r, cur.Type)
	f.ID = id
	if _, err := s.Service.UpdateIDP(ctx, p, poolID, id, f.Version, f.input()); err != nil {
		msg := idpError(err)
		if msg == "" {
			s.fail(w, r, v, err)
			return
		}
		s.idpMessage(w, r, v, msg, func(iv *idpView) {
			if f.Version != iv.Form.Version {
				// The form now carries the current version, so saving
				// again replaces their change on purpose.
				iv.Changes = idpChanges(f, iv.Form)
				f.Version = iv.Form.Version
			}
			iv.Form = f
		})
		return
	}
	seeOther(w, r, "/pools/"+poolID+"/idps/"+id+"?done=saved")
}

// replaceIDPSecret replaces the client secret, or Apple's private key.
func (s *Server) replaceIDPSecret(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, poolID, id := r.Context(), v.principal(), r.PathValue("pool"), r.PathValue("idp")
	cur, err := s.Service.GetIDP(ctx, p, poolID, id)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	var in admin.IDPInput
	if !readIDPSecret(r, cur.Type, &in) {
		msg := "Enter the new client secret."
		if cur.Type == store.IDPTypeApple {
			msg = "Paste the new private key."
		}
		s.idpMessage(w, r, v, msg, nil)
		return
	}
	if _, err := s.Service.UpdateIDP(ctx, p, poolID, id, formVersion(r), in); err != nil {
		msg := idpError(err)
		if msg == "" {
			s.fail(w, r, v, err)
			return
		}
		s.idpMessage(w, r, v, msg+" The secret wasn't kept: enter it again.", nil)
		return
	}
	seeOther(w, r, "/pools/"+poolID+"/idps/"+id+"?done=secret")
}

// deleteIDP deletes an identity provider once its ID is typed. Users who
// signed in with it keep their accounts, but can't sign in with it again.
func (s *Server) deleteIDP(w http.ResponseWriter, r *http.Request, v *viewer) {
	poolID, id := r.PathValue("pool"), r.PathValue("idp")
	if strings.TrimSpace(r.PostFormValue("confirm_idp")) != id {
		s.idpMessage(w, r, v, "Type the identity provider's ID exactly to delete it.", func(iv *idpView) {
			if len(iv.Hosts) == 0 {
				iv.Confirm = "delete"
			}
		})
		return
	}
	if err := s.Service.DeleteIDP(r.Context(), v.principal(), poolID, id); err != nil {
		msg := idpError(err)
		if msg == "" {
			s.fail(w, r, v, err)
			return
		}
		s.idpMessage(w, r, v, msg, nil)
		return
	}
	seeOther(w, r, "/pools/"+poolID+"/idps?deleted=idp")
}

// newIDP is the form to add an identity provider: first a type, then
// that type's settings.
type newIDP struct {
	Pool      *admin.Pool
	Types     []idpTypeChoice
	Form      idpForm
	Callbacks []string
}

type idpTypeChoice struct{ Type, Name, About string }

var idpTypeChoices = []idpTypeChoice{
	{store.IDPTypeOIDC, idpTypeNames[store.IDPTypeOIDC], "Google, Microsoft Entra ID, Okta, Auth0, or any other OpenID Connect provider."},
	{store.IDPTypeGitHub, idpTypeNames[store.IDPTypeGitHub], "A GitHub OAuth app."},
	{store.IDPTypeApple, idpTypeNames[store.IDPTypeApple], "A Services ID, with a Sign in with Apple key."},
}

// defaultScopes are filled into a new provider's form, as the service
// would default them.
var defaultScopes = map[string]string{
	store.IDPTypeOIDC:   "openid email",
	store.IDPTypeGitHub: "read:user user:email",
	store.IDPTypeApple:  "openid email",
}

func (s *Server) newIDPData(ctx context.Context, p admin.Principal, poolID string, f idpForm) (pageData, error) {
	pool, org, err := s.loadPool(ctx, p, poolID)
	if err != nil {
		return pageData{}, err
	}
	n := &newIDP{Pool: pool, Types: idpTypeChoices, Form: f}
	if _, ok := idpTypeNames[f.Type]; !ok {
		n.Form = idpForm{}
	}
	if n.Callbacks, err = s.Service.IDPCallbackURLs(ctx, p, poolID); err != nil {
		return pageData{}, err
	}
	return pageData{Title: "New identity provider · " + pool.Name, Org: org, NewIDP: n}, nil
}

// newIDPPage is the form to add an identity provider to a pool.
func (s *Server) newIDPPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	typ := r.URL.Query().Get("type")
	f := idpForm{Type: typ, Scopes: defaultScopes[typ], Enabled: true}
	d, err := s.newIDPData(r.Context(), v.principal(), r.PathValue("pool"), f)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	s.render(w, r, v, http.StatusOK, "idp_new", d)
}

// createIDP adds an identity provider. On an error the form is shown
// again, without the secret.
func (s *Server) createIDP(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, poolID := r.Context(), v.principal(), r.PathValue("pool")
	typ := r.PostFormValue("type")
	f := readIDPForm(r, typ)
	in := f.input()
	in.ID, in.Type = &f.ID, &typ
	secret := readIDPSecret(r, typ, &in)
	if !secret {
		// The service would say so too, after the other checks; this
		// says it first.
		msg := "Enter the client secret."
		if typ == store.IDPTypeApple {
			msg = "Paste the private key."
		}
		s.newIDPMessage(w, r, v, f, msg)
		return
	}
	if _, err := s.Service.CreateIDP(ctx, p, poolID, in); err != nil {
		msg := idpError(err)
		if msg == "" {
			s.fail(w, r, v, err)
			return
		}
		s.newIDPMessage(w, r, v, f, msg+" For safety, the secret wasn't kept: enter it again.")
		return
	}
	seeOther(w, r, "/pools/"+poolID+"/idps/"+url.PathEscape(f.ID)+"?done=added")
}

func (s *Server) newIDPMessage(w http.ResponseWriter, r *http.Request, v *viewer, f idpForm, msg string) {
	d, err := s.newIDPData(r.Context(), v.principal(), r.PathValue("pool"), f)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	d.Error = msg
	s.render(w, r, v, http.StatusUnprocessableEntity, "idp_new", d)
}
