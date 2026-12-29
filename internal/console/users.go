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

// User pages. An org's users are listed on its Users page, one pool at a
// time:
//
//	/orgs/{org}/users?pool={pool}&q={email prefix}
//
// Each user has tabs, every one a page of its own:
//
//	/users/{user}             Profile
//	/users/{user}/security    Security: password, two-factor, passkeys
//	/users/{user}/identities  Linked accounts
//	/users/{user}/sessions    Sessions
//	/users/{user}/danger      Danger zone

// orgUsersView is an org's Users page: one pool's users, optionally only
// those whose email starts with Query.
type orgUsersView struct {
	// Pool is the pool shown, or nil if the org has none. Pools are the
	// pools to choose from, when there's more than one.
	Pool     *admin.Pool
	Pools    []admin.Pool
	Query    string
	Users    []admin.User
	NextPage string
	// Admins: the org is the console's own, so its users are the
	// console's admins.
	Admins bool
}

// orgUsers lists an org's users. It shows the pool asked for, or else the
// org's first active pool: most orgs have just their default pool, and
// then there's nothing to choose.
func (s *Server) orgUsers(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, q := r.Context(), v.principal(), r.URL.Query()
	org, err := s.Service.GetOrg(ctx, p, r.PathValue("org"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pools, err := s.Service.ListPools(ctx, p, org.ID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	uv := &orgUsersView{Query: strings.TrimSpace(q.Get("q"))}
	if uv.Admins, err = s.isConsoleOrg(ctx, p, org.ID); err != nil {
		s.fail(w, r, v, err)
		return
	}
	if k := slices.IndexFunc(pools, func(x admin.Pool) bool { return x.ID == q.Get("pool") }); k >= 0 {
		uv.Pool = &pools[k]
	} else if k := slices.IndexFunc(pools, func(x admin.Pool) bool { return x.Status == store.PoolActive }); k >= 0 {
		uv.Pool = &pools[k]
	} else if len(pools) > 0 {
		uv.Pool = &pools[0]
	}
	if len(pools) > 1 {
		uv.Pools = pools
	}
	d := pageData{Title: "Users · " + org.Name, Org: org, UserList: uv}
	// The notice is fixed text: a link can't make the page say anything
	// else.
	if q.Get("deleted") == "user" {
		d.Notice = "The user was deleted."
	}
	if uv.Pool != nil {
		page, err := s.Service.ListUsers(ctx, p, uv.Pool.ID, admin.ListUsersOptions{
			ListOptions: admin.ListOptions{Cursor: q.Get("cursor")}, EmailPrefix: uv.Query,
		})
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		uv.Users = page.Items
		if page.NextCursor != "" {
			uv.NextPage = usersPath(org.ID, uv.Pool.ID, url.Values{"cursor": {page.NextCursor}, "q": {uv.Query}})
		}
	}
	s.render(w, r, v, http.StatusOK, "users", d)
}

// usersPath is an org's Users page showing a pool, with the query's
// non-empty values.
func usersPath(orgID, poolID string, q url.Values) string {
	out := url.Values{}
	for k, vs := range q {
		if len(vs) > 0 && vs[0] != "" {
			out.Set(k, vs[0])
		}
	}
	out.Set("pool", poolID)
	return "/orgs/" + url.PathEscape(orgID) + "/users?" + out.Encode()
}

// userTabs are a user's tabs, as clientTab is for applications.
var userTabs = []clientTab{
	{"", "Profile"}, {"security", "Security"}, {"identities", "Linked accounts"},
	{"sessions", "Sessions"}, {"danger", "Danger zone"},
}

func validUserTab(slug string) bool {
	return slices.ContainsFunc(userTabs, func(t clientTab) bool { return t.Slug == slug })
}

// userView is what the user pages show.
type userView struct {
	*admin.User
	Org  *admin.Org
	Pool *admin.Pool
	Tab  string
	Tabs []clientTab
	// Self: the user is the signed-in admin.
	Self bool
	// HasPassword: the user has a password (an invited user may not yet).
	HasPassword bool

	Passkeys   []admin.Passkey
	Identities []identityView
	Sessions   []sessionView

	// Confirm opens a confirmation dialog: mfa, passkey, unlink, revoke,
	// disable or delete. Target is the passkey or identity provider it's
	// about.
	Confirm, Target string
}

// identityView is a linked account, with its provider's name.
type identityView struct {
	admin.Identity
	Provider string
}

// sessionView is a session, with its application's name.
type sessionView struct {
	admin.Session
	App string
}

// loadUser reads what a user's tab shows.
func (s *Server) loadUser(ctx context.Context, v *viewer, id, tab string) (*userView, error) {
	p := v.principal()
	u, err := s.Service.GetUser(ctx, p, id)
	if err != nil {
		return nil, err
	}
	pool, err := s.Service.GetPool(ctx, p, u.PoolID)
	if err != nil {
		return nil, err
	}
	org, err := s.Service.GetOrg(ctx, p, pool.OrgID)
	if err != nil {
		return nil, err
	}
	uv := &userView{User: u, Org: org, Pool: pool, Tab: tab, Tabs: userTabs, Self: u.ID == v.user.ID,
		HasPassword: u.PasswordSet != nil && *u.PasswordSet}
	switch tab {
	case "security":
		uv.Passkeys, err = s.Service.ListPasskeys(ctx, p, id)
	case "identities":
		var ids []admin.Identity
		if ids, err = s.Service.ListIdentities(ctx, p, id); err != nil {
			return nil, err
		}
		var idps []admin.IDP
		if idps, err = s.Service.ListIDPs(ctx, p, pool.ID); err != nil {
			return nil, err
		}
		for _, i := range ids {
			iv := identityView{Identity: i, Provider: i.IDPID}
			if k := slices.IndexFunc(idps, func(x admin.IDP) bool { return x.ID == i.IDPID }); k >= 0 {
				iv.Provider = idps[k].Name
			}
			uv.Identities = append(uv.Identities, iv)
		}
	case "sessions":
		var sessions []admin.Session
		if sessions, err = s.Service.ListSessions(ctx, p, id); err != nil {
			return nil, err
		}
		var clients []admin.Client
		if clients, err = s.Service.ListClients(ctx, p, org.ID); err != nil {
			return nil, err
		}
		for _, ss := range sessions {
			sv := sessionView{Session: ss, App: ss.ClientID}
			if k := slices.IndexFunc(clients, func(c admin.Client) bool { return c.ID == ss.ClientID }); k >= 0 {
				sv.App = clients[k].Name
			}
			uv.Sessions = append(uv.Sessions, sv)
		}
	}
	if err != nil {
		return nil, err
	}
	return uv, nil
}

// userPage shows one of a user's tabs.
func (s *Server) userPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	tab := r.PathValue("tab")
	if !validUserTab(tab) {
		s.notFound(w, r, v)
		return
	}
	uv, err := s.loadUser(r.Context(), v, r.PathValue("user"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := r.URL.Query()
	c, target := q.Get("confirm"), q.Get("target")
	switch {
	case c == "mfa" && tab == "security" && uv.MFAEnabled,
		c == "revoke" && tab == "sessions",
		(c == "disable" && uv.Status == store.UserActive || c == "delete") && tab == "danger":
		uv.Confirm = c
	case c == "passkey" && tab == "security" && slices.ContainsFunc(uv.Passkeys, func(pk admin.Passkey) bool { return pk.ID == target }),
		c == "unlink" && tab == "identities" && slices.ContainsFunc(uv.Identities, func(i identityView) bool { return i.IDPID == target }):
		uv.Confirm, uv.Target = c, target
	}
	// Notices are fixed text: a link can't make the page say anything
	// else.
	d := pageData{Notice: map[string]string{
		"1":        "The user was created.",
		"invite":   "The user was created and emailed an invite to choose a password.",
		"saved":    "Saved.",
		"password": "The password was set. The user was signed out everywhere.",
		"mfa":      "Two-factor sign-in was reset. The user was signed out everywhere.",
		"passkey":  "The passkey was removed. The user was signed out everywhere.",
		"unlink":   "The account was unlinked. The user was signed out everywhere.",
		"revoked":  "The user was signed out everywhere.",
	}[q.Get("created")+q.Get("done")]}
	s.renderUser(w, r, v, http.StatusOK, uv, d)
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, v *viewer, status int, uv *userView, d pageData) {
	d.Title, d.User, d.Org = uv.Email, uv, uv.Org
	for _, t := range userTabs {
		if t.Slug == uv.Tab && t.Slug != "" {
			d.Title += " · " + t.Name
		}
	}
	s.render(w, r, v, status, "user", d)
}

// userMessage shows a user's tab again, with what's wrong.
func (s *Server) userMessage(w http.ResponseWriter, r *http.Request, v *viewer, tab, msg string, keep func(*userView)) {
	uv, err := s.loadUser(r.Context(), v, r.PathValue("user"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if keep != nil {
		keep(uv)
	}
	s.renderUser(w, r, v, http.StatusUnprocessableEntity, uv, pageData{Error: msg})
}

// failUser shows a user's tab again with what went wrong, or an error
// page for a failure on our side or if the user can't be read.
func (s *Server) failUser(w http.ResponseWriter, r *http.Request, v *viewer, tab string, err error) {
	ae := admin.AsError(err)
	if ae.Status >= 500 && ae.Status != http.StatusNotImplemented {
		s.fail(w, r, v, err)
		return
	}
	msg := sentence(ae.Message)
	if ae.Code == "version_mismatch" {
		msg = "Another admin changed this user since you opened the page, so nothing was changed. Check it and try again."
	}
	s.userMessage(w, r, v, tab, msg, nil)
}

// userDone goes back to a user's tab, saying what was done.
func userDone(w http.ResponseWriter, r *http.Request, tab, done string) {
	path := "/users/" + r.PathValue("user")
	if tab != "" {
		path += "/" + tab
	}
	if done != "" {
		path += "?done=" + done
	}
	seeOther(w, r, path)
}

// setEmailVerified marks a user's email as verified or not.
func (s *Server) setEmailVerified(w http.ResponseWriter, r *http.Request, v *viewer) {
	version, _ := strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	verified := r.PostFormValue("email_verified") == "true"
	if _, err := s.Service.UpdateUser(r.Context(), v.principal(), r.PathValue("user"), version,
		admin.UserInput{EmailVerified: &verified}); err != nil {
		s.failUser(w, r, v, "", err)
		return
	}
	userDone(w, r, "", "saved")
}

// setUserPassword sets a user's password. It signs them out everywhere.
func (s *Server) setUserPassword(w http.ResponseWriter, r *http.Request, v *viewer) {
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("password_again") {
		s.userMessage(w, r, v, "security", "The passwords don't match.", nil)
		return
	}
	version, _ := strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	if _, err := s.Service.UpdateUser(r.Context(), v.principal(), r.PathValue("user"), version,
		admin.UserInput{Password: &pw}); err != nil {
		s.failUser(w, r, v, "security", err)
		return
	}
	userDone(w, r, "security", "password")
}

// resetUserMFA turns off a user's two-factor sign-in.
func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request, v *viewer) {
	if _, err := s.Service.ResetMFA(r.Context(), v.principal(), r.PathValue("user"), ""); err != nil {
		s.failUser(w, r, v, "security", err)
		return
	}
	userDone(w, r, "security", "mfa")
}

// deleteUserPasskey removes one of a user's passkeys.
func (s *Server) deleteUserPasskey(w http.ResponseWriter, r *http.Request, v *viewer) {
	if err := s.Service.DeletePasskey(r.Context(), v.principal(), r.PathValue("user"), r.PostFormValue("passkey")); err != nil {
		s.failUser(w, r, v, "security", err)
		return
	}
	userDone(w, r, "security", "passkey")
}

// unlinkUserIdentity unlinks a user's account at an identity provider.
func (s *Server) unlinkUserIdentity(w http.ResponseWriter, r *http.Request, v *viewer) {
	if err := s.Service.UnlinkIdentity(r.Context(), v.principal(), r.PathValue("user"), r.PostFormValue("idp")); err != nil {
		s.failUser(w, r, v, "identities", err)
		return
	}
	userDone(w, r, "identities", "unlink")
}

// revokeUserSessions signs a user out everywhere.
func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request, v *viewer) {
	if _, err := s.Service.RevokeSessions(r.Context(), v.principal(), r.PathValue("user")); err != nil {
		s.failUser(w, r, v, "sessions", err)
		return
	}
	userDone(w, r, "sessions", "revoked")
}

// setUserStatus disables or enables a user.
func (s *Server) setUserStatus(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, id := r.Context(), v.principal(), r.PathValue("user")
	var err error
	switch r.PostFormValue("status") {
	case store.UserActive:
		_, err = s.Service.EnableUser(ctx, p, id)
	case store.UserDisabled:
		_, err = s.Service.DisableUser(ctx, p, id)
	default:
		s.userMessage(w, r, v, "danger", "Choose whether to enable or disable the user.", nil)
		return
	}
	if err != nil {
		s.failUser(w, r, v, "danger", err)
		return
	}
	userDone(w, r, "danger", "")
}

// deleteUser deletes a user once their email is typed.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, id := r.Context(), v.principal(), r.PathValue("user")
	u, err := s.Service.GetUser(ctx, p, id)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.PostFormValue("confirm_email")), u.Email) {
		s.userMessage(w, r, v, "danger", "Type the user's email exactly to delete them.",
			func(uv *userView) { uv.Confirm = "delete" })
		return
	}
	pool, err := s.Service.GetPool(ctx, p, u.PoolID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if err := s.Service.DeleteUser(ctx, p, id); err != nil {
		s.failUser(w, r, v, "danger", err)
		return
	}
	seeOther(w, r, usersPath(pool.OrgID, pool.ID, url.Values{"deleted": {"user"}}))
}
