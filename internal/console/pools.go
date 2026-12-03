package console

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/store"
)

// User pool pages. A pool has two tabs, each a page of its own:
//
//	/pools/{pool}        Details: settings, and deleting the pool
//	/pools/{pool}/users  Users, searched by the start of their email
//	/pools/{pool}/idps   Identity providers (idps.go)
//
// and a form to create a user in it, /pools/{pool}/users/new. New pools
// are made at /orgs/{org}/pools/new.

var poolTabs = []clientTab{{"", "Details"}, {"users", "Users"}, {"idps", "Identity providers"}}

func validPoolTab(slug string) bool {
	return slices.ContainsFunc(poolTabs, func(t clientTab) bool { return t.Slug == slug })
}

// poolView is what the pool pages show.
type poolView struct {
	*admin.Pool
	Org  *admin.Org
	Tab  string
	Tabs []clientTab
	// Users is the Users tab: the pool's users, optionally only those
	// whose email starts with Query.
	Users *usersList
	// IDPs and Callbacks are the Identity providers tab: the pool's
	// providers, and the callback URLs to register with them.
	IDPs      []admin.IDP
	Callbacks []string

	// The Details tab's settings form, and what another admin changed if
	// a save crossed theirs.
	Form    poolForm
	Changes []fieldChange
	// InUse says why the pool can't be deleted, if it can't.
	InUse string
	// Confirm opens the delete dialog.
	Confirm string
}

type usersList struct {
	Query    string
	Users    []admin.User
	NextPage string
}

// loadPool reads a pool and its org.
func (s *Server) loadPool(ctx context.Context, p admin.Principal, id string) (*admin.Pool, *admin.Org, error) {
	pool, err := s.Service.GetPool(ctx, p, id)
	if err != nil {
		return nil, nil, err
	}
	org, err := s.Service.GetOrg(ctx, p, pool.OrgID)
	if err != nil {
		return nil, nil, err
	}
	return pool, org, nil
}

// loadPoolView reads what a pool's tab shows. The Details tab also says
// whether the pool can be deleted: not while an application or login
// host uses it.
func (s *Server) loadPoolView(ctx context.Context, p admin.Principal, id, tab string) (*poolView, error) {
	pool, org, err := s.loadPool(ctx, p, id)
	if err != nil {
		return nil, err
	}
	pv := &poolView{Pool: pool, Org: org, Tab: tab, Tabs: poolTabs, Form: formFromPool(pool)}
	if tab != "" || pool.Status != store.PoolActive {
		return pv, nil
	}
	clients, err := s.Service.ListClients(ctx, p, org.ID)
	if err != nil {
		return nil, err
	}
	hosts, err := s.Service.ListOrgHosts(ctx, p, org.ID)
	if err != nil {
		return nil, err
	}
	var apps, onHosts int
	for _, c := range clients {
		if c.UserPoolID == pool.ID {
			apps++
		}
	}
	for _, h := range hosts {
		if h.UserPoolID == pool.ID {
			onHosts++
		}
	}
	pv.InUse = inUse(apps, onHosts)
	return pv, nil
}

// inUse says why a pool used by apps applications and hosts login hosts
// can't be deleted, or "" if it can.
func inUse(apps, hosts int) string {
	var parts []string
	for _, c := range []struct {
		n     int
		thing string
	}{{apps, "application"}, {hosts, "login host"}} {
		switch {
		case c.n == 1:
			parts = append(parts, "1 "+c.thing)
		case c.n > 1:
			parts = append(parts, strconv.Itoa(c.n)+" "+c.thing+"s")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	verb := "use"
	if apps+hosts == 1 {
		verb = "uses"
	}
	return fmt.Sprintf("%s %s this pool, so it can't be deleted. Delete them, or move them to another pool, first.", strings.Join(parts, " and "), verb)
}

// poolPage shows one of a pool's tabs.
func (s *Server) poolPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	tab := r.PathValue("tab")
	if !validPoolTab(tab) {
		s.notFound(w, r, v)
		return
	}
	ctx, p := r.Context(), v.principal()
	pv, err := s.loadPoolView(ctx, p, r.PathValue("pool"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pool := pv.Pool
	d := pageData{Title: pool.Name + " · " + pv.Org.Name, Org: pv.Org, PoolPage: pv}
	if tab == "" {
		// Notices are fixed text: a link can't make the page say
		// anything else.
		switch r.URL.Query().Get("done") {
		case "created":
			d.Notice = "The user pool was created. Its users sign in on the login hosts that serve it."
		case "saved":
			d.Notice = "Saved."
		}
		if r.URL.Query().Get("confirm") == "delete" && pool.Status == store.PoolActive && pv.InUse == "" {
			pv.Confirm = "delete"
		}
	}
	if tab == "users" {
		d.Title = "Users · " + d.Title
		q := r.URL.Query()
		// The notice is fixed text: a link can't make the page say
		// anything else.
		if q.Get("deleted") == "user" {
			d.Notice = "The user was deleted."
		}
		pv.Users = &usersList{Query: strings.TrimSpace(q.Get("q"))}
		page, err := s.Service.ListUsers(ctx, p, pool.ID, admin.ListUsersOptions{
			ListOptions: admin.ListOptions{Cursor: q.Get("cursor")}, EmailPrefix: pv.Users.Query,
		})
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		pv.Users.Users = page.Items
		if page.NextCursor != "" {
			next := url.Values{"cursor": {page.NextCursor}}
			if pv.Users.Query != "" {
				next.Set("q", pv.Users.Query)
			}
			pv.Users.NextPage = "/pools/" + pool.ID + "/users?" + next.Encode()
		}
	}
	if tab == "idps" {
		d.Title = "Identity providers · " + d.Title
		if r.URL.Query().Get("deleted") == "idp" {
			d.Notice = "The identity provider was deleted."
		}
		if pv.IDPs, err = s.Service.ListIDPs(ctx, p, pool.ID); err == nil {
			pv.Callbacks, err = s.Service.IDPCallbackURLs(ctx, p, pool.ID)
		}
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
	}
	s.render(w, r, v, http.StatusOK, "pool", d)
}

// userForm is the form to create a user, as sent. The password is never
// sent back.
type userForm struct {
	Email, Mode, Host string
	EmailVerified     bool
}

// newUserPage is the form to create a user in a pool.
func (s *Server) newUserPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, err := s.newUserData(r.Context(), v.principal(), r.PathValue("pool"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	d.NewUser.Mode = "invite"
	s.render(w, r, v, http.StatusOK, "user_new", d)
}

// newUserData is the new-user form's page: the pool, and the login hosts
// an invite can link to (the org's verified hosts on the pool).
func (s *Server) newUserData(ctx context.Context, p admin.Principal, poolID string) (pageData, error) {
	pool, org, err := s.loadPool(ctx, p, poolID)
	if err != nil {
		return pageData{}, err
	}
	hosts, err := s.Service.ListOrgHosts(ctx, p, org.ID)
	if err != nil {
		return pageData{}, err
	}
	usable := hosts[:0]
	for _, h := range hosts {
		if h.Status == store.HostVerified && h.UserPoolID == pool.ID {
			usable = append(usable, h)
		}
	}
	pv := &poolView{Pool: pool, Org: org}
	return pageData{Title: "New user · " + pool.Name, Org: org, PoolPage: pv, Hosts: usable, NewUser: &userForm{}}, nil
}

// createUser creates a user with a password, or invites them by email to
// choose one.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, poolID := r.Context(), v.principal(), r.PathValue("pool")
	f := userForm{
		Email: strings.TrimSpace(r.PostFormValue("email")),
		Mode:  r.PostFormValue("mode"), Host: r.PostFormValue("host"),
		EmailVerified: r.PostFormValue("email_verified") == "on",
	}
	in := admin.UserInput{Email: &f.Email}
	msg := ""
	switch f.Mode {
	case "invite":
		invite := true
		in.Invite = &invite
		if f.Host != "" {
			in.Host = &f.Host
		}
	case "password":
		pw := r.PostFormValue("password")
		in.Password, in.EmailVerified = &pw, &f.EmailVerified
	default:
		msg = "Choose whether to invite the user or set their password."
	}
	var u *admin.User
	if msg == "" {
		var err error
		u, err = s.Service.CreateUser(ctx, p, poolID, in)
		if err != nil {
			ae := admin.AsError(err)
			if ae.Status == http.StatusNotFound || ae.Status >= 500 && ae.Status != http.StatusNotImplemented {
				s.fail(w, r, v, err)
				return
			}
			msg = sentence(ae.Message)
		}
	}
	if msg != "" {
		d, err := s.newUserData(ctx, p, poolID)
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		d.NewUser, d.Error = &f, msg
		s.render(w, r, v, http.StatusUnprocessableEntity, "user_new", d)
		return
	}
	created := "1"
	if f.Mode == "invite" {
		created = "invite"
	}
	seeOther(w, r, "/users/"+u.ID+"?created="+created)
}

// poolForm is the form to create a user pool or change its settings, as
// sent.
type poolForm struct {
	Name, Description                 string
	Registration, Passkeys            bool
	RequireEmailVerified, MFARequired bool
	Version                           int64
}

func formFromPool(p *admin.Pool) poolForm {
	return poolForm{Name: p.Name, Description: p.Description, Registration: p.RegistrationEnabled, Passkeys: p.PasskeysEnabled,
		RequireEmailVerified: p.RequireEmailVerified, MFARequired: p.MFARequired, Version: p.Version}
}

func readPoolForm(r *http.Request) poolForm {
	f := poolForm{
		Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description")),
		Registration:         r.PostFormValue("registration") == "on",
		Passkeys:             r.PostFormValue("passkeys") == "on",
		RequireEmailVerified: r.PostFormValue("require_email_verified") == "on",
		MFARequired:          r.PostFormValue("mfa_required") == "on",
	}
	f.Version, _ = strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	return f
}

func (f *poolForm) input() admin.PoolInput {
	return admin.PoolInput{Name: &f.Name, Description: &f.Description, RegistrationEnabled: &f.Registration, PasskeysEnabled: &f.Passkeys,
		RequireEmailVerified: &f.RequireEmailVerified, MFARequired: &f.MFARequired}
}

// poolChanges lists the settings where the saved pool differs from what
// the admin sent.
func poolChanges(sent, saved poolForm) []fieldChange {
	yes := func(b bool) string {
		if b {
			return "required"
		}
		return "not required"
	}
	on := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	var out []fieldChange
	for _, f := range []struct{ label, a, b string }{
		{"Name", sent.Name, saved.Name},
		{"Description", sent.Description, saved.Description},
		{"Anyone can register", on(sent.Registration), on(saved.Registration)},
		{"Passkeys", on(sent.Passkeys), on(saved.Passkeys)},
		{"Verified email", yes(sent.RequireEmailVerified), yes(saved.RequireEmailVerified)},
		{"Two-factor sign-in", yes(sent.MFARequired), yes(saved.MFARequired)},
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

// poolMessage shows a pool's Details tab again, with what's wrong.
func (s *Server) poolMessage(w http.ResponseWriter, r *http.Request, v *viewer, msg string, keep func(*poolView)) {
	pv, err := s.loadPoolView(r.Context(), v.principal(), r.PathValue("pool"), "")
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if keep != nil {
		keep(pv)
	}
	s.render(w, r, v, http.StatusUnprocessableEntity, "pool",
		pageData{Title: pv.Name + " · " + pv.Org.Name, Org: pv.Org, PoolPage: pv, Error: msg})
}

// savePool saves a pool's settings. A save that crosses another admin's
// changes nothing, and shows what they changed.
func (s *Server) savePool(w http.ResponseWriter, r *http.Request, v *viewer) {
	id, f := r.PathValue("pool"), readPoolForm(r)
	if _, err := s.Service.UpdatePool(r.Context(), v.principal(), id, f.Version, f.input()); err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 {
			s.fail(w, r, v, err)
			return
		}
		msg := sentence(ae.Message)
		if ae.Code == "version_mismatch" {
			msg = "Another admin changed this pool since you opened the page, so nothing was changed. Check it and try again."
		}
		s.poolMessage(w, r, v, msg, func(pv *poolView) {
			if f.Version != pv.Form.Version {
				// The form now carries the current version, so saving
				// again replaces their change on purpose.
				pv.Changes = poolChanges(f, pv.Form)
				f.Version = pv.Form.Version
			}
			pv.Form = f
		})
		return
	}
	seeOther(w, r, "/pools/"+id+"?done=saved")
}

// deletePool starts deleting a pool once its name is typed. The Worker
// deletes its users in the background; the Details tab shows how that's
// going.
func (s *Server) deletePool(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, id := r.Context(), v.principal(), r.PathValue("pool")
	pool, err := s.Service.GetPool(ctx, p, id)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm_name")) != pool.Name {
		s.poolMessage(w, r, v, "Type the pool's name exactly to delete it.", func(pv *poolView) {
			if pv.InUse == "" {
				pv.Confirm = "delete"
			}
		})
		return
	}
	if _, err := s.Service.DeletePool(ctx, p, id); err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 {
			s.fail(w, r, v, err)
			return
		}
		msg := sentence(ae.Message)
		if ae.Code == "conflict" {
			msg = "The pool is already being deleted."
		}
		s.poolMessage(w, r, v, msg, nil)
		return
	}
	seeOther(w, r, "/pools/"+id)
}

// poolStatus is the status box of a pool being deleted, which htmx polls
// every few seconds. Once the pool is gone, the box says so and stops
// polling.
func (s *Server) poolStatus(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p := r.Context(), v.principal()
	d := pageData{}
	pool, org, err := s.loadPool(ctx, p, r.PathValue("pool"))
	switch {
	case err == nil:
		d.PoolPage = &poolView{Pool: pool, Org: org}
	case admin.AsError(err).Status == http.StatusNotFound:
		// Gone. The org's link comes from the org itself, not the query.
		if org, oerr := s.Service.GetOrg(ctx, p, r.URL.Query().Get("org")); oerr == nil {
			d.Org = org
		}
	default:
		s.fail(w, r, v, err)
		return
	}
	s.renderBlock(w, r, v, http.StatusOK, "pool", "pool-status", d)
}

// newPoolPage is the form to create a user pool in an org.
func (s *Server) newPoolPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	org, err := s.Service.GetOrg(r.Context(), v.principal(), r.PathValue("org"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	s.render(w, r, v, http.StatusOK, "pool_new", pageData{Title: "New user pool · " + org.Name, Org: org, NewPool: &poolForm{Registration: true}})
}

// createPool creates a user pool, and shows it.
func (s *Server) createPool(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, orgID := r.Context(), v.principal(), r.PathValue("org")
	f := readPoolForm(r)
	pool, err := s.Service.CreatePool(ctx, p, orgID, f.input())
	if err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 || ae.Status == http.StatusNotFound {
			s.fail(w, r, v, err)
			return
		}
		org, oerr := s.Service.GetOrg(ctx, p, orgID)
		if oerr != nil {
			s.fail(w, r, v, oerr)
			return
		}
		s.render(w, r, v, http.StatusUnprocessableEntity, "pool_new",
			pageData{Title: "New user pool · " + org.Name, Org: org, NewPool: &f, Error: sentence(ae.Message)})
		return
	}
	seeOther(w, r, "/pools/"+pool.ID+"?done=created")
}
