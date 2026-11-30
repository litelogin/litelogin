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

// User pages: an org's users, a pool at a time. Each user has tabs, every
// one a page of its own:
//
//	/users/{user}             Profile
//	/users/{user}/security    Security: password, two-factor, passkeys
//	/users/{user}/identities  Linked accounts
//	/users/{user}/sessions    Sessions
//	/users/{user}/danger      Danger zone

// userTabs are a user's tabs, as clientTab is for applications.
var userTabs = []clientTab{
	{"", "Profile"}, {"security", "Security"}, {"identities", "Linked accounts"},
	{"sessions", "Sessions"}, {"danger", "Danger zone"},
}

func validUserTab(slug string) bool {
	return slices.ContainsFunc(userTabs, func(t clientTab) bool { return t.Slug == slug })
}

// usersList is the users page: one pool's users, optionally only those
// whose email starts with Query.
type usersList struct {
	Pool     *admin.Pool
	Query    string
	Users    []admin.User
	NextPage string
}

// users lists a pool's users. The pool is the query's, or the org's
// first.
func (s *Server) users(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, orgID := r.Context(), v.principal(), r.PathValue("org")
	org, err := s.Service.GetOrg(ctx, p, orgID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pools, err := s.Service.ListPools(ctx, p, orgID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := r.URL.Query()
	d := pageData{Title: "Users · " + org.Name, Org: org, Pools: pools, UserList: &usersList{Query: strings.TrimSpace(q.Get("q"))}}
	if q.Get("deleted") == "user" {
		d.Notice = "The user was deleted."
	}
	poolID := q.Get("pool")
	for i := range pools {
		if pools[i].ID == poolID || (poolID == "" && i == 0) {
			d.UserList.Pool = &pools[i]
			break
		}
	}
	if d.UserList.Pool == nil {
		if poolID != "" {
			s.render(w, r, v, http.StatusNotFound, "error", pageData{Title: "Not found", Error: "The org has no such user pool."})
			return
		}
		s.render(w, r, v, http.StatusOK, "users", d)
		return
	}
	page, err := s.Service.ListUsers(ctx, p, d.UserList.Pool.ID, admin.ListUsersOptions{
		ListOptions: admin.ListOptions{Cursor: q.Get("cursor")}, EmailPrefix: d.UserList.Query,
	})
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	d.UserList.Users = page.Items
	if page.NextCursor != "" {
		next := url.Values{"pool": {d.UserList.Pool.ID}, "cursor": {page.NextCursor}}
		if d.UserList.Query != "" {
			next.Set("q", d.UserList.Query)
		}
		d.UserList.NextPage = "/orgs/" + org.ID + "/users?" + next.Encode()
	}
	s.render(w, r, v, http.StatusOK, "users", d)
}

// userForm is the form to create a user, as sent. The password is never
// sent back.
type userForm struct {
	Pool, Email, Mode, Host string
	EmailVerified           bool
}

// newUserPage is the form to create a user in an org.
func (s *Server) newUserPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, err := s.newUserData(r.Context(), v.principal(), r.PathValue("org"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	d.NewUser.Mode = "invite"
	d.NewUser.Pool = r.URL.Query().Get("pool")
	s.render(w, r, v, http.StatusOK, "user_new", d)
}

func (s *Server) newUserData(ctx context.Context, p admin.Principal, orgID string) (pageData, error) {
	org, err := s.Service.GetOrg(ctx, p, orgID)
	if err != nil {
		return pageData{}, err
	}
	pools, err := s.Service.ListPools(ctx, p, orgID)
	if err != nil {
		return pageData{}, err
	}
	active := pools[:0]
	for _, pl := range pools {
		if pl.Status == store.PoolActive {
			active = append(active, pl)
		}
	}
	hosts, err := s.Service.ListOrgHosts(ctx, p, orgID)
	if err != nil {
		return pageData{}, err
	}
	verified := hosts[:0]
	for _, h := range hosts {
		if h.Status == store.HostVerified {
			verified = append(verified, h)
		}
	}
	return pageData{Title: "New user", Org: org, Pools: active, Hosts: verified, NewUser: &userForm{}}, nil
}

// createUser creates a user with a password, or invites them by email to
// choose one.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, orgID := r.Context(), v.principal(), r.PathValue("org")
	f := userForm{
		Pool: r.PostFormValue("pool"), Email: strings.TrimSpace(r.PostFormValue("email")),
		Mode: r.PostFormValue("mode"), Host: r.PostFormValue("host"),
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
	// The pool must be one of this org's: the service checks the pool
	// against the principal, not against the org in the URL.
	d, err := s.newUserData(ctx, p, orgID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if msg == "" && !slices.ContainsFunc(d.Pools, func(pl admin.Pool) bool { return pl.ID == f.Pool }) {
		msg = "Choose one of the org's user pools."
	}
	var u *admin.User
	if msg == "" {
		u, err = s.Service.CreateUser(ctx, p, f.Pool, in)
		if err != nil {
			ae := admin.AsError(err)
			if ae.Status >= 500 && ae.Status != http.StatusNotImplemented {
				s.fail(w, r, v, err)
				return
			}
			msg = sentence(ae.Message)
		}
	}
	if msg != "" {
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
	seeOther(w, r, "/orgs/"+pool.OrgID+"/users?"+url.Values{"pool": {pool.ID}, "deleted": {"user"}}.Encode())
}
