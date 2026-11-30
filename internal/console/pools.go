package console

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/store"
)

// User pool pages. A pool has two tabs, each a page of its own:
//
//	/pools/{pool}        Details
//	/pools/{pool}/users  Users, searched by the start of their email
//
// and a form to create a user in it, /pools/{pool}/users/new. New pools
// are made at /orgs/{org}/pools/new.

var poolTabs = []clientTab{{"", "Details"}, {"users", "Users"}}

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

// poolPage shows one of a pool's tabs.
func (s *Server) poolPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	tab := r.PathValue("tab")
	if !validPoolTab(tab) {
		s.notFound(w, r, v)
		return
	}
	ctx, p := r.Context(), v.principal()
	pool, org, err := s.loadPool(ctx, p, r.PathValue("pool"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pv := &poolView{Pool: pool, Org: org, Tab: tab, Tabs: poolTabs}
	d := pageData{Title: pool.Name + " · " + org.Name, Org: org, PoolPage: pv}
	if tab == "" && r.URL.Query().Get("created") == "1" {
		d.Notice = "The user pool was created. Its users sign in on the login hosts that serve it."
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

// poolForm is the form to create a user pool, as sent.
type poolForm struct {
	Name, Description                 string
	RequireEmailVerified, MFARequired bool
}

// newPoolPage is the form to create a user pool in an org.
func (s *Server) newPoolPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	org, err := s.Service.GetOrg(r.Context(), v.principal(), r.PathValue("org"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	s.render(w, r, v, http.StatusOK, "pool_new", pageData{Title: "New user pool · " + org.Name, Org: org, NewPool: &poolForm{}})
}

// createPool creates a user pool, and shows it.
func (s *Server) createPool(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, orgID := r.Context(), v.principal(), r.PathValue("org")
	f := poolForm{
		Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description")),
		RequireEmailVerified: r.PostFormValue("require_email_verified") == "on",
		MFARequired:          r.PostFormValue("mfa_required") == "on",
	}
	pool, err := s.Service.CreatePool(ctx, p, orgID, admin.PoolInput{
		Name: &f.Name, Description: &f.Description, RequireEmailVerified: &f.RequireEmailVerified, MFARequired: &f.MFARequired,
	})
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
	seeOther(w, r, "/pools/"+pool.ID+"?created=1")
}
