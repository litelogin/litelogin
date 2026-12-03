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

// Org pages: the list of orgs, a form to create one, and an org's page,
// with four tabs, each a page of its own:
//
//	/orgs/{org}           Applications
//	/orgs/{org}/pools     User pools
//	/orgs/{org}/hosts     Login hosts
//	/orgs/{org}/settings  Name and description, and a Danger zone
//	                      (suspend or reactivate)

// orgTab is one of the org page's tabs. The lists' tabs show how many
// each has.
type orgTab struct {
	Slug, Name string
	Count      int
	Counted    bool
}

var orgTabSlugs = []clientTab{{"", "Applications"}, {"pools", "User pools"}, {"hosts", "Login hosts"}, {"settings", "Settings"}}

func validOrgTab(slug string) bool {
	return slices.ContainsFunc(orgTabSlugs, func(t clientTab) bool { return t.Slug == slug })
}

// orgs lists every org, a page at a time.
func (s *Server) orgs(w http.ResponseWriter, r *http.Request, v *viewer) {
	page, err := s.Service.ListOrgs(r.Context(), v.principal(), admin.ListOptions{Cursor: r.URL.Query().Get("cursor")})
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	d := pageData{Title: "Orgs", Orgs: page.Items}
	if page.NextCursor != "" {
		d.NextPage = "/orgs?" + url.Values{"cursor": {page.NextCursor}}.Encode()
	}
	s.render(w, r, v, http.StatusOK, "orgs", d)
}

// orgEdit is the org page's settings form and Danger zone.
type orgEdit struct {
	Form    orgForm
	Changes []fieldChange
	// Confirm opens the suspend dialog.
	Confirm string
	// System: the console's own org, which the console can't suspend:
	// that would sign every admin out of it.
	System bool
}

// orgForm is the form to create an org or change its settings, as sent.
type orgForm struct {
	Name, Description, HostLabel string
	Registration, Passkeys       bool // create only
	Version                      int64
}

// loadOrgPage reads what a tab of the org page shows. Every tab reads the
// three lists, for the counts on the tabs.
func (s *Server) loadOrgPage(ctx context.Context, p admin.Principal, id, tab string) (pageData, error) {
	org, err := s.Service.GetOrg(ctx, p, id)
	if err != nil {
		return pageData{}, err
	}
	d := pageData{Title: org.Name, Org: org, OrgTab: tab, OrgEdit: &orgEdit{
		Form: orgForm{Name: org.Name, Description: org.Description, Version: org.Version},
	}}
	if d.Pools, err = s.Service.ListPools(ctx, p, id); err != nil {
		return d, err
	}
	if d.Clients, err = s.Service.ListClients(ctx, p, id); err != nil {
		return d, err
	}
	if d.Hosts, err = s.Service.ListOrgHosts(ctx, p, id); err != nil {
		return d, err
	}
	if d.OrgEdit.System, err = s.isConsoleOrg(ctx, p, id); err != nil {
		return d, err
	}
	counts := map[string]int{"": len(d.Clients), "pools": len(d.Pools), "hosts": len(d.Hosts)}
	for _, t := range orgTabSlugs {
		n, counted := counts[t.Slug]
		d.OrgTabs = append(d.OrgTabs, orgTab{Slug: t.Slug, Name: t.Name, Count: n, Counted: counted})
		if t.Slug == tab && tab != "" {
			d.Title = t.Name + " · " + org.Name
		}
	}
	return d, nil
}

// isConsoleOrg reports whether an org is the console's own: the org of
// the console client's pool.
func (s *Server) isConsoleOrg(ctx context.Context, p admin.Principal, orgID string) (bool, error) {
	poolID, err := s.consolePool(ctx)
	if err != nil {
		return false, err
	}
	pool, err := s.Service.GetPool(ctx, p, poolID)
	if err != nil {
		return false, err
	}
	return pool.OrgID == orgID, nil
}

// org shows one of an org's tabs.
func (s *Server) org(w http.ResponseWriter, r *http.Request, v *viewer) {
	tab := r.PathValue("tab")
	if !validOrgTab(tab) {
		s.notFound(w, r, v)
		return
	}
	d, err := s.loadOrgPage(r.Context(), v.principal(), r.PathValue("org"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := r.URL.Query()
	// Notices are fixed text: a link can't make the page say anything
	// else.
	d.Notice = map[string]string{
		"app":         "The application was deleted.",
		"created":     "The org was created, with its default user pool and login host.",
		"saved":       "Saved.",
		"suspended":   "The org was suspended. Its users can't sign in.",
		"reactivated": "The org was reactivated.",
	}[q.Get("deleted")+q.Get("done")]
	if tab == "settings" && q.Get("confirm") == "suspend" && d.Org.Status == store.OrgActive && !d.OrgEdit.System {
		d.OrgEdit.Confirm = "suspend"
	}
	s.render(w, r, v, http.StatusOK, "org", d)
}

// orgMessage shows the org's Settings tab again, with what's wrong.
func (s *Server) orgMessage(w http.ResponseWriter, r *http.Request, v *viewer, msg string, keep func(*pageData)) {
	d, err := s.loadOrgPage(r.Context(), v.principal(), r.PathValue("org"), "settings")
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if keep != nil {
		keep(&d)
	}
	d.Error = msg
	s.render(w, r, v, http.StatusUnprocessableEntity, "org", d)
}

// saveOrg saves an org's name and description. A save that crosses
// another admin's changes nothing, and shows what they changed.
func (s *Server) saveOrg(w http.ResponseWriter, r *http.Request, v *viewer) {
	id := r.PathValue("org")
	f := orgForm{Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description"))}
	f.Version, _ = strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	if _, err := s.Service.UpdateOrg(r.Context(), v.principal(), id, f.Version,
		admin.OrgInput{Name: &f.Name, Description: &f.Description}); err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 {
			s.fail(w, r, v, err)
			return
		}
		msg := sentence(ae.Message)
		if ae.Code == "version_mismatch" {
			msg = "Another admin changed this org since you opened the page, so nothing was changed. Check it and try again."
		}
		s.orgMessage(w, r, v, msg, func(d *pageData) {
			saved := d.OrgEdit.Form
			if f.Version != saved.Version {
				for _, c := range []struct{ label, a, b string }{
					{"Name", f.Name, saved.Name}, {"Description", f.Description, saved.Description},
				} {
					if c.a != c.b {
						now := c.b
						if now == "" {
							now = "(empty)"
						}
						d.OrgEdit.Changes = append(d.OrgEdit.Changes, fieldChange{Label: c.label, Now: now})
					}
				}
				// The form now carries the current version, so saving
				// again replaces their change on purpose.
				f.Version = saved.Version
			}
			d.OrgEdit.Form = f
		})
		return
	}
	seeOther(w, r, "/orgs/"+id+"/settings?done=saved")
}

// setOrgStatus suspends an org once its name is typed, or reactivates it.
// The console's own org can't be suspended here.
func (s *Server) setOrgStatus(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, id := r.Context(), v.principal(), r.PathValue("org")
	org, err := s.Service.GetOrg(ctx, p, id)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	status, done := r.PostFormValue("status"), ""
	switch status {
	case store.OrgSuspended:
		system, err := s.isConsoleOrg(ctx, p, id)
		if err != nil {
			s.fail(w, r, v, err)
			return
		}
		if system {
			s.orgMessage(w, r, v, "This is the console's own org: suspending it would sign every admin out. Use the CLI if you really mean to.", nil)
			return
		}
		if strings.TrimSpace(r.PostFormValue("confirm_name")) != org.Name {
			s.orgMessage(w, r, v, "Type the org's name exactly to suspend it.", func(d *pageData) { d.OrgEdit.Confirm = "suspend" })
			return
		}
		done = "suspended"
	case store.OrgActive:
		done = "reactivated"
	default:
		s.orgMessage(w, r, v, "Choose whether to suspend or reactivate the org.", nil)
		return
	}
	if _, err := s.Service.SetOrgStatus(ctx, p, id, status, org.Version); err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 {
			s.fail(w, r, v, err)
			return
		}
		msg := sentence(ae.Message)
		if ae.Code == "version_mismatch" {
			msg = "Another admin changed this org since you opened the page, so nothing was changed. Check it and try again."
		}
		s.orgMessage(w, r, v, msg, nil)
		return
	}
	seeOther(w, r, "/orgs/"+id+"/settings?done="+done)
}

// newOrgPage is the form to create an org.
func (s *Server) newOrgPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	s.render(w, r, v, http.StatusOK, "org_new", pageData{Title: "New org", NewOrg: &orgForm{Registration: true},
		HostDomain: s.Service.DefaultHostDomain})
}

// createOrg creates an org with its default user pool and login host, as
// litelogin org create does.
func (s *Server) createOrg(w http.ResponseWriter, r *http.Request, v *viewer) {
	f := orgForm{
		Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description")),
		HostLabel:    strings.TrimSpace(r.PostFormValue("host_label")),
		Registration: r.PostFormValue("registration") == "on", Passkeys: r.PostFormValue("passkeys") == "on",
	}
	in := admin.OrgInput{Name: &f.Name, Description: &f.Description,
		PoolSettings: &admin.PoolInput{RegistrationEnabled: &f.Registration, PasskeysEnabled: &f.Passkeys}}
	if f.HostLabel != "" {
		in.HostLabel = &f.HostLabel
	}
	org, err := s.Service.CreateOrg(r.Context(), v.principal(), in)
	if err != nil {
		ae := admin.AsError(err)
		if ae.Status >= 500 {
			s.fail(w, r, v, err)
			return
		}
		s.render(w, r, v, http.StatusUnprocessableEntity, "org_new", pageData{Title: "New org", NewOrg: &f,
			HostDomain: s.Service.DefaultHostDomain, Error: sentence(ae.Message)})
		return
	}
	seeOther(w, r, "/orgs/"+org.ID+"?done=created")
}
