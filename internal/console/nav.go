package console

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/litelogin/litelogin/internal/admin"
)

// Navigation. Most work happens in one org, so the top bar has an org
// switcher, which also creates orgs: there's no list of them. A page in an
// org has a sidebar of that org's sections: Applications, Users, User
// pools, Login hosts and Settings. Its breadcrumbs don't repeat the org;
// they start at the section. The deployment's own page, Signing keys, is
// in the account menu at the right of the top bar. The console's admins
// are the console org's users, managed on its Users page.
//
// The org comes from the page's URL, or from the object the URL names (an
// application, pool, login host or user is in one org), never from a
// cookie. So two browser tabs can show two orgs, and a link opens the same
// org for whoever follows it. The last org viewed is remembered only to
// choose where / goes; without one, / opens the console's own org.

// LastOrgCookie remembers the last org viewed, for /.
const LastOrgCookie = "__Host-litelogin_console_org"

// switcherSize is how many orgs the switcher lists: the most a page of
// orgs holds. Past that, it says only these are shown.
const switcherSize = 100

// navView is the sidebar.
type navView struct {
	// Org is the org the page is in, or nil on a deployment page.
	Org *admin.Org
	// Section is the sidebar link the page is under, and Exact says the
	// page is that link's own page rather than one below it.
	Section string
	Exact   bool
	// Orgs are the switcher's choices, by name; More says there are
	// others it doesn't show.
	Orgs []admin.Org
	More bool
}

// Current is a sidebar link's aria-current: "page" on its own page, "true"
// on a page below it, or "".
func (n *navView) Current(section string) string {
	switch {
	case n == nil || n.Section != section:
		return ""
	case n.Exact:
		return "page"
	}
	return "true"
}

// SectionPath is the current section's path in an org, so switching orgs
// stays in the same section. An application or user doesn't exist in the
// other org, so it's the section's list that opens.
func (n *navView) SectionPath() string {
	return map[string]string{"users": "/users", "pools": "/pools", "hosts": "/hosts", "settings": "/settings"}[n.Section]
}

// pageOrg is the org a page is in, or nil.
func pageOrg(d *pageData) *admin.Org {
	switch {
	case d.Org != nil:
		return d.Org
	case d.App != nil:
		return d.App.Org
	case d.PoolPage != nil:
		return d.PoolPage.Org
	case d.IDPPage != nil:
		return d.IDPPage.Org
	case d.HostPage != nil:
		return d.HostPage.Org
	case d.User != nil:
		return d.User.Org
	}
	return nil
}

// pageSection is the sidebar link a page is under, and whether it's that
// link's own page.
func pageSection(name string, d *pageData) (string, bool) {
	switch name {
	case "org":
		s := map[string]string{"": "apps", "pools": "pools", "hosts": "hosts", "settings": "settings"}[d.OrgTab]
		return s, true
	case "users":
		return "users", true
	case "client", "client_new":
		return "apps", false
	case "user", "user_new":
		return "users", false
	case "pool", "pool_new", "idp", "idp_new":
		return "pools", false
	case "host", "host_new":
		return "hosts", false
	case "keys":
		return "keys", true
	}
	return "", false
}

// nav builds a whole page's navigation, and remembers the page's org for
// /. An error page's switcher lists no orgs: the error may be the store's,
// and the brand links home. If the list can't be read, the switcher still
// names the page's org and offers to create one.
func (s *Server) nav(w http.ResponseWriter, r *http.Request, v *viewer, name string, d *pageData) *navView {
	n := &navView{Org: pageOrg(d)}
	n.Section, n.Exact = pageSection(name, d)
	if n.Org != nil {
		if c, err := r.Cookie(LastOrgCookie); err != nil || c.Value != n.Org.ID {
			setCookie(w, LastOrgCookie, n.Org.ID, 30*24*time.Hour)
		}
	}
	if name == "error" {
		return n
	}
	page, err := s.Service.ListOrgs(r.Context(), v.principal(), admin.ListOptions{Limit: switcherSize})
	if err != nil {
		s.log().WarnContext(r.Context(), "list orgs for the switcher", "error", err)
		return n
	}
	n.Orgs, n.More = page.Items, page.NextCursor != ""
	slices.SortFunc(n.Orgs, func(a, b admin.Org) int { return cmp.Compare(a.Name, b.Name) })
	return n
}

// home opens the last org viewed, or else the console's own org, which
// always exists.
func (s *Server) home(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p := r.Context(), v.principal()
	if c, err := r.Cookie(LastOrgCookie); err == nil && c.Value != "" {
		if org, err := s.Service.GetOrg(ctx, p, c.Value); err == nil {
			seeOther(w, r, "/orgs/"+url.PathEscape(org.ID))
			return
		}
	}
	poolID, err := s.consolePool(ctx)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pool, err := s.Service.GetPool(ctx, p, poolID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	seeOther(w, r, "/orgs/"+url.PathEscape(pool.OrgID))
}
