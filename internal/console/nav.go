package console

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/litelogin/litelogin/internal/admin"
)

// Navigation. Every signed-in page has a sidebar. Most work happens in
// one org, so the sidebar starts with an org switcher, and its links are
// that org's sections: Applications, Users, User pools, Login hosts and
// Settings. A page in an org doesn't repeat the org in its breadcrumbs;
// they start at the section. The deployment's own pages (Orgs, Admins,
// Signing keys) come last, apart from any org.
//
// The org comes from the page's URL, or from the object the URL names (an
// application, pool, login host or user is in one org), never from a
// cookie. So two browser tabs can show two orgs, and a link opens the same
// org for whoever follows it. The last org viewed is remembered only to
// choose where / goes.

// LastOrgCookie remembers the last org viewed, for /.
const LastOrgCookie = "__Host-litelogin_console_org"

// switcherSize is how many orgs the switcher lists; the Orgs page has the
// rest.
const switcherSize = 20

// navView is the sidebar.
type navView struct {
	// Org is the org the page is in, or nil on a deployment page.
	Org *admin.Org
	// Section is the sidebar link the page is under, and Exact says the
	// page is that link's own page rather than one below it.
	Section string
	Exact   bool
	// Orgs are the switcher's choices, by name; More says there are
	// others, on the Orgs page.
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
	case "orgs":
		return "orgs", true
	case "org_new":
		return "orgs", false
	case "admins":
		return "admins", true
	case "keys":
		return "keys", true
	}
	return "", false
}

// nav builds a whole page's sidebar, and remembers the page's org for /.
// The switcher's list is read only on pages in an org: a deployment page's
// sidebar links to the Orgs page instead. If the list can't be read, the
// switcher still names the org and links to the Orgs page.
func (s *Server) nav(w http.ResponseWriter, r *http.Request, v *viewer, name string, d *pageData) *navView {
	n := &navView{Org: pageOrg(d)}
	n.Section, n.Exact = pageSection(name, d)
	if n.Org == nil {
		return n
	}
	if c, err := r.Cookie(LastOrgCookie); err != nil || c.Value != n.Org.ID {
		setCookie(w, LastOrgCookie, n.Org.ID, 30*24*time.Hour)
	}
	page, err := s.Service.ListOrgs(r.Context(), v.principal(), admin.ListOptions{Limit: switcherSize})
	if err != nil {
		s.log().WarnContext(r.Context(), "list orgs for the switcher", "error", err)
		n.More = true
		return n
	}
	n.Orgs, n.More = page.Items, page.NextCursor != ""
	slices.SortFunc(n.Orgs, func(a, b admin.Org) int { return cmp.Compare(a.Name, b.Name) })
	return n
}

// home opens the last org viewed, or the Orgs page.
func (s *Server) home(w http.ResponseWriter, r *http.Request, v *viewer) {
	if c, err := r.Cookie(LastOrgCookie); err == nil && c.Value != "" {
		if org, err := s.Service.GetOrg(r.Context(), v.principal(), c.Value); err == nil {
			seeOther(w, r, "/orgs/"+url.PathEscape(org.ID))
			return
		}
	}
	seeOther(w, r, "/orgs")
}
