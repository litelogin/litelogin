package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

// TestSidebar renders the sidebar on a page in an org and on a deployment
// page.
func TestSidebar(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	render := func(name string, d pageData) string {
		t.Helper()
		section, exact := pageSection(name, &d)
		if d.Nav == nil {
			d.Nav = &navView{Org: pageOrg(&d), Section: section, Exact: exact}
		}
		d.Admin = &adminView{Email: "ops@console.test"}
		var buf bytes.Buffer
		if err := tmpls[name].ExecuteTemplate(&buf, "layout", d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return buf.String()
	}
	acme := admin.Org{ID: "org-1", Name: "Acme", Status: "active"}
	globex := admin.Org{ID: "org-2", Name: "Globex", Status: "suspended"}
	pool := &admin.Pool{ID: "pool-1", OrgID: "org-1", Name: "Customers", Status: "active"}

	// A pool's page is in the User pools section: the link is marked as
	// the section, not the page, and switching orgs opens the other org's
	// pools.
	d := pageData{Title: "x", PoolPage: &poolView{Pool: pool, Org: &acme, Tabs: poolTabs, Form: formFromPool(pool)}}
	d.Nav = &navView{Org: &acme, Section: "pools", Orgs: []admin.Org{acme, globex}, More: true}
	page := render("pool", d)
	for _, w := range []string{
		`<span class="switcher-name">Acme</span>`,
		`<a href="/orgs/org-1/pools" aria-current="true">User pools</a>`,
		`<a href="/orgs/org-2/pools">Globex <span class="status status-suspended">suspended</span></a>`,
		`<a href="/orgs/org-1/pools" aria-current="true">Acme</a>`,
		`All orgs…`,
		`<a href="/orgs/org-1/users">Users</a>`,
		`href="#main"`,
	} {
		if !strings.Contains(page, w) {
			t.Errorf("pool page's sidebar lacks %q", w)
		}
	}
	if strings.Contains(page, `href="/orgs">Orgs</a> /`) {
		t.Error("the pool page's breadcrumbs still start at the orgs")
	}

	// A deployment page has no switcher or org sections.
	orgs := render("orgs", pageData{Title: "Orgs", Orgs: []admin.Org{acme}})
	if strings.Contains(orgs, "switcher") || strings.Contains(orgs, `href="/orgs/org-1/users"`) ||
		!strings.Contains(orgs, `<a href="/orgs" aria-current="page">Orgs</a>`) {
		t.Errorf("orgs page's sidebar:\n%s", orgs)
	}

	// Signed out, there's no sidebar.
	var buf bytes.Buffer
	if err := tmpls["signed_out"].ExecuteTemplate(&buf, "layout", pageData{Title: "Signed out"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `class="side"`) || strings.Contains(buf.String(), "Skip to content") {
		t.Error("the signed-out page has a sidebar")
	}
}

func TestPageSections(t *testing.T) {
	acme := &admin.Org{ID: "org-1"}
	for _, c := range []struct {
		name    string
		d       pageData
		section string
		exact   bool
		org     bool
	}{
		{"org", pageData{Org: acme}, "apps", true, true},
		{"org", pageData{Org: acme, OrgTab: "settings"}, "settings", true, true},
		{"users", pageData{Org: acme}, "users", true, true},
		{"user", pageData{User: &userView{Org: acme}}, "users", false, true},
		{"client", pageData{App: &clientView{Org: acme}}, "apps", false, true},
		{"idp", pageData{IDPPage: &idpView{Org: acme}}, "pools", false, true},
		{"host", pageData{HostPage: &hostView{Org: acme}}, "hosts", false, true},
		{"keys", pageData{}, "keys", true, false},
		{"error", pageData{}, "", false, false},
	} {
		section, exact := pageSection(c.name, &c.d)
		if section != c.section || exact != c.exact || (pageOrg(&c.d) != nil) != c.org {
			t.Errorf("%s: section %q exact %v org %v", c.name, section, exact, pageOrg(&c.d) != nil)
		}
	}
	n := &navView{Section: "users", Exact: true}
	if n.Current("users") != "page" || n.Current("apps") != "" || (&navView{Section: "users"}).Current("users") != "true" ||
		(*navView)(nil).Current("users") != "" {
		t.Error("Current")
	}
	if (&navView{Section: "apps"}).SectionPath() != "" || (&navView{Section: "hosts"}).SectionPath() != "/hosts" {
		t.Error("SectionPath")
	}
}
