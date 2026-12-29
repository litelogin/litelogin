package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

// TestNavigation renders the top bar and the sidebar on a page in an org,
// and on the signing keys page, which is in none.
func TestNavigation(t *testing.T) {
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
		d.Admin, d.AccountURL, d.CSRF = &adminView{Email: "ops@console.test"}, "https://login.test/account", "tok"
		var buf bytes.Buffer
		if err := tmpls[name].ExecuteTemplate(&buf, "layout", d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return buf.String()
	}
	acme := admin.Org{ID: "org-1", Name: "Acme", Status: "active"}
	globex := admin.Org{ID: "org-2", Name: "Globex", Status: "suspended"}
	pool := &admin.Pool{ID: "pool-1", OrgID: "org-1", Name: "Customers", Status: "active"}
	header := func(page string) string { return page[strings.Index(page, `<header`):strings.Index(page, `</header>`)] }

	// A pool's page is in the User pools section: its sidebar link is
	// marked as the section, not the page. The switcher, in the top bar,
	// names the org and opens the other org's pools.
	d := pageData{Title: "x", PoolPage: &poolView{Pool: pool, Org: &acme, Tabs: poolTabs, Form: formFromPool(pool)}}
	d.Nav = &navView{Org: &acme, Section: "pools", Orgs: []admin.Org{acme, globex}, More: true}
	page := render("pool", d)
	top := header(page)
	for _, w := range []string{
		`<span class="switcher-name">Acme</span>`,
		`<a href="/orgs/org-2/pools">Globex <span class="status status-suspended">suspended</span></a>`,
		`<a href="/orgs/org-1/pools" aria-current="true">Acme</a>`,
		"Showing the first 2 orgs.",
		`<a href="/orgs/new">Create org</a>`,
		`<a href="https://login.test/account">Your account</a>`,
		`<a href="/signing-keys">Signing keys</a>`,
		`action="/logout"`,
	} {
		if !strings.Contains(top, w) {
			t.Errorf("top bar lacks %q", w)
		}
	}
	for _, w := range []string{
		`<a href="/orgs/org-1/pools" aria-current="true">User pools</a>`,
		`<a href="/orgs/org-1/users">Users</a>`,
		`<a href="/orgs/org-1/settings">Settings</a>`,
		`href="#main"`,
	} {
		if !strings.Contains(page, w) {
			t.Errorf("pool page lacks %q", w)
		}
	}
	for _, w := range []string{`href="/orgs"`, `href="/admins"`, `href="/orgs">Orgs</a> /`} {
		if strings.Contains(page, w) {
			t.Errorf("pool page has %q: there's no Orgs or Admins page", w)
		}
	}
	// Signing out ends at another origin, so the account menu isn't
	// boosted; the switcher is.
	account := top[strings.Index(top, `class="menu account"`):]
	if strings.Contains(account, "hx-boost") || !strings.Contains(top, `class="menu switcher" hx-boost:inherited="true"`) {
		t.Error("the account menu is boosted, or the switcher isn't")
	}

	// The keys page: no org, so no sidebar, and the switcher asks for one.
	keys := render("keys", pageData{Title: "Signing keys", Keys: &keysPage{},
		Nav: &navView{Section: "keys", Exact: true, Orgs: []admin.Org{acme}}})
	for _, w := range []string{"Choose an org", `<a href="/orgs/org-1">Acme</a>`, `<a href="/signing-keys" aria-current="page">Signing keys</a>`,
		`class="shell no-side"`} {
		if !strings.Contains(keys, w) {
			t.Errorf("keys page lacks %q", w)
		}
	}
	if strings.Contains(keys, `class="side"`) || strings.Contains(keys, "Showing the first") {
		t.Error("the keys page has a sidebar, or says orgs are missing")
	}

	// Signed out: no menus, no sidebar.
	var buf bytes.Buffer
	if err := tmpls["signed_out"].ExecuteTemplate(&buf, "layout", pageData{Title: "Signed out"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`class="side"`, "Skip to content", `class="menu`} {
		if strings.Contains(buf.String(), w) {
			t.Errorf("the signed-out page has %q", w)
		}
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
