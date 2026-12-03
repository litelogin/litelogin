package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

// TestOrgPagesRender renders the orgs list, the new-org form, and the org
// page's settings and Danger zone in each state.
func TestOrgPagesRender(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	render := func(name string, d pageData) string {
		t.Helper()
		var buf bytes.Buffer
		if err := tmpls[name].ExecuteTemplate(&buf, "layout", d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return buf.String()
	}
	org := &admin.Org{ID: "org-1", Name: "Acme", Status: "active", DefaultHost: "acme.login.test", Version: 5}
	edit := func(e orgEdit) pageData {
		e.Form = orgForm{Name: "Acme", Description: "Acme Corp", Version: 5}
		return pageData{Title: "Acme", Org: org, CSRF: "tok", OrgTab: "settings", OrgEdit: &e}
	}

	for _, tc := range []struct {
		name     string
		d        pageData
		want     []string
		unwanted []string
	}{
		{"active", edit(orgEdit{}), []string{`action="/orgs/org-1/settings"`, `name="version" value="5"`, `value="Acme Corp"`,
			`href="/orgs/org-1/settings?confirm=suspend"`}, []string{"<dialog", "disabled"}},
		{"system", edit(orgEdit{System: true}), []string{"disabled", "the console's own org"}, []string{"confirm=suspend"}},
		{"confirm", edit(orgEdit{Confirm: "suspend"}), []string{"<dialog open", `name="status" value="suspended"`, `name="confirm_name"`}, nil},
		{"conflict", edit(orgEdit{Changes: []fieldChange{{"Name", "Acme Corp"}}}), []string{"Name: <code>Acme Corp</code>"}, nil},
	} {
		page := render("org", tc.d)
		for _, w := range tc.want {
			if !strings.Contains(page, w) {
				t.Errorf("%s: org page lacks %q", tc.name, w)
			}
		}
		for _, w := range tc.unwanted {
			if strings.Contains(page, w) {
				t.Errorf("%s: org page has %q", tc.name, w)
			}
		}
	}
	suspended := *org
	suspended.Status = "suspended"
	d := edit(orgEdit{})
	d.Org = &suspended
	if page := render("org", d); !strings.Contains(page, `name="status" value="active"`) || strings.Contains(page, "confirm=suspend") {
		t.Errorf("suspended org page:\n%s", page)
	}

	if page := render("orgs", pageData{Title: "Orgs", Orgs: []admin.Org{*org}}); !strings.Contains(page, `href="/orgs/new"`) {
		t.Error("orgs page has no New org button")
	}
	page := render("org_new", pageData{Title: "New org", CSRF: "tok", HostDomain: "login.test", Error: "Host is taken.",
		NewOrg: &orgForm{Name: "Acme", HostLabel: "acme", Registration: false, Passkeys: true}})
	for _, w := range []string{`action="/orgs"`, "label.login.test", `name="host_label" value="acme"`, `name="passkeys" checked`, "Host is taken."} {
		if !strings.Contains(page, w) {
			t.Errorf("new org form lacks %q", w)
		}
	}
	if strings.Contains(page, `name="registration" checked`) {
		t.Error("new org form checks registration it was sent without")
	}
}

// TestOrgTabs renders each of the org page's tabs: each shows its own
// list, or the settings, and the tabs show the lists' counts.
func TestOrgTabs(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	org := &admin.Org{ID: "org-1", Name: "Acme", Status: "active", DefaultHost: "acme.login.test", Version: 5}
	tabs := []orgTab{{"", "Applications", 1, true}, {"pools", "User pools", 2, true}, {"hosts", "Login hosts", 1, true}, {"settings", "Settings", 0, false}}
	for _, tc := range []struct {
		tab            string
		want, unwanted []string
	}{
		{"", []string{`href="/apps/app-1"`, `href="/orgs/org-1/apps/new"`, `<a href="/orgs/org-1" aria-current="page">Applications <span class="count">1</span>`},
			[]string{`href="/pools/pool-1"`, `href="/hosts/acme.login.test"`, `action="/orgs/org-1/settings"`}},
		{"pools", []string{`href="/pools/pool-1"`, `href="/orgs/org-1/pools/new"`, "Admins only", `aria-current="page">User pools <span class="count">2</span>`},
			[]string{`href="/apps/app-1"`, `action="/orgs/org-1/settings"`}},
		{"hosts", []string{`href="/hosts/acme.login.test"`, `href="/orgs/org-1/hosts/new"`, `<a href="/pools/pool-1">Customers</a>`},
			[]string{`href="/apps/app-1"`, `action="/orgs/org-1/settings"`}},
		{"settings", []string{`action="/orgs/org-1/settings"`, "Suspend org", `aria-current="page">Settings</a>`},
			[]string{`href="/apps/app-1"`, `href="/pools/pool-1"`, `class="count">0`}},
	} {
		d := pageData{Title: "Acme", Org: org, CSRF: "tok", OrgTab: tc.tab, OrgTabs: tabs,
			OrgEdit: &orgEdit{Form: orgForm{Name: "Acme", Version: 5}},
			Clients: []admin.Client{{ID: "app-1", Name: "Shop", Status: "active"}},
			Pools: []admin.Pool{{ID: "pool-1", Name: "Customers", Status: "active", RegistrationEnabled: true},
				{ID: "pool-2", Name: "Staff", Status: "active"}},
			Hosts: []admin.Host{{Host: "acme.login.test", Type: "default", Status: "verified", UserPoolID: "pool-1"}}}
		var buf bytes.Buffer
		if err := tmpls["org"].ExecuteTemplate(&buf, "layout", d); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		for _, w := range tc.want {
			if !strings.Contains(page, w) {
				t.Errorf("tab %q lacks %q", tc.tab, w)
			}
		}
		for _, w := range tc.unwanted {
			if strings.Contains(page, w) {
				t.Errorf("tab %q has %q", tc.tab, w)
			}
		}
	}
	if validOrgTab("users") || !validOrgTab("") || !validOrgTab("settings") {
		t.Error("validOrgTab")
	}
}
