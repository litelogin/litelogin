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
		return pageData{Title: "Acme", Org: org, CSRF: "tok", OrgEdit: &e}
	}

	for _, tc := range []struct {
		name     string
		d        pageData
		want     []string
		unwanted []string
	}{
		{"active", edit(orgEdit{}), []string{`action="/orgs/org-1/settings"`, `name="version" value="5"`, `value="Acme Corp"`,
			`href="/orgs/org-1?confirm=suspend"`}, []string{"<dialog", "disabled"}},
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
