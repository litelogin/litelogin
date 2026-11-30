package console

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

func TestIDPChoices(t *testing.T) {
	idps := []admin.IDP{{ID: "a", Name: "Apple"}, {ID: "g", Name: "GitHub"}, {ID: "o", Name: "Okta"}}
	got := idpChoices([]string{"o", "gone", "a"}, idps)
	want := []idpChoice{{ID: "o", Name: "Okta", On: true}, {ID: "a", Name: "Apple", On: true}, {ID: "g", Name: "GitHub"}}
	if !slices.Equal(got, want) {
		t.Errorf("idpChoices = %+v, want %+v", got, want)
	}
}

// TestHostPagesRender renders every login host tab, the status box in
// each state, and the add form, so a template mistake fails here.
func TestHostPagesRender(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	render := func(name, block string, d pageData) string {
		t.Helper()
		var buf bytes.Buffer
		if err := tmpls[name].ExecuteTemplate(&buf, block, d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return buf.String()
	}
	org := &admin.Org{ID: "org-1", Name: "Acme"}
	pool := &admin.Pool{ID: "pool-1", Name: "Customers"}
	host := func(status, kind string) *admin.Host {
		return &admin.Host{Host: "login.acme.example", OrgID: "org-1", UserPoolID: "pool-1", Type: kind, Status: status,
			Issuer: "https://login.acme.example", CNAMETarget: "routing.cf.test", PasskeysEnabled: true,
			SessionTTL: 3600, SessionIdleTTL: 600, Version: 9, WorkLastError: "DNS doesn't resolve yet"}
	}
	view := func(h *admin.Host, tab string) *hostView {
		return &hostView{Host: h, Org: org, Pool: pool, Tab: tab, Tabs: hostTabs, Form: formFromHost(h),
			IDPs:    []idpChoice{{ID: "g", Name: "GitHub", Type: "github", On: true}},
			Clients: []admin.Client{{ID: "client-1", Name: "Shop", Status: "active"}}, AddableClients: []admin.Client{{ID: "client-2", Name: "Admin"}}}
	}
	for _, tc := range []struct {
		name string
		hv   *hostView
		want []string
	}{
		{"sign-in", view(host("verified", "custom"), ""), []string{`action="/hosts/login.acme.example/signin"`, `name="version" value="9"`,
			`name="passkeys" checked`, `name="idp" value="g" checked`, `href="/pools/pool-1"`}},
		{"sessions", view(host("verified", "custom"), "sessions"), []string{`name="session_ttl" value="3600"`, `name="session_idle_ttl" value="600"`}},
		{"apps", view(host("verified", "custom"), "apps"), []string{`href="/apps/client-1"`, `action="/hosts/login.acme.example/apps/remove"`, `<option value="client-2">Admin`}},
		{"endpoints", view(host("verified", "custom"), "endpoints"), []string{"<td>CNAME</td>", "routing.cf.test", "https://login.acme.example/.well-known/openid-configuration"}},
		{"pending", view(host("pending", "custom"), "endpoints"), []string{`hx-get="/hosts/login.acme.example/status?org=org-1" hx-trigger="every 5s"`, "DNS doesn&#39;t resolve yet"}},
		{"removing", view(host("removing", "custom"), "danger"), []string{"Removing.", "hx-trigger", "being removed"}},
	} {
		page := render("host", "layout", pageData{Title: "x", Org: org, CSRF: "tok", HostPage: tc.hv})
		for _, w := range tc.want {
			if !strings.Contains(page, w) {
				t.Errorf("%s lacks %q", tc.name, w)
			}
		}
		if tc.hv.Status == "verified" && strings.Contains(page, "hx-trigger") {
			t.Errorf("%s: a verified host polls", tc.name)
		}
	}

	blocked := view(host("verified", "default"), "danger")
	blocked.Blocked = "An org's default login host can't be removed."
	if page := render("host", "layout", pageData{Title: "x", Org: org, HostPage: blocked}); !strings.Contains(page, "disabled") ||
		strings.Contains(page, "confirm=remove") {
		t.Errorf("blocked danger zone:\n%s", page)
	}
	confirm := view(host("verified", "custom"), "danger")
	confirm.Confirm = "remove"
	if page := render("host", "layout", pageData{Title: "x", Org: org, HostPage: confirm}); !strings.Contains(page, "<dialog open") ||
		!strings.Contains(page, `name="confirm_host"`) {
		t.Error("no remove dialog")
	}

	// Polled: the outcome once the work is done, without polling.
	verified := render("host", "host-status", pageData{HostPage: &hostView{Host: host("verified", "custom"), Polled: true}})
	gone := render("host", "host-status", pageData{Org: org})
	if !strings.Contains(verified, "is verified") || !strings.Contains(gone, "was removed") || !strings.Contains(gone, `href="/orgs/org-1"`) ||
		strings.Contains(verified+gone, "hx-trigger") {
		t.Errorf("finished statuses:\n%s\n%s", verified, gone)
	}

	form := render("host_new", "layout", pageData{Title: "x", Org: org, CSRF: "tok", Pools: []admin.Pool{*pool},
		NewHost: &newHost{Host: "login.acme.example", Pool: "pool-1", Supported: true, Domain: "login.test"}})
	if !strings.Contains(form, `value="login.acme.example"`) || !strings.Contains(form, `value="pool-1" selected`) {
		t.Errorf("new host form:\n%s", form)
	}
	if off := render("host_new", "layout", pageData{Title: "x", Org: org, NewHost: &newHost{}}); strings.Contains(off, "<form method=\"post\" action=\"/orgs") ||
		!strings.Contains(off, "doesn't serve custom domains") {
		t.Errorf("new host form without custom hosts:\n%s", off)
	}
}

func TestHostTabs(t *testing.T) {
	srv := newTestServer(t)
	cookie := srv.signIn(t)
	if res := srv.get(t, "/hosts/login.acme.example/nope", http.Header{"Cookie": {cookie}}); res.Code != http.StatusNotFound {
		t.Errorf("unknown tab: %d", res.Code)
	}
}
