package console

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

func TestIDPFormInput(t *testing.T) {
	form := url.Values{"name": {" Google "}, "issuer": {"https://accounts.google.com"}, "client_id": {"cid"},
		"apple_team_id": {"TEAM000000"}, "scopes": {"openid   email"}, "mfa_amr": {""}, "enabled": {"on"}, "version": {"4"}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	f := readIDPForm(r, "oidc")
	if f.Name != "Google" || f.Scopes != "openid email" || f.AppleTeamID != "" || f.Version != 4 || !f.Enabled {
		t.Fatalf("form %+v", f)
	}
	in := f.input()
	if in.Issuer == nil || *in.Issuer != "https://accounts.google.com" || in.AppleTeamID != nil ||
		!slices.Equal(*in.Scopes, []string{"openid", "email"}) || in.MFAAMR == nil || len(*in.MFAAMR) != 0 ||
		*in.Status != "active" || in.ClientSecret != nil {
		t.Errorf("input %+v", in)
	}
	// Other types don't send an issuer, and Apple sends its IDs.
	if in := readIDPForm(r, "apple").input(); in.Issuer != nil || in.AppleTeamID == nil || *in.AppleTeamID != "TEAM000000" {
		t.Errorf("apple input %+v", in)
	}
	if in := readIDPForm(r, "github").input(); in.Issuer != nil || in.AppleTeamID != nil {
		t.Errorf("github input %+v", in)
	}
}

func TestIDPPagesRender(t *testing.T) {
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
	check := func(name, page string, want, unwanted []string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s lacks %q", name, w)
			}
		}
		for _, u := range unwanted {
			if strings.Contains(page, u) {
				t.Errorf("%s has %q", name, u)
			}
		}
	}
	org := &admin.Org{ID: "org-1", Name: "Acme"}
	pool := &admin.Pool{ID: "pool-1", Name: "Customers", Status: "active"}
	callback := "https://acme.login.test/federation/callback"

	tab := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tab: "idps", Tabs: poolTabs,
		IDPs: []admin.IDP{{ID: "google", Name: "Google", Type: "oidc", Status: "active"}}, Callbacks: []string{callback}}})
	check("idps tab", tab, []string{`href="/pools/pool-1/idps" aria-current="page"`, `href="/pools/pool-1/idps/google"`,
		"OpenID Connect", `data-copy="` + callback + `"`, `href="/pools/pool-1/new-idp"`}, nil)

	idp := func(typ string) *idpView {
		p := &admin.IDP{ID: "google", Name: "Google", Type: typ, Status: "active", Issuer: "https://accounts.google.com",
			ClientID: "cid", ClientSecretSet: true, Scopes: []string{"openid", "email"}, CallbackURLs: []string{callback}, Version: 3}
		return &idpView{IDP: p, Pool: pool, Org: org, Form: formFromIDP(p)}
	}
	oidc := idp("oidc")
	check("oidc", render("idp", pageData{Title: "x", Org: org, CSRF: "tok", IDPPage: oidc}),
		[]string{`action="/pools/pool-1/idps/google/settings"`, `name="issuer" type="url" value="https://accounts.google.com"`,
			`name="version" value="3"`, `name="scopes" value="openid email"`, `name="enabled" checked`, `name="mfa_amr"`,
			`name="client_secret"`, "A secret is set", `href="/pools/pool-1/idps/google?confirm=delete"`},
		[]string{"apple_team_id"})

	github := idp("github")
	github.Hosts = []string{"acme.login.test"}
	check("github", render("idp", pageData{Title: "x", Org: org, IDPPage: github}),
		[]string{`href="/hosts/acme.login.test"`, "disabled", "Turn it off in their Sign-in options"},
		[]string{`name="issuer"`, `name="mfa_amr"`, "confirm=delete"})

	apple := idp("apple")
	apple.Confirm = "delete"
	apple.Changes = []fieldChange{{Label: "Name", Now: "Apple"}}
	check("apple", render("idp", pageData{Title: "x", Org: org, IDPPage: apple}),
		[]string{`name="apple_team_id"`, `name="apple_private_key"`, "Services ID", "<dialog open", `name="confirm_idp"`,
			"<li>Name: <code>Apple</code></li>"},
		[]string{`name="client_secret"`})

	choose := render("idp_new", pageData{Title: "x", Org: org, NewIDP: &newIDP{Pool: pool, Types: idpTypeChoices}})
	check("choose", choose, []string{`href="/pools/pool-1/new-idp?type=github"`, "No login host serves this pool"}, []string{"<form method=\"post\""})
	form := render("idp_new", pageData{Title: "x", Org: org, CSRF: "tok", Error: "Bad.",
		NewIDP: &newIDP{Pool: pool, Form: idpForm{ID: "gh", Type: "github", Name: "GitHub", Scopes: "read:user"}, Callbacks: []string{callback}}})
	check("form", form, []string{`action="/pools/pool-1/idps"`, `name="type" value="github"`, `name="id" value="gh"`,
		`name="client_secret"`, `data-copy="` + callback + `"`}, []string{`name="issuer"`})
}
