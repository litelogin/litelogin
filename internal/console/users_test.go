package console

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

// TestUserPagesRender renders every user tab, with each dialog, and the
// users list and new-user form, so a template mistake fails here and not
// in a browser.
func TestUserPagesRender(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	org := &admin.Org{ID: "org-1", Name: "Acme", DefaultHost: "acme.login.test"}
	pool := &admin.Pool{ID: "pool-1", OrgID: "org-1", Name: "Customers", MFARequired: true}
	set := true
	user := &admin.User{ID: "user-9", PoolID: "pool-1", Email: "grace@acme.test", Status: "active", PasswordSet: &set,
		MFAEnabled: true, Version: 7}
	for _, tc := range []struct {
		tab, confirm, target string
		self                 bool
		want                 []string
	}{
		{"", "", "", false, []string{`action="/users/user-9/email-verified"`, `name="version" value="7"`, `value="true"`, "Set"}},
		{"security", "", "", false, []string{`action="/users/user-9/password"`, "Reset two-factor sign-in", "pk-1", "Phone"}},
		{"security", "mfa", "", false, []string{"<dialog open", `action="/users/user-9/mfa-reset"`}},
		{"security", "passkey", "pk-1", false, []string{`name="passkey" value="pk-1"`}},
		{"identities", "", "", false, []string{"GitHub", "gh-42", "confirm=unlink&amp;target=idp-1"}},
		{"identities", "unlink", "idp-1", false, []string{`name="idp" value="idp-1"`}},
		{"sessions", "revoke", "", true, []string{"Shop", "203.0.113.7", `action="/users/user-9/sessions/revoke"`, "including your session"}},
		{"danger", "disable", "", true, []string{`name="status" value="disabled"`, "so are you"}},
		{"danger", "delete", "", false, []string{`name="confirm_email"`, `action="/users/user-9/delete"`}},
	} {
		uv := &userView{User: user, Org: org, Pool: pool, Tab: tc.tab, Tabs: userTabs, Self: tc.self, HasPassword: true,
			Confirm: tc.confirm, Target: tc.target,
			Passkeys:   []admin.Passkey{{ID: "pk-1", Name: "Phone", RPID: "acme.login.test"}},
			Identities: []identityView{{Identity: admin.Identity{IDPID: "idp-1", Subject: "gh-42"}, Provider: "GitHub"}},
			Sessions:   []sessionView{{Session: admin.Session{ClientID: "client-1", IP: "203.0.113.7"}, App: "Shop"}},
		}
		var buf bytes.Buffer
		if err := tmpls["user"].ExecuteTemplate(&buf, "layout", pageData{Title: "x", User: uv, Org: org, CSRF: "tok", Admin: &adminView{}}); err != nil {
			t.Fatalf("tab %q: %v", tc.tab, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(buf.String(), w) {
				t.Errorf("tab %q (confirm %q) lacks %q", tc.tab, tc.confirm, w)
			}
		}
		if tc.confirm == "" && strings.Contains(buf.String(), "<dialog") {
			t.Errorf("tab %q opens a dialog unasked", tc.tab)
		}
	}

	var buf bytes.Buffer
	list := &usersList{Pool: pool, Query: "gr", Users: []admin.User{*user}, NextPage: "/orgs/org-1/users?cursor=x"}
	if err := tmpls["users"].ExecuteTemplate(&buf, "layout", pageData{Title: "Users", Org: org, Pools: []admin.Pool{*pool}, UserList: list}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`href="/users/user-9"`, `value="pool-1" selected`, `name="q" value="gr"`, "Next page"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("users page lacks %q", w)
		}
	}

	buf.Reset()
	d := pageData{Title: "New user", Org: org, Pools: []admin.Pool{*pool}, CSRF: "tok",
		Hosts:   []admin.Host{{Host: "acme.login.test"}},
		NewUser: &userForm{Pool: "pool-1", Email: "a@acme.test", Mode: "password", Host: "acme.login.test"}}
	if err := tmpls["user_new"].ExecuteTemplate(&buf, "layout", d); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`value="password" checked`, `value="acme.login.test" selected`, `value="a@acme.test"`} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("new user form lacks %q", w)
		}
	}
}

func TestUserTabs(t *testing.T) {
	srv := newTestServer(t)
	cookie := srv.signIn(t)
	if res := srv.get(t, "/users/user-1/nope", http.Header{"Cookie": {cookie}}); res.Code != http.StatusNotFound {
		t.Errorf("unknown tab: %d", res.Code)
	}
}
