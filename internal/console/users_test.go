package console

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/litelogin/litelogin/internal/admin"
)

// TestUserPagesRender renders every user tab, with each dialog, a pool's
// details, the org's Users page, the new-user and new-pool forms and the
// org's pools, so a template mistake fails here and not in a browser.
func TestUserPagesRender(t *testing.T) {
	tmpls, err := loadPages()
	if err != nil {
		t.Fatal(err)
	}
	org := &admin.Org{ID: "org-1", Name: "Acme", DefaultHost: "acme.login.test"}
	pool := &admin.Pool{ID: "pool-1", OrgID: "org-1", Name: "Customers", Status: "active", MFARequired: true, PasskeysEnabled: true, Version: 3}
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

	render := func(name string, d pageData) string {
		t.Helper()
		var buf bytes.Buffer
		if err := tmpls[name].ExecuteTemplate(&buf, "layout", d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return buf.String()
	}
	pool.Description, pool.CreatedAt = "Acme's customers", "2026-11-30T10:00:00Z"
	details := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tabs: poolTabs, Form: formFromPool(pool)}})
	for _, w := range []string{`data-copy="pool-1"`, `value="Acme&#39;s customers"`, `href="/pools/pool-1" aria-current="page"`, `href="/orgs/org-1/users?pool=pool-1"`,
		`action="/pools/pool-1/settings"`, `name="version" value="3"`, `name="mfa_required" checked`, `name="passkeys" checked`, `href="/pools/pool-1/danger"`} {
		if !strings.Contains(details, w) {
			t.Errorf("pool details lack %q", w)
		}
	}
	if strings.Contains(details, `name="registration" checked`) {
		t.Error("pool details check registration, which is off")
	}
	if strings.Contains(details, `href="/pools/pool-1/users"`) {
		t.Error("the pool still has a Users tab")
	}

	// The org's Users page: one pool, or a choice of pools.
	staff := admin.Pool{ID: "pool-2", OrgID: "org-1", Name: "Staff", Status: "active"}
	one := render("users", pageData{Title: "x", Org: org, UserList: &orgUsersView{Pool: pool, Query: "gr",
		Users: []admin.User{*user}, NextPage: "/orgs/org-1/users?cursor=x&pool=pool-1"}})
	for _, w := range []string{"<h1>Users</h1>", `href="/users/user-9"`, `action="/orgs/org-1/users"`, `name="pool" value="pool-1"`,
		`name="q" value="gr"`, "Next page", `href="/pools/pool-1/users/new"`} {
		if !strings.Contains(one, w) {
			t.Errorf("users page lacks %q", w)
		}
	}
	if strings.Contains(one, "<select") || strings.Contains(one, "console's admins") {
		t.Error("the users page offers a choice of one pool, or says its users are admins")
	}
	if admins := render("users", pageData{Title: "x", Org: org, UserList: &orgUsersView{Pool: pool, Admins: true}}); !strings.Contains(admins, "console's admins") {
		t.Error("the console org's users page doesn't say they're the admins")
	}
	two := render("users", pageData{Title: "x", Org: org, UserList: &orgUsersView{Pool: &staff, Pools: []admin.Pool{*pool, staff}}})
	for _, w := range []string{`<select name="pool" data-autosubmit>`, `<option value="pool-2" selected>Staff</option>`,
		`href="/pools/pool-2/users/new"`, "Staff has no users yet."} {
		if !strings.Contains(two, w) {
			t.Errorf("users page with two pools lacks %q", w)
		}
	}
	if none := render("users", pageData{Title: "x", Org: org, UserList: &orgUsersView{}}); !strings.Contains(none, `href="/orgs/org-1/pools/new"`) ||
		strings.Contains(none, "New user") {
		t.Errorf("users page without pools:\n%s", none)
	}
	if got := usersPath("org-1", "pool-1", url.Values{"q": {"gr"}, "cursor": {""}, "pool": {"other"}}); got != "/orgs/org-1/users?pool=pool-1&q=gr" {
		t.Errorf("usersPath = %q", got)
	}

	if strings.Contains(details, "hx-trigger") || strings.Contains(details, "<dialog") || strings.Contains(details, "Delete pool") {
		t.Error("an active pool's details poll, open a dialog or offer to delete it")
	}

	// The Danger zone: Delete, or disabled with the reason while the pool
	// is in use. Asked to confirm: the dialog. A save that crossed another
	// admin's, on Details: what they changed.
	danger := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tab: "danger", Tabs: poolTabs}})
	for _, w := range []string{`href="/pools/pool-1/danger" aria-current="page"`, `href="/pools/pool-1/danger?confirm=delete"`} {
		if !strings.Contains(danger, w) {
			t.Errorf("pool danger zone lacks %q", w)
		}
	}
	if strings.Contains(danger, `action="/pools/pool-1/settings"`) || strings.Contains(danger, "<dialog") {
		t.Error("the danger zone shows the settings or opens a dialog unasked")
	}
	inUse := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tab: "danger", Tabs: poolTabs,
		InUse: "1 application and 1 login host use this pool"}})
	for _, w := range []string{"disabled", "1 application and 1 login host use this pool"} {
		if !strings.Contains(inUse, w) {
			t.Errorf("pool in use lacks %q", w)
		}
	}
	if strings.Contains(inUse, "confirm=delete") {
		t.Error("a pool in use offers to delete it")
	}
	conflict := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tabs: poolTabs,
		Form: formFromPool(pool), Changes: []fieldChange{{"Name", "Staff"}}}})
	if !strings.Contains(conflict, "Name: <code>Staff</code>") {
		t.Error("the details don't show what another admin changed")
	}
	confirm := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: pool, Org: org, Tab: "danger", Tabs: poolTabs, Confirm: "delete"}})
	if !strings.Contains(confirm, "<dialog open") || !strings.Contains(confirm, `action="/pools/pool-1/delete"`) ||
		!strings.Contains(confirm, `<a href="/pools/pool-1/danger">Cancel</a>`) {
		t.Error("no delete dialog")
	}

	// Deleting: no settings, and a status box that polls until the pool
	// is gone.
	deleting := *pool
	deleting.Status = "deleting"
	for _, tab := range []string{"", "idps", "danger"} {
		page := render("pool", pageData{Title: "x", Org: org, PoolPage: &poolView{Pool: &deleting, Org: org, Tab: tab, Tabs: poolTabs}})
		if !strings.Contains(page, `hx-get="/pools/pool-1/status?org=org-1" hx-trigger="every 5s"`) ||
			strings.Contains(page, `action="/pools/pool-1/settings"`) || strings.Contains(page, "Delete pool") {
			t.Errorf("deleting pool, tab %q:\n%s", tab, page)
		}
	}
	var buf bytes.Buffer
	if err := tmpls["pool"].ExecuteTemplate(&buf, "pool-status", pageData{Org: org}); err != nil {
		t.Fatal(err)
	}
	if gone := buf.String(); strings.Contains(gone, "hx-trigger") || !strings.Contains(gone, `href="/orgs/org-1/pools"`) {
		t.Errorf("deleted pool's status:\n%s", gone)
	}

	form := render("user_new", pageData{Title: "New user", Org: org, PoolPage: &poolView{Pool: pool, Org: org}, CSRF: "tok",
		Hosts:   []admin.Host{{Host: "acme.login.test"}},
		NewUser: &userForm{Email: "a@acme.test", Mode: "password", Host: "acme.login.test"}})
	for _, w := range []string{`action="/pools/pool-1/users"`, `value="password" checked`, `value="acme.login.test" selected`, `value="a@acme.test"`} {
		if !strings.Contains(form, w) {
			t.Errorf("new user form lacks %q", w)
		}
	}
	if strings.Contains(form, `name="pool"`) {
		t.Error("the new user form still picks a pool")
	}
	newPool := render("pool_new", pageData{Title: "New user pool", Org: org, CSRF: "tok", Error: "Name is required.",
		NewPool: &poolForm{Description: "Staff", MFARequired: true, Passkeys: true}})
	for _, w := range []string{`action="/orgs/org-1/pools"`, `value="Staff"`, `name="mfa_required" checked`, `name="passkeys" checked`, "Name is required."} {
		if !strings.Contains(newPool, w) {
			t.Errorf("new pool form lacks %q", w)
		}
	}
	if strings.Contains(newPool, `name="registration" checked`) {
		t.Error("new pool form checks registration it was sent without")
	}
	orgPage := render("org", pageData{Title: "Acme", Org: org, OrgTab: "pools", Pools: []admin.Pool{*pool}})
	for _, w := range []string{`href="/orgs/org-1/pools/new"`, `<a href="/pools/pool-1">Customers</a>`} {
		if !strings.Contains(orgPage, w) {
			t.Errorf("org page lacks %q", w)
		}
	}
}

func TestPoolInUse(t *testing.T) {
	for _, c := range []struct {
		apps, hosts int
		want        string
	}{
		{0, 0, ""},
		{0, 1, "1 login host uses this pool"},
		{1, 1, "1 application and 1 login host use this pool"},
		{2, 0, "2 applications use this pool"},
	} {
		if got := inUse(c.apps, c.hosts); !strings.HasPrefix(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("inUse(%d, %d) = %q, want %q…", c.apps, c.hosts, got, c.want)
		}
	}
}

func TestUserAndPoolTabs(t *testing.T) {
	srv := newTestServer(t)
	cookie := srv.signIn(t)
	for _, path := range []string{"/users/user-1/nope", "/pools/pool-1/nope"} {
		if res := srv.get(t, path, http.Header{"Cookie": {cookie}}); res.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, res.Code)
		}
	}
}
