package e2e

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/console"
	"github.com/litelogin/litelogin/internal/crypto"
	"github.com/litelogin/litelogin/internal/email"
	"github.com/litelogin/litelogin/internal/httpx"
	"github.com/litelogin/litelogin/internal/secretbox"
	"github.com/litelogin/litelogin/internal/store"
)

// TestConsoleSignIn signs in to the admin console through LiteLogin: the
// harness's org is the console org, and its user an admin.
func TestConsoleSignIn(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Another org, which the console manages.
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	err := h.st.CreateOrgWithHost(ctx, acme, &store.Pool{ID: crypto.NewID(), Name: "Default"},
		&store.LoginHost{Host: "acme.login.test", HostSettings: store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}})
	if err != nil {
		t.Fatal(err)
	}

	c := startConsole(t, h)
	ts, browser, noFollow, signIn := c.srv, c.browser, c.noFollow, c.signIn

	// Signing in comes back to the page asked for.
	page := signIn(t, "/orgs/"+acme.ID)
	if page.status != http.StatusOK || !strings.Contains(page.body, "<h1>Applications") ||
		!strings.Contains(page.body, `<span class="switcher-name">Acme</span>`) || !strings.Contains(page.body, h.user.Email) {
		t.Fatalf("org page after signing in: %d\n%s", page.status, page.body)
	}
	// There's no list of orgs: /orgs goes home, which opens the last org
	// viewed, and the switcher lists every org.
	orgs := fetch(t, browser, http.MethodGet, ts.URL+"/orgs", nil)
	if !strings.Contains(orgs.body, `<span class="switcher-name">Acme</span>`) || !strings.Contains(orgs.body, ">"+h.org.Name+"</a>") ||
		!strings.Contains(orgs.body, `href="/orgs/new"`) {
		t.Fatalf("home:\n%s", orgs.body)
	}

	// Signing out ends the console session, then the login host's.
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(orgs.body)
	if csrf == nil {
		t.Fatal("no sign-out form")
	}
	confirm := fetch(t, browser, http.MethodPost, ts.URL+"/logout", url.Values{"csrf": {csrf[1]}})
	if !strings.Contains(confirm.body, `action="/logout"`) {
		t.Fatalf("expected the login host's sign-out page, got %d:\n%s", confirm.status, confirm.body)
	}
	done := fetch(t, browser, http.MethodPost, h.issuer+"/logout", hiddenFields(confirm.body))
	if !strings.Contains(done.body, "You're signed out") {
		t.Fatalf("after signing out: %d\n%s", done.status, done.body)
	}
	if res := fetch(t, noFollow, http.MethodGet, ts.URL+"/orgs", nil); res.status != http.StatusSeeOther ||
		!strings.HasPrefix(res.location, "/login") {
		t.Fatalf("console after signing out: %d %q", res.status, res.location)
	}

	// A code for another client is refused, even with the console's own
	// state and redirect URI: the console redeems it as itself.
	other, _ := h.newClient(t, "Other", "confidential", []string{ts.URL + "/callback"}, nil)
	start := fetch(t, noFollow, http.MethodGet, ts.URL+"/login", nil)
	authz, _ := url.Parse(start.location)
	q := authz.Query()
	q.Set("client_id", other.ID)
	authz.RawQuery = q.Encode()
	loginPage := fetch(t, browser, http.MethodGet, authz.String(), nil)
	form := hiddenFields(loginPage.body)
	form.Set("email", h.user.Email)
	form.Set("password", userPassword)
	if res := fetch(t, browser, http.MethodPost, h.issuer+"/login", form); res.status != http.StatusBadRequest ||
		!strings.Contains(res.body, "Sign-in failed") {
		t.Fatalf("another client's code: %d\n%s", res.status, res.body)
	}

	// The browser is still signed in on the login host (it signed in for
	// the other client), so signing in to the console again is single
	// sign-on. Disabling the admin then ends their console session at
	// once.
	if page := fetch(t, browser, http.MethodGet, ts.URL+"/", nil); page.status != http.StatusOK || !strings.Contains(page.body, "<h1>Applications") {
		t.Fatalf("signing in again: %d\n%s", page.status, page.body)
	}
	if _, err := h.st.DisableUser(ctx, h.user.ID); err != nil {
		t.Fatal(err)
	}
	if res := fetch(t, noFollow, http.MethodGet, ts.URL+"/orgs", nil); res.status != http.StatusSeeOther {
		t.Fatalf("console after disabling the admin: %d", res.status)
	}
}

// testConsole is the console, over TLS on 127.0.0.1 (which the test
// certificate covers), signing in through the harness's org.
type testConsole struct {
	srv               *httptest.Server
	browser, noFollow *http.Client
	// mail records what the console's service emails, such as invites.
	mail *email.Recorder
	// signIn opens path on the console, and signs in at the login host.
	signIn func(t *testing.T, path string) response
}

func startConsole(t *testing.T, h *harness) *testConsole {
	t.Helper()
	srv := &console.Server{Store: h.st, Issuer: h.issuer, HTTP: h.rpHTTP}
	var handler http.Handler // once the server knows its URL
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	ts.StartTLS()
	t.Cleanup(ts.Close)
	base, _ := url.Parse(ts.URL)
	cursor, _ := admin.NewCursorSigner(bytes.Repeat([]byte("k"), 32))
	srv.URL = base
	mail := &email.Recorder{}
	secrets, err := secretbox.NewLocal(secretbox.LocalDevKey[:])
	if err != nil {
		t.Fatal(err)
	}
	srv.Service = &admin.Service{Store: h.st, Cursor: cursor, DefaultHostDomain: "login.test", Email: mail, Secrets: secrets,
		CustomHostTarget: "routing.cloudfront.test",
		Hasher:           crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})}
	client, secret := h.newClient(t, "Console", "confidential", []string{ts.URL + "/callback"}, []string{ts.URL + "/signed-out"})
	// The secret comes from a source read at every exchange, as SSM is in
	// Lambda: an old one in ClientSecret isn't used.
	var secretReads atomic.Int64
	srv.ClientID, srv.ClientSecret = client.ID, "not-the-secret"
	srv.SecretSource = func(context.Context) (string, error) { secretReads.Add(1); return secret, nil }
	t.Cleanup(func() {
		if secretReads.Load() == 0 {
			t.Error("the secret source was never read")
		}
	})
	handler = httpx.SecurityHeaders(srv.Handler())

	jar, _ := cookiejar.New(nil)
	c := &testConsole{
		srv:     ts,
		mail:    mail,
		browser: &http.Client{Transport: h.base, Jar: jar, Timeout: 10 * time.Second},
		noFollow: &http.Client{Transport: h.base, Jar: jar, Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	c.signIn = func(t *testing.T, path string) response {
		t.Helper()
		loginPage := fetch(t, c.browser, http.MethodGet, ts.URL+path, nil)
		if !strings.Contains(loginPage.body, `action="/login"`) {
			t.Fatalf("expected the login host's sign-in page, got %d:\n%s", loginPage.status, loginPage.body)
		}
		form := hiddenFields(loginPage.body)
		form.Set("email", h.user.Email)
		form.Set("password", userPassword)
		return fetch(t, c.browser, http.MethodPost, h.issuer+"/login", form)
	}
	return c
}

// TestConsoleApplications creates, changes and deletes an application
// through the console's pages, as a browser without JavaScript would.
func TestConsoleApplications(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	pool := &store.Pool{ID: crypto.NewID(), Name: "Default"}
	settings := store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}
	if err := h.st.CreateOrgWithHost(ctx, acme, pool, &store.LoginHost{Host: "acme.login.test", HostSettings: settings}); err != nil {
		t.Fatal(err)
	}
	second := &store.LoginHost{Host: "acme2.login.test", OrgID: acme.ID, PoolID: pool.ID, Type: store.HostTypeDefault, HostSettings: settings}
	if err := h.st.CreateHost(ctx, second); err != nil {
		t.Fatal(err)
	}
	c := startConsole(t, h)
	base := c.srv.URL
	csrfRE := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	page := c.signIn(t, "/orgs/"+acme.ID+"/apps/new")
	if page.status != http.StatusOK || !strings.Contains(page.body, "<h1>New application") {
		t.Fatalf("new application page: %d\n%s", page.status, page.body)
	}
	csrf := csrfRE.FindStringSubmatch(page.body)[1]
	post := func(t *testing.T, path string, form url.Values) response {
		t.Helper()
		form.Set("csrf", csrf)
		return fetch(t, c.browser, http.MethodPost, base+path, form)
	}

	// A form that isn't valid comes back with what's wrong, as typed.
	app := url.Values{"name": {"Shop"}, "client_type": {"confidential"}, "host": {"acme.login.test"},
		"redirect_uris": {"http://shop.example/callback"}}
	res := post(t, "/orgs/"+acme.ID+"/apps", app)
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "must use https") ||
		!strings.Contains(res.body, "http://shop.example/callback</textarea>") {
		t.Fatalf("invalid application: %d\n%s", res.status, res.body)
	}

	// Creating it shows the secret once.
	app.Set("redirect_uris", "https://shop.example/callback\nhttps://shop.example/cb2")
	res = post(t, "/orgs/"+acme.ID+"/apps", app)
	secret := regexp.MustCompile(`<code>([A-Za-z0-9_-]{43})</code>`).FindStringSubmatch(res.body)
	if res.status != http.StatusOK || secret == nil || !strings.Contains(res.body, "won't be shown again") {
		t.Fatalf("created application: %d\n%s", res.status, res.body)
	}
	clients, err := h.st.ListClients(ctx, acme.ID)
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients %v %v", clients, err)
	}
	id := clients[0].ID
	if clients[0].ClientSecretHash != crypto.HashToken(secret[1]) {
		t.Fatal("the secret shown isn't the client's")
	}
	if p := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/credentials", nil); strings.Contains(p.body, secret[1]) {
		t.Fatal("the secret was shown again")
	}

	// Settings save, and a save that crosses another admin's change shows
	// what changed instead of overwriting it.
	settingsPage := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/settings", nil)
	form := url.Values{"version": {versionField(t, settingsPage.body)}, "name": {"Shop"}, "description": {"The shop"},
		"redirect_uris": {"https://shop.example/callback"}, "token_endpoint_auth_method": {"client_secret_post"},
		"require_pkce": {"on"}, "refresh_tokens": {"on"}, "scope_email": {"on"}}
	if res := post(t, "/apps/"+id+"/settings", form); res.status != http.StatusOK || !strings.Contains(res.body, "Saved.") {
		t.Fatalf("save settings: %d\n%s", res.status, res.body)
	}
	form.Set("name", "Shop (stale)")
	res = post(t, "/apps/"+id+"/settings", form)
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Another admin saved") ||
		!strings.Contains(res.body, "Name: <code>Shop</code>") || !strings.Contains(res.body, `value="Shop (stale)"`) {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}
	form.Set("version", versionField(t, res.body))
	if res := post(t, "/apps/"+id+"/settings", form); res.status != http.StatusOK {
		t.Fatalf("saving over the change: %d\n%s", res.status, res.body)
	}
	got, _ := h.st.GetClient(ctx, id)
	if got.Name != "Shop (stale)" || got.Description != "The shop" || got.TokenEndpointAuthMethod != "client_secret_post" ||
		len(got.RedirectURIs) != 1 {
		t.Fatalf("saved client %+v", got)
	}

	// Tokens: one tab's save doesn't touch another's settings.
	tokens := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/tokens", nil)
	res = post(t, "/apps/"+id+"/tokens", url.Values{"version": {versionField(t, tokens.body)}, "access_token_ttl": {"600"},
		"id_token_ttl": {"600"}, "refresh_token_ttl": {"3600"}, "refresh_family_ttl": {"600"}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "refresh_family_ttl must be at least") {
		t.Fatalf("invalid lifetimes: %d\n%s", res.status, res.body)
	}
	res = post(t, "/apps/"+id+"/tokens", url.Values{"version": {versionField(t, tokens.body)}, "access_token_ttl": {"600"},
		"id_token_ttl": {"600"}, "refresh_token_ttl": {"3600"}, "refresh_family_ttl": {"7200"}})
	if got, _ := h.st.GetClient(ctx, id); res.status != http.StatusOK || got.AccessTokenTTL != 600 || got.Name != "Shop (stale)" {
		t.Fatalf("save lifetimes: %d %+v", res.status, got)
	}

	// Rotating the secret shows the new one once.
	creds := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/credentials?confirm=rotate", nil)
	res = post(t, "/apps/"+id+"/secret", url.Values{"version": {versionField(t, creds.body)}})
	rotated := regexp.MustCompile(`<code>([A-Za-z0-9_-]{43})</code>`).FindStringSubmatch(res.body)
	if got, _ := h.st.GetClient(ctx, id); rotated == nil || rotated[1] == secret[1] || got.ClientSecretHash != crypto.HashToken(rotated[1]) {
		t.Fatalf("rotate: %d\n%s", res.status, res.body)
	}

	// Login hosts: the only one can't be removed; with a second it can.
	hosts := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/hosts", nil)
	if !strings.Contains(hosts.body, "can't be removed") || !strings.Contains(hosts.body, `<option value="acme2.login.test">`) {
		t.Fatalf("hosts tab:\n%s", hosts.body)
	}
	if res := post(t, "/apps/"+id+"/hosts/remove", url.Values{"host": {"acme.login.test"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "only login host") {
		t.Fatalf("removing the last host: %d\n%s", res.status, res.body)
	}
	if res := post(t, "/apps/"+id+"/hosts/add", url.Values{"host": {"acme2.login.test"}}); res.status != http.StatusOK {
		t.Fatalf("add host: %d\n%s", res.status, res.body)
	}
	if res := post(t, "/apps/"+id+"/hosts/remove", url.Values{"host": {"acme.login.test"}}); res.status != http.StatusOK ||
		strings.Contains(res.body, "<code>acme.login.test</code>") {
		t.Fatalf("remove host: %d\n%s", res.status, res.body)
	}
	// A host of another org isn't added.
	if res := post(t, "/apps/"+id+"/hosts/add", url.Values{"host": {loginHost}}); res.status != http.StatusUnprocessableEntity {
		t.Fatalf("another org's host: %d\n%s", res.status, res.body)
	}

	// Disable, enable, and delete once the name is typed.
	danger := fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/danger?confirm=disable", nil)
	post(t, "/apps/"+id+"/status", url.Values{"version": {versionField(t, danger.body)}, "status": {"disabled"}})
	if got, _ := h.st.GetClient(ctx, id); got.Status != store.ClientDisabled {
		t.Fatalf("status after disabling: %s", got.Status)
	}
	danger = fetch(t, c.browser, http.MethodGet, base+"/apps/"+id+"/danger", nil)
	post(t, "/apps/"+id+"/status", url.Values{"version": {versionField(t, danger.body)}, "status": {"active"}})
	if got, _ := h.st.GetClient(ctx, id); got.Status != store.ClientActive {
		t.Fatalf("status after enabling: %s", got.Status)
	}
	if res := post(t, "/apps/"+id+"/delete", url.Values{"confirm_name": {"Shop"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("delete with the wrong name: %d\n%s", res.status, res.body)
	}
	res = post(t, "/apps/"+id+"/delete", url.Values{"confirm_name": {"Shop (stale)"}})
	if _, err := h.st.GetClient(ctx, id); res.status != http.StatusOK || !strings.Contains(res.body, "The application was deleted.") ||
		!errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete: %d %v\n%s", res.status, err, res.body)
	}
}

// TestConsoleUsers creates, finds, changes and deletes users through the
// console's pages, as a browser without JavaScript would.
func TestConsoleUsers(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	pool := &store.Pool{ID: crypto.NewID(), Name: "Customers"}
	if err := h.st.CreateOrgWithHost(ctx, acme, pool,
		&store.LoginHost{Host: "acme.login.test", HostSettings: store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}}); err != nil {
		t.Fatal(err)
	}
	c := startConsole(t, h)
	base := c.srv.URL
	page := c.signIn(t, "/pools/"+pool.ID+"/users/new")
	if page.status != http.StatusOK || !strings.Contains(page.body, "<h1>New user") {
		t.Fatalf("new user page: %d\n%s", page.status, page.body)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)[1]
	post := func(t *testing.T, path string, form url.Values) response {
		t.Helper()
		form.Set("csrf", csrf)
		return fetch(t, c.browser, http.MethodPost, base+path, form)
	}
	get := func(t *testing.T, path string) response {
		t.Helper()
		return fetch(t, c.browser, http.MethodGet, base+path, nil)
	}

	// A form that isn't valid comes back with what's wrong, as typed, but
	// never with the password.
	res := post(t, "/pools/"+pool.ID+"/users", url.Values{"email": {"grace@acme.test"},
		"mode": {"password"}, "password": {"short"}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "at least 8 characters") ||
		!strings.Contains(res.body, `value="grace@acme.test"`) || strings.Contains(res.body, `value="short"`) {
		t.Fatalf("invalid user: %d\n%s", res.status, res.body)
	}
	// A pool that doesn't exist is a page that doesn't.
	if res := post(t, "/pools/"+crypto.NewID()+"/users", url.Values{"email": {"x@acme.test"},
		"mode": {"password"}, "password": {"long enough"}}); res.status != http.StatusNotFound {
		t.Fatalf("no such pool: %d\n%s", res.status, res.body)
	}

	// With a password, and by invitation.
	res = post(t, "/pools/"+pool.ID+"/users", url.Values{"email": {"Grace@acme.test"},
		"mode": {"password"}, "password": {"long enough"}, "email_verified": {"on"}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "The user was created.") || !strings.Contains(res.body, "grace@acme.test") {
		t.Fatalf("create user: %d\n%s", res.status, res.body)
	}
	res = post(t, "/pools/"+pool.ID+"/users", url.Values{"email": {"alan@acme.test"}, "mode": {"invite"}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "emailed an invite") {
		t.Fatalf("invite user: %d\n%s", res.status, res.body)
	}
	if m := c.mail.Messages(); len(m) != 1 || m[0].To != "alan@acme.test" || !strings.Contains(m[0].Text, "https://acme.login.test/") {
		t.Fatalf("invite email %+v", m)
	}

	// The org page links to the pool. The org's Users page searches the
	// pool's users by the start of the email; the pool's old Users tab
	// redirects there, keeping the search.
	if org := get(t, "/orgs/"+acme.ID+"/pools"); !strings.Contains(org.body, `<a href="/pools/`+pool.ID+`">Customers</a>`) {
		t.Fatalf("org page:\n%s", org.body)
	}
	if details := get(t, "/pools/"+pool.ID); details.status != http.StatusOK || !strings.Contains(details.body, "<h1>Customers") ||
		!strings.Contains(details.body, `data-copy="`+pool.ID+`"`) {
		t.Fatalf("pool details: %d\n%s", details.status, details.body)
	}
	list := get(t, "/orgs/"+acme.ID+"/users?q=GR")
	if !strings.Contains(list.body, "grace@acme.test") || strings.Contains(list.body, "alan@acme.test") ||
		!strings.Contains(list.body, `name="pool" value="`+pool.ID+`"`) {
		t.Fatalf("search:\n%s", list.body)
	}
	if old := get(t, "/pools/"+pool.ID+"/users?q=GR"); old.status != http.StatusOK || old.body != list.body {
		t.Fatalf("the pool's old Users tab: %d\n%s", old.status, old.body)
	}
	id := regexp.MustCompile(`href="/users/([^"/]+)">grace@`).FindStringSubmatch(list.body)
	if id == nil {
		t.Fatalf("no link to the user:\n%s", list.body)
	}
	userPath := "/users/" + id[1]

	// Email verification saves with the version, and a stale one fails.
	profile := get(t, userPath)
	if !strings.Contains(profile.body, "(verified)") {
		t.Fatalf("profile:\n%s", profile.body)
	}
	version := versionField(t, profile.body)
	if res := post(t, userPath+"/email-verified", url.Values{"version": {version}, "email_verified": {"false"}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, "(not verified)") {
		t.Fatalf("unverify: %d\n%s", res.status, res.body)
	}
	if res := post(t, userPath+"/email-verified", url.Values{"version": {version}, "email_verified": {"true"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "Another admin changed this user") {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}

	// A new password signs the user out everywhere.
	before, _ := h.st.GetUser(ctx, id[1])
	security := get(t, userPath+"/security")
	if res := post(t, userPath+"/password", url.Values{"version": {versionField(t, security.body)},
		"password": {"another one"}, "password_again": {"another two"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "The passwords don&#39;t match.") {
		t.Fatalf("mismatched passwords: %d\n%s", res.status, res.body)
	}
	res = post(t, userPath+"/password", url.Values{"version": {versionField(t, security.body)},
		"password": {"another one"}, "password_again": {"another one"}})
	after, _ := h.st.GetUser(ctx, id[1])
	if res.status != http.StatusOK || !strings.Contains(res.body, "The password was set") ||
		after.PasswordHash == before.PasswordHash || after.AuthVersion == before.AuthVersion {
		t.Fatalf("set password: %d\n%s", res.status, res.body)
	}

	// Signing out everywhere, from the sessions tab.
	if s := get(t, userPath+"/sessions?confirm=revoke"); !strings.Contains(s.body, "<dialog open") {
		t.Fatalf("sessions tab:\n%s", s.body)
	}
	res = post(t, userPath+"/sessions/revoke", url.Values{})
	if again, _ := h.st.GetUser(ctx, id[1]); res.status != http.StatusOK || again.AuthVersion == after.AuthVersion {
		t.Fatalf("revoke: %d\n%s", res.status, res.body)
	}

	// Disable, enable, and delete once the email is typed.
	post(t, userPath+"/status", url.Values{"status": {"disabled"}})
	if got, _ := h.st.GetUser(ctx, id[1]); got.Status != store.UserDisabled {
		t.Fatalf("status after disabling: %s", got.Status)
	}
	post(t, userPath+"/status", url.Values{"status": {"active"}})
	if got, _ := h.st.GetUser(ctx, id[1]); got.Status != store.UserActive {
		t.Fatalf("status after enabling: %s", got.Status)
	}
	if res := post(t, userPath+"/delete", url.Values{"confirm_email": {"alan@acme.test"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("delete with the wrong email: %d\n%s", res.status, res.body)
	}
	res = post(t, userPath+"/delete", url.Values{"confirm_email": {"grace@acme.test"}})
	if _, err := h.st.GetUser(ctx, id[1]); res.status != http.StatusOK || !strings.Contains(res.body, "The user was deleted.") ||
		!errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete: %d %v\n%s", res.status, err, res.body)
	}

	// A user of another org is reachable too: every console admin is an
	// operator. A user that doesn't exist isn't.
	if res := get(t, "/users/"+h.user.ID); res.status != http.StatusOK || !strings.Contains(res.body, "This is you.") {
		t.Fatalf("the admin's own page: %d\n%s", res.status, res.body)
	}
	if res := get(t, "/users/"+crypto.NewID()); res.status != http.StatusNotFound {
		t.Fatalf("no such user: %d", res.status)
	}
}

// TestConsolePools creates a user pool from the org page, changes its
// settings and deletes it.
func TestConsolePools(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	if err := h.st.CreateOrgWithHost(ctx, acme, &store.Pool{ID: crypto.NewID(), Name: "Customers"},
		&store.LoginHost{Host: "acme.login.test", HostSettings: store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}}); err != nil {
		t.Fatal(err)
	}
	c := startConsole(t, h)
	org := c.signIn(t, "/orgs/"+acme.ID+"/pools")
	if !strings.Contains(org.body, `href="/orgs/`+acme.ID+`/pools/new"`) {
		t.Fatalf("org page has no New pool button:\n%s", org.body)
	}
	page := fetch(t, c.browser, http.MethodGet, c.srv.URL+"/orgs/"+acme.ID+"/pools/new", nil)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)
	if page.status != http.StatusOK || csrf == nil || !strings.Contains(page.body, "<h1>New user pool") {
		t.Fatalf("new pool page: %d\n%s", page.status, page.body)
	}
	post := func(form url.Values) response {
		form.Set("csrf", csrf[1])
		return fetch(t, c.browser, http.MethodPost, c.srv.URL+"/orgs/"+acme.ID+"/pools", form)
	}

	// A form that isn't valid comes back with what's wrong, as typed.
	res := post(url.Values{"name": {"  "}, "description": {"Acme's staff"}, "mfa_required": {"on"}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Name is required") ||
		!strings.Contains(res.body, `value="Acme&#39;s staff"`) || !strings.Contains(res.body, `name="mfa_required" checked`) {
		t.Fatalf("invalid pool: %d\n%s", res.status, res.body)
	}

	// Creating it shows the new pool's details.
	res = post(url.Values{"name": {"Staff"}, "description": {"Acme's staff"}, "mfa_required": {"on"}, "passkeys": {"on"}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "<h1>Staff") || !strings.Contains(res.body, "The user pool was created.") {
		t.Fatalf("create pool: %d\n%s", res.status, res.body)
	}
	pools, err := h.st.ListPools(ctx, acme.ID)
	if err != nil || len(pools) != 2 {
		t.Fatalf("pools %+v %v", pools, err)
	}
	var staff, customers store.Pool
	for _, p := range pools {
		if p.Name == "Staff" {
			staff = p
		} else {
			customers = p
		}
	}
	if !staff.MFARequired || staff.RequireEmailVerified || staff.Description != "Acme's staff" || staff.RegistrationEnabled || !staff.PasskeysEnabled {
		t.Fatalf("created pool %+v", staff)
	}
	get := func(path string) response { return fetch(t, c.browser, http.MethodGet, c.srv.URL+path, nil) }
	postTo := func(path string, form url.Values) response {
		form.Set("csrf", csrf[1])
		return fetch(t, c.browser, http.MethodPost, c.srv.URL+path, form)
	}

	// Settings save with the version; a stale save shows what changed.
	details := get("/pools/" + staff.ID)
	version := versionField(t, details.body)
	settings := url.Values{"version": {version}, "name": {"Staff"}, "description": {"Employees"}, "require_email_verified": {"on"},
		"registration": {"on"}}
	if res := postTo("/pools/"+staff.ID+"/settings", settings); res.status != http.StatusOK || !strings.Contains(res.body, "Saved.") {
		t.Fatalf("save pool: %d\n%s", res.status, res.body)
	}
	if got, _ := h.st.GetPool(ctx, staff.ID); got.Description != "Employees" || !got.RequireEmailVerified || got.MFARequired ||
		!got.RegistrationEnabled || got.PasskeysEnabled {
		t.Fatalf("saved pool %+v", got)
	}
	settings.Set("name", "Workers")
	res = postTo("/pools/"+staff.ID+"/settings", settings)
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Another admin saved this pool") ||
		!strings.Contains(res.body, `value="Workers"`) {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}

	// The default pool serves the org's login host, so it can't be
	// deleted, and its Danger zone says why.
	if res := get("/pools/" + customers.ID); strings.Contains(res.body, "Delete pool") {
		t.Fatalf("pool details offer to delete it:\n%s", res.body)
	}
	if res := get("/pools/" + customers.ID + "/danger"); !strings.Contains(res.body, "1 login host uses this pool") ||
		strings.Contains(res.body, "confirm=delete") {
		t.Fatalf("pool in use:\n%s", res.body)
	}
	if res := postTo("/pools/"+customers.ID+"/delete", url.Values{"confirm_name": {"Customers"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "still uses this pool") {
		t.Fatalf("deleting a pool in use: %d\n%s", res.status, res.body)
	}

	// Deleting needs the name typed, then shows the deletion polling
	// until the Worker is done.
	if res := postTo("/pools/"+staff.ID+"/delete", url.Values{"confirm_name": {"staff"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("delete with the wrong name: %d\n%s", res.status, res.body)
	}
	res = postTo("/pools/"+staff.ID+"/delete", url.Values{"confirm_name": {"Staff"}})
	if res.status != http.StatusOK || !strings.Contains(res.body, `hx-trigger="every 5s"`) || strings.Contains(res.body, `action="/pools/`+staff.ID+`/settings"`) {
		t.Fatalf("delete: %d\n%s", res.status, res.body)
	}
	statusPath := "/pools/" + staff.ID + "/status?org=" + acme.ID
	if res := get(statusPath); !strings.Contains(res.body, `hx-trigger="every 5s"`) || strings.Contains(res.body, "<html") {
		t.Fatalf("status while deleting:\n%s", res.body)
	}
	if _, err := h.st.DeletePoolUsers(ctx, staff.ID, 100); err != nil {
		t.Fatal(err)
	}
	if err := h.st.DeletePool(ctx, staff.ID); err != nil {
		t.Fatal(err)
	}
	if res := get(statusPath); strings.Contains(res.body, "hx-trigger") || !strings.Contains(res.body, "The pool and its users were deleted.") ||
		!strings.Contains(res.body, `href="/orgs/`+acme.ID+`/pools"`) {
		t.Fatalf("status once deleted:\n%s", res.body)
	}
}

// TestConsoleOrgs creates an org, changes its settings, and suspends and
// reactivates it, through the console's pages. The console's own org
// can't be suspended there.
func TestConsoleOrgs(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := startConsole(t, h)
	page := c.signIn(t, "/orgs/new")
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)
	if page.status != http.StatusOK || csrf == nil || !strings.Contains(page.body, "<h1>New org") {
		t.Fatalf("new org page: %d\n%s", page.status, page.body)
	}
	get := func(path string) response { return fetch(t, c.browser, http.MethodGet, c.srv.URL+path, nil) }
	post := func(path string, form url.Values) response {
		form.Set("csrf", csrf[1])
		return fetch(t, c.browser, http.MethodPost, c.srv.URL+path, form)
	}
	// Before any org is viewed, home is the console's own org, whose
	// switcher creates orgs.
	if res := get("/"); !strings.Contains(res.body, `<span class="switcher-name">`+h.org.Name+`</span>`) ||
		!strings.Contains(res.body, `<a href="/orgs/new">Create org</a>`) {
		t.Fatalf("home has no Create org:\n%s", res.body)
	}

	// The console's host label is reserved; the form comes back as typed.
	res := post("/orgs", url.Values{"name": {"Acme"}, "host_label": {"console"}, "passkeys": {"on"}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "admin console") ||
		!strings.Contains(res.body, `name="host_label" value="console"`) || !strings.Contains(res.body, `name="passkeys" checked`) {
		t.Fatalf("reserved label: %d\n%s", res.status, res.body)
	}

	// Creating it makes the org, its default pool and its login host.
	res = post("/orgs", url.Values{"name": {"Acme"}, "description": {"Acme Corp"}, "host_label": {"acme"}, "passkeys": {"on"}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "The org was created") ||
		!strings.Contains(res.body, `<span class="switcher-name">Acme</span>`) {
		t.Fatalf("create org: %d\n%s", res.status, res.body)
	}
	host, err := h.st.GetLoginHost(ctx, "acme.login.test")
	if err != nil {
		t.Fatalf("default host %+v %v", host, err)
	}
	orgID := host.OrgID
	if pools, err := h.st.ListPools(ctx, orgID); err != nil || len(pools) != 1 || pools[0].ID != host.PoolID ||
		pools[0].RegistrationEnabled || !pools[0].PasskeysEnabled {
		t.Fatalf("default pool %+v %v", pools, err)
	}
	if res := post("/orgs", url.Values{"name": {"Acme 2"}, "host_label": {"acme"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "is taken") {
		t.Fatalf("taken label: %d\n%s", res.status, res.body)
	}

	// Settings save with the version; a stale save shows what changed.
	orgPath := "/orgs/" + orgID
	for tab, want := range map[string]string{"": "New application", "/pools": "New pool", "/hosts": "acme.login.test", "/settings": "Suspend org"} {
		if res := get(orgPath + tab); res.status != http.StatusOK || !strings.Contains(res.body, want) {
			t.Fatalf("org tab %q: %d\n%s", tab, res.status, res.body)
		}
	}
	if res := get(orgPath + "/users"); res.status != http.StatusOK || !strings.Contains(res.body, "<h1>Users</h1>") {
		t.Fatalf("org's users: %d\n%s", res.status, res.body)
	}
	if res := get(orgPath + "/nope"); res.status != http.StatusNotFound {
		t.Fatalf("unknown org section: %d", res.status)
	}
	version := versionField(t, get(orgPath+"/settings").body)
	if res := post(orgPath+"/settings", url.Values{"version": {version}, "name": {"Acme Inc"}, "description": {"Acme Corp"}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, "Saved.") || !strings.Contains(res.body, `<span class="switcher-name">Acme Inc</span>`) {
		t.Fatalf("save org: %d\n%s", res.status, res.body)
	}
	res = post(orgPath+"/settings", url.Values{"version": {version}, "name": {"Acme Old"}, "description": {"Acme Corp"}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Name: <code>Acme Inc</code>") ||
		!strings.Contains(res.body, `value="Acme Old"`) {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}

	// Suspending needs the name typed; reactivating doesn't.
	if res := post(orgPath+"/status", url.Values{"status": {"suspended"}, "confirm_name": {"Acme"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("suspend with the wrong name: %d\n%s", res.status, res.body)
	}
	res = post(orgPath+"/status", url.Values{"status": {"suspended"}, "confirm_name": {"Acme Inc"}})
	if got, _ := h.st.GetOrg(ctx, orgID); res.status != http.StatusOK || got.Status != store.OrgSuspended ||
		!strings.Contains(res.body, "The org was suspended") {
		t.Fatalf("suspend: %d %+v\n%s", res.status, got, res.body)
	}
	res = post(orgPath+"/status", url.Values{"status": {"active"}})
	if got, _ := h.st.GetOrg(ctx, orgID); res.status != http.StatusOK || got.Status != store.OrgActive {
		t.Fatalf("reactivate: %d %+v\n%s", res.status, got, res.body)
	}

	// The console's own org: the button is disabled, and a POST is
	// refused.
	consoleOrg := "/orgs/" + h.org.ID
	if res := get(consoleOrg + "/settings"); !strings.Contains(res.body, "console's own org") || strings.Contains(res.body, "confirm=suspend") {
		t.Fatalf("console org page:\n%s", res.body)
	}
	res = post(consoleOrg+"/status", url.Values{"status": {"suspended"}, "confirm_name": {h.org.Name}})
	if got, _ := h.st.GetOrg(ctx, h.org.ID); res.status != http.StatusUnprocessableEntity || got.Status != store.OrgActive {
		t.Fatalf("suspending the console org: %d %+v\n%s", res.status, got, res.body)
	}
}

// TestConsoleHosts adds a custom login host, changes its settings and
// applications, and removes it, through the console's pages, with the
// Worker's steps done by hand.
func TestConsoleHosts(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	pool := &store.Pool{ID: crypto.NewID(), Name: "Customers"}
	if err := h.st.CreateOrgWithHost(ctx, acme, pool,
		&store.LoginHost{Host: "acme.login.test", HostSettings: store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}}); err != nil {
		t.Fatal(err)
	}
	svc := &admin.Service{Store: h.st, DefaultHostDomain: "login.test"}
	name, kind, onHost, redirects := "Shop", admin.ClientPublic, "acme.login.test", []string{"https://shop.example/callback"}
	shop, err := svc.CreateClient(ctx, admin.Principal{Operator: true}, acme.ID,
		admin.ClientInput{Name: &name, ClientType: &kind, Host: &onHost, RedirectURIs: &redirects})
	if err != nil {
		t.Fatal(err)
	}
	c := startConsole(t, h)
	page := c.signIn(t, "/orgs/"+acme.ID+"/hosts")
	if !strings.Contains(page.body, `<a href="/hosts/acme.login.test">acme.login.test</a>`) ||
		!strings.Contains(page.body, `href="/orgs/`+acme.ID+`/hosts/new"`) {
		t.Fatalf("org page:\n%s", page.body)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)[1]
	get := func(path string) response { return fetch(t, c.browser, http.MethodGet, c.srv.URL+path, nil) }
	post := func(path string, form url.Values) response {
		form.Set("csrf", csrf)
		return fetch(t, c.browser, http.MethodPost, c.srv.URL+path, form)
	}

	// Adding a host: not under the default hosts' domain; then pending,
	// with its DNS record, polling until it's verified.
	if res := post("/orgs/"+acme.ID+"/hosts", url.Values{"host": {"x.login.test"}, "pool": {pool.ID}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "default hosts") || !strings.Contains(res.body, `value="x.login.test"`) {
		t.Fatalf("a host under the default domain: %d\n%s", res.status, res.body)
	}
	res := post("/orgs/"+acme.ID+"/hosts", url.Values{"host": {"Login.Acme.example"}, "pool": {pool.ID}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "The login host was added") ||
		!strings.Contains(res.body, "<code>routing.cloudfront.test</code>") || !strings.Contains(res.body, `hx-trigger="every 5s"`) {
		t.Fatalf("add host: %d\n%s", res.status, res.body)
	}
	const custom = "login.acme.example"
	status := "/hosts/" + custom + "/status?org=" + acme.ID
	if res := get(status); !strings.Contains(res.body, "Pending.") || !strings.Contains(res.body, "hx-trigger") {
		t.Fatalf("pending status:\n%s", res.body)
	}
	if err := h.st.VerifyHost(ctx, custom); err != nil {
		t.Fatal(err)
	}
	if res := get(status); strings.Contains(res.body, "hx-trigger") || !strings.Contains(res.body, "is verified") {
		t.Fatalf("verified status:\n%s", res.body)
	}
	if res := get("/hosts/" + custom); strings.Contains(res.body, "is verified") || strings.Contains(res.body, "hx-trigger") {
		t.Fatalf("a verified host's page shows a status:\n%s", res.body)
	}

	// Sign-in options and sessions save separately, with the version.
	version := versionField(t, get("/hosts/"+custom).body)
	if res := post("/hosts/"+custom+"/signin", url.Values{"version": {version}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, "Saved.") || strings.Contains(res.body, `name="passkeys"`) {
		t.Fatalf("save sign-in options: %d\n%s", res.status, res.body)
	}
	if got, _ := h.st.GetLoginHost(ctx, custom); got.Version < 2 {
		t.Fatalf("sign-in options %+v", got)
	}
	res = post("/hosts/"+custom+"/signin", url.Values{"version": {version}})
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Another admin changed this login host") {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}
	sessions := get("/hosts/" + custom + "/sessions")
	if res := post("/hosts/"+custom+"/sessions", url.Values{"version": {versionField(t, sessions.body)},
		"session_ttl": {"3600"}, "session_idle_ttl": {"7200"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "session_idle_ttl must be at most") || !strings.Contains(res.body, `value="7200"`) {
		t.Fatalf("invalid lifetimes: %d\n%s", res.status, res.body)
	}
	res = post("/hosts/"+custom+"/sessions", url.Values{"version": {versionField(t, sessions.body)},
		"session_ttl": {"3600"}, "session_idle_ttl": {"1800"}})
	if got, _ := h.st.GetLoginHost(ctx, custom); res.status != http.StatusOK || got.SessionTTL != 3600 {
		t.Fatalf("save sessions: %d %+v", res.status, got.HostSettings)
	}

	// Applications: added and removed; an application's last host stays.
	if res := post("/hosts/"+custom+"/apps/add", url.Values{"client": {shop.ID}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, `href="/apps/`+shop.ID+`"`) {
		t.Fatalf("add application: %d\n%s", res.status, res.body)
	}
	if res := get("/hosts/" + custom + "/danger"); !strings.Contains(res.body, "1 application is on this host") ||
		strings.Contains(res.body, "confirm=remove") {
		t.Fatalf("danger zone with an application:\n%s", res.body)
	}
	if res := post("/hosts/acme.login.test/apps/remove", url.Values{"client": {shop.ID}}); res.status != http.StatusOK {
		t.Fatalf("remove from the default host: %d\n%s", res.status, res.body)
	}
	if res := post("/hosts/"+custom+"/apps/remove", url.Values{"client": {shop.ID}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "only login host") {
		t.Fatalf("removing the last host: %d\n%s", res.status, res.body)
	}
	post("/hosts/acme.login.test/apps/add", url.Values{"client": {shop.ID}})
	post("/hosts/"+custom+"/apps/remove", url.Values{"client": {shop.ID}})

	// The default host can't be removed; the custom one, once its name is
	// typed, is removed in the background.
	if res := get("/hosts/acme.login.test/danger"); !strings.Contains(res.body, "default login host can") {
		t.Fatalf("default host's danger zone:\n%s", res.body)
	}
	if res := post("/hosts/"+custom+"/remove", url.Values{"confirm_host": {"login.acme"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("remove with the wrong name: %d\n%s", res.status, res.body)
	}
	res = post("/hosts/"+custom+"/remove", url.Values{"confirm_host": {custom}})
	if res.status != http.StatusOK || !strings.Contains(res.body, "Removing.") || !strings.Contains(res.body, "hx-trigger") {
		t.Fatalf("remove: %d\n%s", res.status, res.body)
	}
	if err := h.st.DeleteRemovedHost(ctx, custom); err != nil {
		t.Fatal(err)
	}
	if res := get(status); strings.Contains(res.body, "hx-trigger") || !strings.Contains(res.body, "The login host was removed.") ||
		!strings.Contains(res.body, `href="/orgs/`+acme.ID+`/hosts"`) {
		t.Fatalf("removed status:\n%s", res.body)
	}
}

// TestConsoleOperatorPages shows the signing keys, and the console's
// admins: the console org's users, on its Users page. There's no Admins
// page.
func TestConsoleOperatorPages(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := startConsole(t, h)
	res := c.signIn(t, "/signing-keys")
	keys, err := h.st.ListSigningKeys(ctx)
	if err != nil || len(keys) == 0 {
		t.Fatalf("keys %v %v", keys, err)
	}
	if res.status != http.StatusOK || !strings.Contains(res.body, keys[0].KID) || !strings.Contains(res.body, "Rotation is keeping up") {
		t.Fatalf("signing keys: %d\n%s", res.status, res.body)
	}
	if res := fetch(t, c.browser, http.MethodGet, c.srv.URL+"/admins", nil); res.status != http.StatusNotFound {
		t.Fatalf("admins page: %d", res.status)
	}
	users := "/orgs/" + h.org.ID + "/users"
	res = fetch(t, c.browser, http.MethodGet, c.srv.URL+users, nil)
	if res.status != http.StatusOK || !strings.Contains(res.body, `href="/users/`+h.user.ID+`"`) ||
		!strings.Contains(res.body, `href="/pools/`+h.pool.ID+`/users/new"`) || !strings.Contains(res.body, "the console's admins") {
		t.Fatalf("console org's users: %d\n%s", res.status, res.body)
	}
	if res := fetch(t, c.browser, http.MethodGet, c.srv.URL+users+"?q=nobody", nil); strings.Contains(res.body, h.user.Email+"</a>") {
		t.Fatalf("admins search:\n%s", res.body)
	}
}

// TestConsoleIdentityProviders adds, edits, rekeys and deletes a pool's
// identity providers through the console's pages.
func TestConsoleIdentityProviders(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	acme := &store.Org{ID: crypto.NewID(), Name: "Acme"}
	pool := &store.Pool{ID: crypto.NewID(), Name: "Customers"}
	if err := h.st.CreateOrgWithHost(ctx, acme, pool,
		&store.LoginHost{Host: "acme.login.test", HostSettings: store.HostSettings{SessionTTL: 3600, SessionIdleTTL: 600}}); err != nil {
		t.Fatal(err)
	}
	c := startConsole(t, h)
	base := "/pools/" + pool.ID
	page := c.signIn(t, base+"/idps")
	if !strings.Contains(page.body, "no identity providers yet") ||
		!strings.Contains(page.body, `data-copy="https://acme.login.test/federation/callback"`) {
		t.Fatalf("empty tab:\n%s", page.body)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)[1]
	get := func(path string) response { return fetch(t, c.browser, http.MethodGet, c.srv.URL+path, nil) }
	post := func(path string, form url.Values) response {
		form.Set("csrf", csrf)
		return fetch(t, c.browser, http.MethodPost, c.srv.URL+path, form)
	}

	// Adding: a type first; a secret is required, and never shown again.
	if res := get(base + "/new-idp?type=oidc"); !strings.Contains(res.body, `name="scopes" value="openid email"`) {
		t.Fatalf("new provider form:\n%s", res.body)
	}
	add := url.Values{"type": {"oidc"}, "id": {"google"}, "name": {"Google"}, "issuer": {"http://accounts.google.com"},
		"client_id": {"cid"}, "scopes": {"openid email"}, "enabled": {"on"}}
	if res := post(base+"/idps", add); res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Enter the client secret") {
		t.Fatalf("no secret: %d\n%s", res.status, res.body)
	}
	add.Set("client_secret", "first-secret")
	res := post(base+"/idps", add)
	if res.status != http.StatusUnprocessableEntity || !strings.Contains(res.body, "Issuer must be an https URL") ||
		!strings.Contains(res.body, `name="id" value="google"`) || strings.Contains(res.body, "first-secret") {
		t.Fatalf("bad issuer: %d\n%s", res.status, res.body)
	}
	add.Set("issuer", "https://accounts.google.com")
	if res := post(base+"/idps", add); res.status != http.StatusOK || !strings.Contains(res.body, "identity provider was added") ||
		!strings.Contains(res.body, "A secret is set") {
		t.Fatalf("add: %d\n%s", res.status, res.body)
	}
	stored, err := h.st.GetIDP(ctx, pool.ID, "google")
	if err != nil || len(stored.ClientSecret) == 0 || bytes.Contains(stored.ClientSecret, []byte("first-secret")) {
		t.Fatalf("stored %+v %v", stored, err)
	}
	sealed := stored.ClientSecret

	// Settings save with the version; a stale save lists what changed.
	idpPage := base + "/idps/google"
	version := versionField(t, get(idpPage).body)
	settings := url.Values{"version": {version}, "name": {"Google Workspace"}, "issuer": {"https://accounts.google.com"},
		"client_id": {"cid"}, "scopes": {"openid email profile"}, "mfa_amr": {"mfa"}, "enabled": {"on"}}
	if res := post(idpPage+"/settings", settings); res.status != http.StatusOK || !strings.Contains(res.body, "Saved.") {
		t.Fatalf("save: %d\n%s", res.status, res.body)
	}
	if got, _ := h.st.GetIDP(ctx, pool.ID, "google"); got.Name != "Google Workspace" || len(got.MFAAMR) != 1 || !bytes.Equal(got.ClientSecret, sealed) {
		t.Fatalf("saved %+v", got)
	}
	settings.Set("name", "Mine")
	if res := post(idpPage+"/settings", settings); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "Name: <code>Google Workspace</code>") || !strings.Contains(res.body, `value="Mine"`) {
		t.Fatalf("stale save: %d\n%s", res.status, res.body)
	}

	// Replacing the secret.
	version = versionField(t, get(idpPage).body)
	if res := post(idpPage+"/secret", url.Values{"version": {version}, "client_secret": {"second-secret"}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, "secret was replaced") {
		t.Fatalf("replace secret: %d\n%s", res.status, res.body)
	}
	if got, _ := h.st.GetIDP(ctx, pool.ID, "google"); bytes.Equal(got.ClientSecret, sealed) || got.Name != "Google Workspace" {
		t.Fatalf("after replacing the secret %+v", got)
	}

	// Deleting: not while a login host shows it.
	host := "/hosts/acme.login.test"
	if res := post(host+"/signin", url.Values{"version": {versionField(t, get(host).body)}, "idp": {"google"}}); res.status != http.StatusOK {
		t.Fatalf("show on the host: %d\n%s", res.status, res.body)
	}
	if res := get(idpPage + "?confirm=delete"); !strings.Contains(res.body, `href="/hosts/acme.login.test"`) ||
		strings.Contains(res.body, "<dialog open") {
		t.Fatalf("delete while shown:\n%s", res.body)
	}
	if res := post(idpPage+"/delete", url.Values{"confirm_idp": {"google"}}); res.status != http.StatusUnprocessableEntity {
		t.Fatalf("delete while shown: %d\n%s", res.status, res.body)
	}
	post(host+"/signin", url.Values{"version": {versionField(t, get(host).body)}})
	if res := post(idpPage+"/delete", url.Values{"confirm_idp": {"Google"}}); res.status != http.StatusUnprocessableEntity ||
		!strings.Contains(res.body, "<dialog open") {
		t.Fatalf("delete with the wrong ID: %d\n%s", res.status, res.body)
	}
	if res := post(idpPage+"/delete", url.Values{"confirm_idp": {"google"}}); res.status != http.StatusOK ||
		!strings.Contains(res.body, "identity provider was deleted") || !strings.Contains(res.body, "no identity providers yet") {
		t.Fatalf("delete: %d\n%s", res.status, res.body)
	}
}

func versionField(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`name="version" value="(\d+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no version field in:\n%s", body)
	}
	return m[1]
}
