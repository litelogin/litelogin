package console

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/litelogin/litelogin/internal/admin"
)

func TestKeysStale(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	key := func(status string, daysAgo int) admin.SigningKey {
		return admin.SigningKey{KID: "k", Status: status, ActivatedAt: now.AddDate(0, 0, -daysAgo).Format(time.RFC3339)}
	}
	var days int
	if got := keysStale([]admin.SigningKey{key("retired", 200), key("active", 10)}, now, &days); got != "" || days != 10 {
		t.Errorf("fresh key: %q, %d days", got, days)
	}
	if got := keysStale([]admin.SigningKey{key("active", 93)}, now, &days); got != "" {
		t.Errorf("a key a few days past rotation: %q", got)
	}
	if got := keysStale([]admin.SigningKey{key("active", 100)}, now, &days); !strings.Contains(got, "should have rotated after 90 days") {
		t.Errorf("stale key: %q", got)
	}
	if got := keysStale([]admin.SigningKey{key("next", 0)}, now, &days); !strings.Contains(got, "no active key") {
		t.Errorf("no active key: %q", got)
	}
}

func TestOperatorPagesRender(t *testing.T) {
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
	keys := render("keys", pageData{Title: "Signing keys", Admin: &adminView{}, Nav: &navView{Section: "keys", Exact: true}, Keys: &keysPage{ActiveDays: 12, RotateDays: 90,
		Keys: []admin.SigningKey{{KID: "kid-1", Status: "active", Alg: "RS256"}, {KID: "kid-2", Status: "next", Alg: "RS256"}}}})
	for _, w := range []string{"kid-1", "status-next", "12 days old", `href="/signing-keys" aria-current="page"`} {
		if !strings.Contains(keys, w) {
			t.Errorf("keys page lacks %q", w)
		}
	}
	if stale := render("keys", pageData{Title: "Signing keys", Keys: &keysPage{Stale: "There's no active key"}}); !strings.Contains(stale, `class="error"`) {
		t.Error("stale keys aren't an error")
	}
	admins := render("admins", pageData{Title: "Admins", Admin: &adminView{}, Nav: &navView{Section: "admins", Exact: true}, Admins: &adminsPage{
		Pool: &admin.Pool{ID: "console-pool", Name: "Console admins"}, Users: []admin.User{{ID: "user-1", Email: "ops@console.test", Status: "active"}}}})
	for _, w := range []string{`href="/pools/console-pool/users/new"`, `href="/users/user-1"`, "Every admin manages every org", `href="/admins" aria-current="page"`} {
		if !strings.Contains(admins, w) {
			t.Errorf("admins page lacks %q", w)
		}
	}
}
