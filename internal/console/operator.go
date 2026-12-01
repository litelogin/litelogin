package console

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/keyrotation"
	"github.com/litelogin/litelogin/internal/store"
)

// Deployment pages, for operators: the token signing keys, and the
// console's admins (the console org's users).

// keysPage is the signing keys page.
type keysPage struct {
	Keys []admin.SigningKey
	// Active is the active key's age in days, and Stale says rotation
	// isn't keeping up, as litelogin status does.
	ActiveDays int
	Stale      string
	// RotateDays, PublishHours and RemoveHours are the default rotation
	// policy.
	RotateDays, PublishHours, RemoveHours int
}

// signingKeys lists the token signing keys and their rotation status.
func (s *Server) signingKeys(w http.ResponseWriter, r *http.Request, v *viewer) {
	keys, err := s.Service.ListSigningKeys(r.Context(), v.principal())
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pol := keyrotation.DefaultPolicy
	kp := &keysPage{Keys: keys, RotateDays: int(pol.RotateEvery.Hours() / 24),
		PublishHours: int(pol.PublishFor.Hours()), RemoveHours: int(pol.RemoveAfter.Hours())}
	kp.Stale = keysStale(keys, s.now(), &kp.ActiveDays)
	s.render(w, r, v, http.StatusOK, "keys", pageData{Title: "Signing keys", Keys: kp})
}

// keysStale says what's wrong with the keys' rotation, or "". It wants an
// active key younger than the rotation period, plus a few days for the
// daily schedule and the next key's publication, as litelogin status
// does; days is set to the active key's age.
func keysStale(keys []admin.SigningKey, now time.Time, days *int) string {
	for _, k := range keys {
		if k.Status != store.KeyActive {
			continue
		}
		at, err := time.Parse(time.RFC3339, k.ActivatedAt)
		if err != nil {
			return ""
		}
		age := now.Sub(at)
		*days = int(age.Hours() / 24)
		pol := keyrotation.DefaultPolicy
		if age > pol.RotateEvery+pol.PublishFor+3*24*time.Hour {
			return fmt.Sprintf("The active key should have rotated after %d days. Check the rotate function's log.", int(pol.RotateEvery.Hours()/24))
		}
		return ""
	}
	return "There's no active key, so tokens can't be signed. Run the rotate function once."
}

// adminsPage is the console's admins: the users of the console's pool.
type adminsPage struct {
	Pool     *admin.Pool
	Query    string
	Users    []admin.User
	NextPage string
}

// admins lists the console's admins, who sign in to the console. They're
// the console org's users, so they're managed as users are.
func (s *Server) admins(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p := r.Context(), v.principal()
	poolID, err := s.consolePool(ctx)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	pool, err := s.Service.GetPool(ctx, p, poolID)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := r.URL.Query()
	ap := &adminsPage{Pool: pool, Query: strings.TrimSpace(q.Get("q"))}
	page, err := s.Service.ListUsers(ctx, p, poolID, admin.ListUsersOptions{
		ListOptions: admin.ListOptions{Cursor: q.Get("cursor")}, EmailPrefix: ap.Query,
	})
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	ap.Users = page.Items
	if page.NextCursor != "" {
		next := url.Values{"cursor": {page.NextCursor}}
		if ap.Query != "" {
			next.Set("q", ap.Query)
		}
		ap.NextPage = "/admins?" + next.Encode()
	}
	s.render(w, r, v, http.StatusOK, "admins", pageData{Title: "Admins", Admins: ap})
}
