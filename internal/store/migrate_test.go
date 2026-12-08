package store

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// putRaw writes an item as given, for data in a legacy shape.
func (e *testEnv) putRaw(t *testing.T, v any) {
	t.Helper()
	item, err := marshal(v)
	must(t, err)
	_, err = e.db.PutItem(e.ctx, &dynamodb.PutItemInput{TableName: aws.String(e.config), Item: item})
	must(t, err)
}

// legacyClient writes a client as it was stored before hosts belonged to
// orgs: with the host settings, and one default host of its own.
func (e *testEnv) legacyClient(t *testing.T, orgID, poolID, host string, theme map[string]string) string {
	t.Helper()
	id := newID()
	e.putRaw(t, map[string]any{
		"PK": pfxClient + id, "SK": skDetails, "org_id": orgID, "name": "App " + host, "status": ClientActive,
		"client_type": "public", "user_pool_id": poolID, "redirect_uris": []string{"https://app.example.com/cb"},
		"theme": theme, "registration_enabled": true, "session_ttl": 3600, "session_idle_ttl": 600,
		"created_at": 1, "updated_at": 1, "version": 3,
	})
	e.putRaw(t, map[string]any{"PK": pfxOrg + orgID, "SK": pfxClient + id})
	e.putRaw(t, map[string]any{"PK": pfxLoginHost + host, "SK": legacySKClient, "client_id": id, "org_id": orgID,
		"type": HostTypeDefault, "status": HostVerified})
	e.putRaw(t, map[string]any{"PK": pfxClient + id, "SK": pfxLoginHost + host})
	return id
}

func TestMigrateToSharedHosts(t *testing.T) {
	e := newTestEnv(t)
	org := &Org{ID: newID(), Name: "Acme"}
	must(t, e.CreateOrg(e.ctx, org))
	pool := e.newPool(t, org.ID)
	main := e.legacyClient(t, org.ID, pool.ID, "main.example.com", map[string]string{"brand_name": "Acme"})
	other := e.legacyClient(t, org.ID, pool.ID, "other.example.com", nil)

	_, err := e.MigrateToSharedHosts(e.ctx, org.ID, "missing.example.com")
	if err == nil {
		t.Fatal("migrated to a host the org doesn't have")
	}
	report, err := e.MigrateToSharedHosts(e.ctx, org.ID, "main.example.com")
	must(t, err)
	if report.DefaultHost != "main.example.com" || len(report.Clients) != 2 ||
		len(report.DeletedHosts) != 1 || report.DeletedHosts[0] != "other.example.com" {
		t.Fatalf("report = %+v", report)
	}

	got, err := e.GetOrg(e.ctx, org.ID)
	must(t, err)
	if got.DefaultHost != "main.example.com" {
		t.Fatalf("default host = %q", got.DefaultHost)
	}
	h, err := e.GetLoginHost(e.ctx, "main.example.com")
	must(t, err)
	if h.OrgID != org.ID || h.PoolID != pool.ID || h.Type != HostTypeDefault || h.Status != HostVerified ||
		h.SessionTTL != 3600 || h.SessionIdleTTL != 600 {
		t.Fatalf("default host = %+v", h)
	}
	var legacy legacyHostAccess
	must(t, e.get(e.ctx, e.config, key(pfxLoginHost+"main.example.com", skDetails), &legacy))
	if legacy.RegistrationEnabled == nil || !*legacy.RegistrationEnabled {
		t.Fatalf("default host's registration_enabled = %v, want true, for MigratePoolSettings", legacy.RegistrationEnabled)
	}
	ids, err := e.ListHostClients(e.ctx, "main.example.com")
	must(t, err)
	if len(ids) != 2 {
		t.Fatalf("clients on the default host: %v", ids)
	}
	for _, id := range []string{main, other} {
		c, err := e.GetClient(e.ctx, id)
		must(t, err)
		if c.HostCount != 1 || c.Version != 4 {
			t.Fatalf("client %s = %+v", id, c)
		}
		var raw map[string]any
		must(t, e.get(e.ctx, e.config, key(pfxClient+id, skDetails), &raw))
		for _, attr := range []string{"theme", "registration_enabled", "session_ttl", "session_idle_ttl"} {
			if _, ok := raw[attr]; ok {
				t.Errorf("client %s still has %s", id, attr)
			}
		}
		hosts, err := e.ListClientHosts(e.ctx, id)
		must(t, err)
		if len(hosts) != 1 || hosts[0].Host != "main.example.com" {
			t.Fatalf("client %s hosts = %+v", id, hosts)
		}
	}
	for _, h := range []string{"main.example.com", "other.example.com"} {
		var it map[string]any
		wantErr(t, e.get(e.ctx, e.config, key(pfxLoginHost+h, legacySKClient), &it), ErrNotFound)
	}
	_, err = e.GetLoginHost(e.ctx, "other.example.com")
	wantErr(t, err, ErrNotFound)
	hosts, err := e.ListOrgHosts(e.ctx, org.ID)
	must(t, err)
	if len(hosts) != 1 {
		t.Fatalf("org hosts = %+v", hosts)
	}

	// Done once only.
	if _, err := e.MigrateToSharedHosts(e.ctx, org.ID, "main.example.com"); err == nil {
		t.Fatal("migrated twice")
	}
}

// legacyHost gives a host the access settings hosts had before they moved
// to the pool.
func (e *testEnv) legacyHost(t *testing.T, host string, registration, passkeys bool) {
	t.Helper()
	_, err := e.db.UpdateItem(e.ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(e.config),
		Key:                       key(pfxLoginHost+host, skDetails),
		UpdateExpression:          aws.String("SET registration_enabled = :r, passkeys_enabled = :p"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":r": avB(registration), ":p": avB(passkeys)},
	})
	must(t, err)
}

// unsetPoolAccess removes a pool's registration and passkeys settings, as
// pools were before they had them.
func (e *testEnv) unsetPoolAccess(t *testing.T, poolID string) {
	t.Helper()
	_, err := e.db.UpdateItem(e.ctx, &dynamodb.UpdateItemInput{
		TableName:        aws.String(e.config),
		Key:              key(pfxPool+poolID, skDetails),
		UpdateExpression: aws.String("REMOVE registration_enabled, passkeys_enabled"),
	})
	must(t, err)
}

func TestMigratePoolSettings(t *testing.T) {
	e := newTestEnv(t)
	// Org A: its default pool's hosts disagree; a second pool has no host.
	f := e.newFixture(t)
	custom := e.newCustomHost(t, f.org.ID, f.pool.ID, "login."+newID()+".example")
	e.legacyHost(t, f.host, false, false)
	e.legacyHost(t, custom.Host, true, true)
	e.unsetPoolAccess(t, f.pool.ID)
	bare := e.newPool(t, f.org.ID)
	e.unsetPoolAccess(t, bare.ID)
	// Org B: invite-only, and already migrated by hand.
	g := e.newFixture(t)
	e.legacyHost(t, g.host, false, false)
	e.unsetPoolAccess(t, g.pool.ID)
	done := e.newFixture(t)
	p, err := e.GetPool(e.ctx, done.pool.ID)
	must(t, err)
	p.RegistrationEnabled, p.PasskeysEnabled = false, true
	must(t, e.UpdatePool(e.ctx, p))
	e.legacyHost(t, done.host, true, false)

	want := map[string][2]bool{f.pool.ID: {true, true}, bare.ID: {true, false}, g.pool.ID: {false, false}, done.pool.ID: {false, true}}
	check := func(changes []PoolSettingsChange, applied bool) {
		t.Helper()
		seen := 0
		for _, c := range changes {
			w, ok := want[c.PoolID]
			if !ok {
				continue
			}
			seen++
			if c.PoolID == done.pool.ID {
				if !c.AlreadySet {
					t.Errorf("pool set by hand: %+v, want AlreadySet", c)
				}
				continue
			}
			if c.AlreadySet != applied || c.RegistrationEnabled != w[0] || c.PasskeysEnabled != w[1] {
				t.Errorf("pool %s: %+v, want registration %v passkeys %v (applied before: %v)", c.PoolID, c, w[0], w[1], applied)
			}
		}
		if seen != len(want) {
			t.Fatalf("changes = %+v", changes)
		}
	}

	// A dry run writes nothing.
	changes, err := e.MigratePoolSettings(e.ctx, false)
	must(t, err)
	check(changes, false)
	var raw legacyHostAccess
	must(t, e.get(e.ctx, e.config, key(pfxPool+f.pool.ID, skDetails), &raw))
	if raw.RegistrationEnabled != nil {
		t.Fatal("the dry run wrote the pool")
	}

	changes, err = e.MigratePoolSettings(e.ctx, true)
	must(t, err)
	check(changes, false)
	for id, w := range want {
		p, err := e.GetPool(e.ctx, id)
		must(t, err)
		if p.RegistrationEnabled != w[0] || p.PasskeysEnabled != w[1] {
			t.Errorf("pool %s = %+v, want registration %v passkeys %v", id, p, w[0], w[1])
		}
	}

	// Again: every pool has its settings now, and is left alone.
	changes, err = e.MigratePoolSettings(e.ctx, true)
	must(t, err)
	check(changes, true)

	// Saving a host drops the old attributes.
	h, err := e.GetLoginHost(e.ctx, custom.Host)
	must(t, err)
	must(t, e.UpdateHostSettings(e.ctx, h))
	raw = legacyHostAccess{}
	must(t, e.get(e.ctx, e.config, key(pfxLoginHost+custom.Host, skDetails), &raw))
	if raw.RegistrationEnabled != nil || raw.PasskeysEnabled != nil {
		t.Fatalf("saved host still has %+v", raw)
	}
}
