// Command migratepools is a one-off migration: it moves the registration
// and passkeys settings from login hosts to their user pools
// (store.MigratePoolSettings). It writes to the Config table directly, so
// run it with the environment's AWS credentials, before deploying the
// version that reads the settings from the pool:
//
//	LITELOGIN_CONFIG_TABLE=litelogin-dev-config LITELOGIN_SESSION_TABLE=litelogin-dev-session \
//	  go run ./cmd/migratepools
//
// Without -apply it only reports what each pool would get; nothing is
// written. Pools that already have the settings are left alone, so it can
// be run again, after the deploy too.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/litelogin/litelogin/internal/platform"
	"github.com/litelogin/litelogin/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "migratepools:", err)
		os.Exit(1)
	}
}

func run() error {
	apply := flag.Bool("apply", false, "write the settings (otherwise only report them)")
	flag.Parse()
	tables, err := platform.TablesFromEnv()
	if err != nil {
		return err
	}
	ctx := context.Background()
	cfg, err := platform.LoadAWSConfig(ctx)
	if err != nil {
		return err
	}
	st := store.New(platform.NewDynamoDB(cfg), tables.Config, tables.Session)
	changes, err := st.MigratePoolSettings(ctx, *apply)
	if err != nil {
		return err
	}
	on := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	fmt.Printf("config table %s: %d pools\n", tables.Config, len(changes))
	todo := 0
	for _, c := range changes {
		if c.AlreadySet {
			fmt.Printf("  %s  org %s  already has its settings\n", c.PoolID, c.OrgID)
			continue
		}
		todo++
		from := "defaults (no host had settings)"
		if len(c.Hosts) > 0 {
			from = "from " + strings.Join(c.Hosts, ", ")
		}
		fmt.Printf("  %s  org %s  registration %s, passkeys %s  (%s)\n", c.PoolID, c.OrgID, on(c.RegistrationEnabled), on(c.PasskeysEnabled), from)
	}
	if !*apply && todo > 0 {
		fmt.Println("run again with -apply to write them")
	}
	return nil
}
