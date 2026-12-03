package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// legacyHostAccess holds the settings login hosts had before registration
// and passkeys moved to the pool. Nil means the host doesn't have it.
type legacyHostAccess struct {
	PoolID              string `dynamodbav:"pool_id"`
	RegistrationEnabled *bool  `dynamodbav:"registration_enabled"`
	PasskeysEnabled     *bool  `dynamodbav:"passkeys_enabled"`
}

// PoolSettingsChange is what MigratePoolSettings did, or would do, to one
// pool.
type PoolSettingsChange struct {
	OrgID, PoolID       string
	Hosts               []string // the pool's hosts that had the settings
	RegistrationEnabled bool
	PasskeysEnabled     bool
	// AlreadySet: the pool had its own settings, and was left alone.
	AlreadySet bool
}

// MigratePoolSettings moves registration_enabled and passkeys_enabled from
// login hosts to their pools (a one-off, for data created before the
// move). A pool has registration if any of its hosts had it, since its
// users could already sign up through that host, and passkeys likewise. A
// pool none of whose hosts has the settings gets the defaults:
// registration on, passkeys off.
//
// Pools that already have the settings are left alone, so it can be run
// before or after the deploy, and again. Run it before: until a pool has
// the settings, registration and passkeys are off in it. Hosts keep the
// old attributes until they're next saved. Without apply, nothing is
// written.
func (s *Store) MigratePoolSettings(ctx context.Context, apply bool) ([]PoolSettingsChange, error) {
	var out []PoolSettingsChange
	cursor := ""
	for {
		orgs, next, err := s.ListOrgs(ctx, ListOrgsOptions{Limit: 100, Cursor: cursor})
		if err != nil {
			return nil, err
		}
		for _, org := range orgs {
			changes, err := s.migrateOrgPoolSettings(ctx, org.ID, apply)
			if err != nil {
				return nil, fmt.Errorf("store: org %s: %w", org.ID, err)
			}
			out = append(out, changes...)
		}
		if next == "" {
			return out, nil
		}
		cursor = next
	}
}

func (s *Store) migrateOrgPoolSettings(ctx context.Context, orgID string, apply bool) ([]PoolSettingsChange, error) {
	poolIDs, err := s.queryIDs(ctx, pfxOrg+orgID, pfxPool)
	if err != nil {
		return nil, err
	}
	hosts, err := s.queryIDs(ctx, pfxOrg+orgID, pfxLoginHost)
	if err != nil {
		return nil, err
	}
	byPool := map[string]*PoolSettingsChange{}
	for _, id := range poolIDs {
		byPool[id] = &PoolSettingsChange{OrgID: orgID, PoolID: id, RegistrationEnabled: true}
	}
	seen := map[string]bool{} // pools with a host that had the settings
	for _, h := range hosts {
		var it legacyHostAccess
		if err := s.get(ctx, s.config, key(pfxLoginHost+h, skDetails), &it); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return nil, err
		}
		c := byPool[it.PoolID]
		if c == nil || (it.RegistrationEnabled == nil && it.PasskeysEnabled == nil) {
			continue
		}
		if !seen[it.PoolID] {
			seen[it.PoolID] = true
			c.RegistrationEnabled = false
		}
		c.Hosts = append(c.Hosts, h)
		c.RegistrationEnabled = c.RegistrationEnabled || (it.RegistrationEnabled != nil && *it.RegistrationEnabled)
		c.PasskeysEnabled = c.PasskeysEnabled || (it.PasskeysEnabled != nil && *it.PasskeysEnabled)
	}

	out := make([]PoolSettingsChange, 0, len(poolIDs))
	for _, id := range poolIDs {
		c := byPool[id]
		var cur legacyHostAccess // the same two attributes, on the pool
		if err := s.get(ctx, s.config, key(pfxPool+id, skDetails), &cur); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return nil, err
		}
		if cur.RegistrationEnabled != nil {
			c.AlreadySet = true
		} else if apply {
			_, err := s.db.UpdateItem(ctx, &dynamodb.UpdateItemInput{
				TableName: aws.String(s.config),
				Key:       key(pfxPool+id, skDetails),
				UpdateExpression: aws.String("SET #registration_enabled = :reg, #passkeys_enabled = :passkeys, " +
					"#updated_at = :now ADD #version :one"),
				ConditionExpression:      aws.String("attribute_exists(PK) AND attribute_not_exists(#registration_enabled)"),
				ExpressionAttributeNames: names("registration_enabled", "passkeys_enabled", "updated_at", "version"),
				ExpressionAttributeValues: map[string]types.AttributeValue{
					":reg": avB(c.RegistrationEnabled), ":passkeys": avB(c.PasskeysEnabled),
					":now": avN(s.unix()), ":one": avN(1),
				},
			})
			var ccf *types.ConditionalCheckFailedException
			if errors.As(err, &ccf) {
				c.AlreadySet = true // set in the meantime
			} else if err != nil {
				return nil, fmt.Errorf("pool %s: %w", id, err)
			}
		}
		out = append(out, *c)
	}
	return out, nil
}
