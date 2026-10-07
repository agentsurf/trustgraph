// Package control is the control plane: tenants and emitter credentials.
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Tenant is one customer of the service. It belongs to one cell.
type Tenant struct {
	ID   string
	Name string
	// ReidentifyPublicKey is the X25519 key, in hex, that collectors encrypt
	// sensitive fields to. Empty until SetReidentifyKey.
	ReidentifyPublicKey string
}

// Emitter is a credential that may send events for one tenant. It is usually
// a collector.
type Emitter struct {
	ID        string
	Tenant    string
	Name      string
	TokenHash string
	// PublicKey is the enrolled Ed25519 signing key, in hex. When set, ingest
	// refuses events from this emitter that it did not sign.
	PublicKey string
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ErrNotFound is returned when a tenant or emitter does not exist.
var ErrNotFound = errors.New("not found")

// CreateTenant registers a tenant and returns it with a new id.
func CreateTenant(ctx context.Context, d *db.DB, name string) (Tenant, error) {
	if !nameRe.MatchString(name) {
		return Tenant{}, fmt.Errorf("tenant name %q must be lowercase letters, digits, dot, dash or underscore", name)
	}
	t := Tenant{ID: newUUIDv4(), Name: name}
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from tenants where name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("tenant %q already exists", name)
		}
		_, err := tx.Exec(ctx, `insert into tenants (id, name, created_at) values (?, ?, ?)`, t.ID, t.Name, contract.FormatTime(time.Now()))
		return err
	})
	return t, err
}

// Tenants lists every tenant, by name.
func Tenants(ctx context.Context, d *db.DB) ([]Tenant, error) {
	var out []Tenant
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select id, name, coalesce(reidentify_public_key, '') from tenants order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Tenant
			if err := rows.Scan(&t.ID, &t.Name, &t.ReidentifyPublicKey); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// FindTenant looks a tenant up by id or by name.
func FindTenant(ctx context.Context, d *db.DB, idOrName string) (Tenant, error) {
	var t Tenant
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		err := tx.QueryRow(ctx, `select id, name, coalesce(reidentify_public_key, '') from tenants where id = ? or name = ?`, idOrName, idOrName).Scan(&t.ID, &t.Name, &t.ReidentifyPublicKey)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("tenant %q: %w", idOrName, ErrNotFound)
		}
		return err
	})
	return t, err
}

// SetReidentifyKey records the tenant's re-identification public key.
func SetReidentifyKey(ctx context.Context, d *db.DB, tenantID, publicKeyHex string) error {
	return d.ControlTx(ctx, func(tx *db.Tx) error {
		res, err := tx.Exec(ctx, `update tenants set reidentify_public_key = ? where id = ?`, publicKeyHex, tenantID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("tenant %q: %w", tenantID, ErrNotFound)
		}
		return nil
	})
}

// HashToken is how a bearer token is stored and looked up. The token itself
// is shown once and never kept.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateEmitter issues a credential for a tenant and returns its bearer
// token. The token cannot be recovered later. publicKeyHex, when not empty,
// enrols the emitter's Ed25519 signing key.
func CreateEmitter(ctx context.Context, d *db.DB, tenantID, name, publicKeyHex string) (Emitter, string, error) {
	if publicKeyHex != "" {
		if raw, err := hex.DecodeString(publicKeyHex); err != nil || len(raw) != ed25519.PublicKeySize {
			return Emitter{}, "", errors.New("the signing key must be an Ed25519 public key in hex")
		}
	}
	if !nameRe.MatchString(name) {
		return Emitter{}, "", fmt.Errorf("emitter name %q must be lowercase letters, digits, dot, dash or underscore", name)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return Emitter{}, "", err
	}
	token := "tge_" + hex.EncodeToString(secret)
	e := Emitter{ID: newUUIDv4(), Tenant: tenantID, Name: name, TokenHash: HashToken(token), PublicKey: publicKeyHex}
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `select count(*) from tenants where id = ?`, tenantID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("tenant %q: %w", tenantID, ErrNotFound)
		}
		var key any
		if publicKeyHex != "" {
			key = publicKeyHex
		}
		_, err := tx.Exec(ctx, `insert into emitters (id, tenant_id, name, token_hash, public_key, created_at) values (?, ?, ?, ?, ?, ?)`,
			e.ID, e.Tenant, e.Name, e.TokenHash, key, contract.FormatTime(time.Now()))
		return err
	})
	return e, token, err
}

// RevokeEmitter stops a credential being accepted.
func RevokeEmitter(ctx context.Context, d *db.DB, emitterID string) error {
	return d.ControlTx(ctx, func(tx *db.Tx) error {
		res, err := tx.Exec(ctx, `update emitters set revoked_at = ? where id = ? and revoked_at is null`, contract.FormatTime(time.Now()), emitterID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("emitter %q: %w", emitterID, ErrNotFound)
		}
		return nil
	})
}

// Emitters returns every credential that has not been revoked.
func Emitters(ctx context.Context, d *db.DB) ([]Emitter, error) {
	var out []Emitter
	err := d.ControlTx(ctx, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select id, tenant_id, name, token_hash, coalesce(public_key, '') from emitters where revoked_at is null order by id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Emitter
			if err := rows.Scan(&e.ID, &e.Tenant, &e.Name, &e.TokenHash, &e.PublicKey); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("no randomness: " + err.Error())
	}
	b[6] = 0x40 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
