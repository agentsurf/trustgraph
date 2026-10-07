// Package seal turns accepted segments into sealed ones: it orders them,
// marks duplicates, hashes them into the tenant's chain and signs a
// checkpoint that the customer can verify without trusting the service.
package seal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// Signer signs checkpoints with a per-tenant key. It is an interface so the
// key can be held elsewhere, such as in a cloud key service or by the
// customer.
type Signer interface {
	Sign(ctx context.Context, tenant string, message []byte) (signature []byte, keyID string, err error)
	PublicKey(ctx context.Context, tenant string) (ed25519.PublicKey, error)
}

// KeyID names a public key: "ed25519:" and the first 16 hex digits of its
// SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// FileSigner keeps one Ed25519 key per tenant in a directory.
type FileSigner struct{ dir string }

// NewFileSigner opens, and creates if needed, a key directory.
func NewFileSigner(dir string) (*FileSigner, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileSigner{dir: dir}, nil
}

func (f *FileSigner) path(tenant string) (string, error) {
	if tenant == "" || strings.ContainsAny(tenant, `/\.`) {
		return "", fmt.Errorf("bad tenant id %q", tenant)
	}
	return filepath.Join(f.dir, tenant+".key"), nil
}

// Create makes a tenant's key. It fails if the tenant already has one: a
// signing key is never silently replaced.
func (f *FileSigner) Create(tenant string) (ed25519.PublicKey, error) {
	path, err := f.path(tenant)
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("tenant %s already has a signing key", tenant)
		}
		return nil, err
	}
	defer file.Close()
	if _, err := file.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return nil, err
	}
	return pub, file.Sync()
}

func (f *FileSigner) key(tenant string) (ed25519.PrivateKey, error) {
	path, err := f.path(tenant)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("tenant %s has no signing key", tenant)
		}
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key for tenant %s is damaged", tenant)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func (f *FileSigner) Sign(_ context.Context, tenant string, message []byte) ([]byte, string, error) {
	priv, err := f.key(tenant)
	if err != nil {
		return nil, "", err
	}
	return ed25519.Sign(priv, message), KeyID(priv.Public().(ed25519.PublicKey)), nil
}

func (f *FileSigner) PublicKey(_ context.Context, tenant string) (ed25519.PublicKey, error) {
	priv, err := f.key(tenant)
	if err != nil {
		return nil, err
	}
	return priv.Public().(ed25519.PublicKey), nil
}

// CreateTenantKey makes a tenant's signing key and publishes the public half
// where the customer reads checkpoints from, so the verifier needs nothing
// from the service.
func CreateTenantKey(ctx context.Context, signer *FileSigner, anchor objstore.Store, tenant string) (ed25519.PublicKey, error) {
	pub, err := signer.Create(tenant)
	if err != nil {
		return nil, err
	}
	err = anchor.Put(ctx, segment.PublicKeyKey(tenant, KeyID(pub)), EncodePublicKey(pub))
	if err != nil && !errors.Is(err, objstore.ErrExists) {
		return nil, fmt.Errorf("publishing the public key: %w", err)
	}
	return pub, nil
}

// EncodePublicKey writes a public key as a line of hex.
func EncodePublicKey(pub ed25519.PublicKey) []byte { return []byte(hex.EncodeToString(pub) + "\n") }

// DecodePublicKey reads a public key written by EncodePublicKey.
func DecodePublicKey(data []byte) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key in hex")
	}
	return ed25519.PublicKey(raw), nil
}
