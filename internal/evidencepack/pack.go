// Package evidencepack is the signed deliverable an auditor is handed: the
// answer to a question, as of a time, signed with the tenant's key. Its id
// is the hash of its content, so the same answer is the same pack.
package evidencepack

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
)

var idRe = regexp.MustCompile(`^pack_[0-9a-f]{32}$`)

// ValidID reports whether a string has the form of a pack id.
func ValidID(id string) bool { return idRe.MatchString(id) }

// ID is the identity of a pack: the hash of its canonical content.
func ID(body map[string]any) (string, []byte, error) {
	raw, err := contract.Canonicalize(body)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return "pack_" + hex.EncodeToString(sum[:16]), raw, nil
}

// Signer signs with a tenant's key.
type Signer interface {
	Sign(ctx context.Context, tenant string, message []byte) (signature []byte, keyID string, err error)
}

// Seal signs a pack's content and stores it. Storing the same pack again
// changes nothing. It returns the stored document.
func Seal(ctx context.Context, signer Signer, store objstore.Store, tenant string, body map[string]any) (map[string]any, []byte, error) {
	body["tenant"] = tenant
	id, raw, err := ID(body)
	if err != nil {
		return nil, nil, err
	}
	sig, keyID, err := signer.Sign(ctx, tenant, raw)
	if err != nil {
		return nil, nil, fmt.Errorf("the pack could not be signed: %w", err)
	}
	doc := map[string]any{
		"pack_id":   id,
		"pack":      body,
		"signature": map[string]any{"alg": "ed25519", "key_id": keyID, "value": hex.EncodeToString(sig)},
	}
	out, err := contract.Canonicalize(doc)
	if err != nil {
		return nil, nil, err
	}
	out = append(out, '\n')
	if err := store.Put(ctx, segment.PackKey(tenant, id), out); err != nil && !errors.Is(err, objstore.ErrExists) {
		return nil, nil, fmt.Errorf("the pack could not be stored: %w", err)
	}
	return doc, out, nil
}

// Load returns a stored pack.
func Load(ctx context.Context, store objstore.Store, tenant, id string) ([]byte, error) {
	if !ValidID(id) {
		return nil, objstore.ErrNotFound
	}
	return store.Get(ctx, segment.PackKey(tenant, id))
}

// Checked is what a verified pack says.
type Checked struct {
	ID, Tenant, Question, AsOf, KeyID string
	Body                              map[string]any
}

// Verify checks a pack document: its id is the hash of its content and its
// signature is the tenant's. keyFor returns the public key for a tenant and
// key id.
func Verify(data []byte, keyFor func(tenant, keyID string) (ed25519.PublicKey, error)) (*Checked, error) {
	v, err := contract.ParseJSON(data)
	doc, _ := v.(map[string]any)
	if err != nil || doc == nil {
		return nil, errors.New("the file is not a pack: it is not a JSON object")
	}
	body, _ := doc["pack"].(map[string]any)
	sig, _ := doc["signature"].(map[string]any)
	if body == nil || sig == nil {
		return nil, errors.New("the file is not a pack: it has no content or no signature")
	}
	c := &Checked{Body: body}
	c.ID, _ = doc["pack_id"].(string)
	c.Tenant, _ = body["tenant"].(string)
	c.Question, _ = body["question"].(string)
	c.AsOf, _ = body["as_of"].(string)
	c.KeyID, _ = sig["key_id"].(string)
	id, raw, err := ID(body)
	if err != nil {
		return nil, err
	}
	if id != c.ID {
		return nil, fmt.Errorf("the pack's content does not match its id: it was changed after it was made (id %s, content %s)", c.ID, id)
	}
	value, _ := sig["value"].(string)
	sigBytes, err := hex.DecodeString(value)
	if err != nil || sig["alg"] != "ed25519" {
		return nil, errors.New("the pack's signature is not a hex Ed25519 signature")
	}
	pub, err := keyFor(c.Tenant, c.KeyID)
	if err != nil {
		return nil, err
	}
	if seal.KeyID(pub) != c.KeyID {
		return nil, fmt.Errorf("the pack was signed with key %s, and the key given is %s", c.KeyID, seal.KeyID(pub))
	}
	if !ed25519.Verify(pub, raw, sigBytes) {
		return nil, errors.New("the pack's signature is not valid for its content")
	}
	return c, nil
}
