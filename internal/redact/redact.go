// Package redact encrypts sensitive field values at the collector, so they
// never reach the evidence log readable. A value is sealed to the tenant's
// re-identification public key; only the holder of the private key, under its
// own grant, can open it.
package redact

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// KeySize is the size of an X25519 key.
const KeySize = 32

// KeyID names a re-identification key: "x25519:" and the first 16 hex digits
// of the SHA-256 of the public key.
func KeyID(pub *[KeySize]byte) string {
	sum := sha256.Sum256(pub[:])
	return "x25519:" + hex.EncodeToString(sum[:8])
}

// GenerateKey makes a re-identification key pair.
func GenerateKey() (pub, priv *[KeySize]byte, err error) { return box.GenerateKey(rand.Reader) }

// EncodeKey writes a key as hex.
func EncodeKey(k *[KeySize]byte) string { return hex.EncodeToString(k[:]) }

// DecodeKey reads a key written by EncodeKey.
func DecodeKey(s string) (*[KeySize]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != KeySize {
		return nil, errors.New("not an X25519 key in hex")
	}
	var k [KeySize]byte
	copy(k[:], raw)
	return &k, nil
}

// Seal encrypts a field value and returns its redaction envelope. The value
// is sealed in its canonical JSON form, so it opens to exactly what it was.
func Seal(pub *[KeySize]byte, value any) (map[string]any, error) {
	plain, err := contract.Canonicalize(value)
	if err != nil {
		return nil, err
	}
	sealed, err := box.SealAnonymous(nil, plain, pub, rand.Reader)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		contract.EnvelopeAlg:   contract.EnvelopeAlgorithm,
		contract.EnvelopeKeyID: KeyID(pub),
		contract.EnvelopeData:  base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// Open decrypts a redaction envelope.
func Open(pub, priv *[KeySize]byte, envelope any) (any, error) {
	if !contract.IsEnvelope(envelope) {
		return nil, errors.New("not a redaction envelope")
	}
	m := envelope.(map[string]any)
	if got, want := m[contract.EnvelopeKeyID], KeyID(pub); got != want {
		return nil, fmt.Errorf("sealed to key %v, not to %s", got, want)
	}
	sealed, err := base64.StdEncoding.DecodeString(m[contract.EnvelopeData].(string))
	if err != nil {
		return nil, errors.New("envelope data is not base64")
	}
	plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return nil, errors.New("envelope cannot be opened with this key")
	}
	return contract.ParseJSON(plain)
}

// Event encrypts every sensitive field of an event that is still in the
// clear, and lists each in the event's redactions. It reports how many
// fields it encrypted.
func Event(ev map[string]any, sensitive []string, pub *[KeySize]byte) (int, error) {
	ext, _ := ev[contract.FieldExtension].(map[string]any)
	if ext == nil {
		return 0, nil
	}
	listed := map[string]bool{}
	list, _ := ev[contract.FieldRedactions].([]any)
	for _, e := range list {
		if s, ok := e.(string); ok {
			listed[s] = true
		}
	}
	n := 0
	for _, name := range sensitive {
		v, present := ext[name]
		if !present || contract.IsEnvelope(v) {
			continue
		}
		env, err := Seal(pub, v)
		if err != nil {
			return n, fmt.Errorf("extension.%s: %w", name, err)
		}
		ext[name] = env
		if path := contract.FieldExtension + "." + name; !listed[path] {
			list = append(list, path)
			listed[path] = true
		}
		n++
	}
	if n > 0 {
		ev[contract.FieldRedactions] = list
	}
	return n, nil
}

// CreateKeyFile makes a tenant's re-identification key and keeps the private
// half in dir. It fails if the tenant already has one.
func CreateKeyFile(dir, tenant string) (*[KeySize]byte, error) {
	if tenant == "" || strings.ContainsAny(tenant, `/\.`) {
		return nil, fmt.Errorf("bad tenant id %q", tenant)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	pub, priv, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, tenant+".reid"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("tenant %s already has a re-identification key", tenant)
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.WriteString(EncodeKey(priv) + "\n"); err != nil {
		return nil, err
	}
	return pub, f.Sync()
}

// LoadKeyFile reads a tenant's re-identification key pair.
func LoadKeyFile(dir, tenant string) (pub, priv *[KeySize]byte, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, tenant+".reid"))
	if err != nil {
		return nil, nil, err
	}
	if priv, err = DecodeKey(string(raw)); err != nil {
		return nil, nil, fmt.Errorf("re-identification key for tenant %s is damaged", tenant)
	}
	pub = new([KeySize]byte)
	curve25519.ScalarBaseMult(pub, priv)
	return pub, priv, nil
}
