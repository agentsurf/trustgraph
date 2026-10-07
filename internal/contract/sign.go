package contract

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// SigningKeyID names an emitter's signing key: "ed25519:" and the first 16
// hex digits of the SHA-256 of the public key.
func SigningKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// SigningBytes is what an emitter signature covers: the canonical JSON of the
// event as the collector sends it, without the signature itself and without
// anything ingest stamps afterwards.
func SigningBytes(ev map[string]any) ([]byte, error) {
	skip := map[string]bool{FieldEmitterSignature: true}
	for _, f := range IngestFields {
		skip[f] = true
	}
	body := make(map[string]any, len(ev))
	for k, v := range ev {
		if !skip[k] {
			body[k] = v
		}
	}
	return Canonicalize(body)
}

// Sign adds the emitter signature to an event. It is the collector's last
// step before sending, after redaction.
func Sign(ev map[string]any, key ed25519.PrivateKey) error {
	msg, err := SigningBytes(ev)
	if err != nil {
		return err
	}
	ev[FieldEmitterSignature] = map[string]any{
		SigKeyID: SigningKeyID(key.Public().(ed25519.PublicKey)),
		SigValue: hex.EncodeToString(ed25519.Sign(key, msg)),
	}
	return nil
}

// ErrWrongSigner means the event carries no signature, or one made with a key
// other than the emitter's enrolled key. It says nothing is wrong with the
// event itself: the sender is misconfigured, and the same event signed with
// the right key would be accepted.
var ErrWrongSigner = errors.New("not signed with the emitter's enrolled key")

// VerifySignature checks an event's emitter signature against the key
// enrolled for that emitter.
func VerifySignature(ev map[string]any, pub ed25519.PublicKey) error {
	m, ok := ev[FieldEmitterSignature].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: the event is not signed", ErrWrongSigner)
	}
	keyID, _ := m[SigKeyID].(string)
	if want := SigningKeyID(pub); keyID != want {
		return fmt.Errorf("%w: signed by key %s, but the enrolled key is %s", ErrWrongSigner, keyID, want)
	}
	sigHex, _ := m[SigValue].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return errors.New("signature is not hex")
	}
	msg, err := SigningBytes(ev)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature does not match the event")
	}
	return nil
}
