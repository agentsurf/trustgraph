// Package segment reads and writes the immutable files of the evidence log,
// and computes the hashes that make tampering evident.
package segment

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

const suffix = ".jsonl.zst"

// Key returns the object key of a segment. A segment holds one tenant and one
// retention class, so retention removes whole files.
//
//	t/<tenant>/seg/<retention_class>/<yyyy>/<mm>/<dd>/<hh>/<uuidv7>.jsonl.zst
func Key(tenant, retentionClass, id string) (string, error) {
	t, err := contract.UUIDv7Time(id)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s/%s/%s%s", Prefix(tenant), retentionClass, t.Format("2006/01/02/15"), id, suffix), nil
}

// Prefix is the key prefix of a tenant's segments.
func Prefix(tenant string) string { return "t/" + tenant + "/seg/" }

// HourPrefix is the key prefix of one retention class in one hour.
func HourPrefix(tenant, retentionClass string, hour time.Time) string {
	return fmt.Sprintf("%s%s/%s/", Prefix(tenant), retentionClass, hour.UTC().Format("2006/01/02/15"))
}

// CheckpointPrefix is the key prefix of a tenant's signed checkpoints.
func CheckpointPrefix(tenant string) string { return "t/" + tenant + "/ckpt/" }

// CheckpointKey is the key of checkpoint seq. The number is padded so keys
// sort in sequence order.
func CheckpointKey(tenant string, seq int64) string {
	return fmt.Sprintf("%s%020d.json", CheckpointPrefix(tenant), seq)
}

// PublicKeyKey is where a tenant's checkpoint public key is published.
func PublicKeyKey(tenant, keyID string) string {
	return "t/" + tenant + "/keys/" + strings.ReplaceAll(keyID, ":", "-") + ".pub"
}

var ckptRe = regexp.MustCompile(`^t/([^/]+)/ckpt/(\d{20})\.json$`)

// ParseCheckpointKey returns the sequence number in a checkpoint key.
func ParseCheckpointKey(key string) (tenant string, seq int64, err error) {
	m := ckptRe.FindStringSubmatch(key)
	if m == nil {
		return "", 0, fmt.Errorf("%q is not a checkpoint key", key)
	}
	seq, err = strconv.ParseInt(m[2], 10, 64)
	return m[1], seq, err
}

// Parts are the pieces of a segment key.
type Parts struct {
	Tenant         string
	RetentionClass string
	ID             string
	Time           time.Time
}

// ParseKey splits a segment key and checks it is well formed.
func ParseKey(key string) (Parts, error) {
	bad := func() (Parts, error) { return Parts{}, fmt.Errorf("%q is not a segment key", key) }
	parts := strings.Split(key, "/")
	if len(parts) != 9 || parts[0] != "t" || parts[2] != "seg" || !strings.HasSuffix(parts[8], suffix) {
		return bad()
	}
	p := Parts{Tenant: parts[1], RetentionClass: parts[3], ID: strings.TrimSuffix(parts[8], suffix)}
	t, err := contract.UUIDv7Time(p.ID)
	if err != nil {
		return bad()
	}
	p.Time = t
	if want, _ := Key(p.Tenant, p.RetentionClass, p.ID); want != key {
		return bad()
	}
	return p, nil
}

// PackKey is the key of a signed evidence pack. Packs are kept beside the
// tenant's segments and, like them, are written once.
func PackKey(tenant, id string) string { return "t/" + tenant + "/pack/" + id + ".json" }

// TombstoneKey is the key of the signed tombstone that stands in for a
// segment removed under a retention rule.
func TombstoneKey(tenant, segmentKey string) string {
	return "t/" + tenant + "/tomb/" + strings.TrimPrefix(segmentKey, Prefix(tenant)) + ".json"
}
