package contract

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// NewUUIDv7 returns a lowercase UUID version 7 for the given time.
func NewUUIDv7(t time.Time) string {
	var b [16]byte
	ms := uint64(t.UnixMilli())
	b[0], b[1], b[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
	b[3], b[4], b[5] = byte(ms>>16), byte(ms>>8), byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		panic("no randomness: " + err.Error())
	}
	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// UUIDv7Time returns the time carried in a UUIDv7.
func UUIDv7Time(id string) (time.Time, error) {
	if !IsUUIDv7(id) {
		return time.Time{}, fmt.Errorf("%q is not a UUIDv7", id)
	}
	raw, _ := hex.DecodeString(id[0:8] + id[9:13])
	var ms int64
	for _, c := range raw {
		ms = ms<<8 | int64(c)
	}
	return time.UnixMilli(ms).UTC(), nil
}

// FormatTime writes a time the way the contract requires: RFC 3339, UTC,
// ending in Z.
func FormatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.999999999Z") }

// SortableTime rewrites a contract timestamp with exactly nine fractional
// digits, so that timestamps compare as text in time order. Views use it for
// the columns they sort and filter on; the event itself is never changed.
func SortableTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return FormatSortable(t)
}

// FormatSortable writes a time in the form SortableTime produces.
func FormatSortable(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }

// DeterministicUUIDv7 returns a UUID version 7 for a time whose remaining
// bits come from a seed, not from chance. A connector uses it so that reading
// the same external record twice gives the same event id.
func DeterministicUUIDv7(t time.Time, seed string) string {
	var b [16]byte
	ms := uint64(t.UnixMilli())
	b[0], b[1], b[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
	b[3], b[4], b[5] = byte(ms>>16), byte(ms>>8), byte(ms)
	sum := sha256.Sum256([]byte(seed))
	copy(b[6:], sum[:10])
	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
