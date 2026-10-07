// Package objstore is the write-once object storage the evidence log lives
// in. The default is a local directory, so one binary works with no server.
// Production uses S3-compatible storage with object lock.
package objstore

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrExists is returned when a key is already present. Nothing is overwritten.
var ErrExists = errors.New("object already exists")

// ErrNotFound is returned when a key is not present.
var ErrNotFound = errors.New("object not found")

// Store holds immutable objects.
type Store interface {
	// Put creates an object. It fails with ErrExists if the key is taken.
	Put(ctx context.Context, key string, data []byte) error
	// Get returns an object, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
	// List returns the keys under a prefix, in key order.
	List(ctx context.Context, prefix string) ([]string, error)
	// Children returns the names directly under a prefix that themselves
	// have keys beneath them, in order.
	Children(ctx context.Context, prefix string) ([]string, error)
	// Describe names the store for messages.
	Describe() string
}

// Deleter is a store that can remove an object. Deleting evidence is itself
// evidence: only the retention job does it, and it leaves a signed tombstone.
type Deleter interface {
	Delete(ctx context.Context, key string) error
}

// Open returns the store a URL names:
//
//	file:///abs/dir  or  file://./rel/dir
//	s3://bucket?endpoint=host:9000&region=us-east-1&insecure=1
//
// S3 credentials come from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.
func Open(ctx context.Context, raw string) (Store, error) {
	switch {
	case strings.HasPrefix(raw, "file://"):
		return NewDir(strings.TrimPrefix(raw, "file://"))
	case strings.HasPrefix(raw, "s3://"):
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("store url: %w", err)
		}
		return newS3(ctx, u)
	}
	return nil, fmt.Errorf("store url %q must start with file:// or s3://", raw)
}

func checkKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return fmt.Errorf("bad object key %q", key)
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("bad object key %q", key)
		}
	}
	return nil
}
