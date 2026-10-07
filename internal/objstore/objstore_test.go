package objstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// S3Env names the variable holding an S3-compatible endpoint for tests, such
// as 127.0.0.1:9000, with credentials in AWS_ACCESS_KEY_ID and
// AWS_SECRET_ACCESS_KEY. Each test makes its own buckets.
const S3Env = "TRUSTGRAPH_TEST_S3_ENDPOINT"

// s3Bucket makes a bucket on the test endpoint and returns its store URL.
func s3Bucket(t *testing.T, objectLock bool) string {
	t.Helper()
	endpoint := os.Getenv(S3Env)
	client, err := minio.New(endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("tg-test-%d", time.Now().UnixNano())
	if err := client.MakeBucket(context.Background(), name, minio.MakeBucketOptions{ObjectLocking: objectLock}); err != nil {
		t.Fatalf("%s is set but a bucket cannot be made: %v", S3Env, err)
	}
	return fmt.Sprintf("s3://%s?endpoint=%s&insecure=1", name, endpoint)
}

func stores(t *testing.T) map[string]Store {
	t.Helper()
	dir, err := NewDir(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Store{"dir": dir}
	if os.Getenv(S3Env) != "" {
		s3, err := Open(context.Background(), s3Bucket(t, true))
		if err != nil {
			t.Fatal(err)
		}
		out["s3"] = s3
		// The same bucket under a key prefix is a separate store.
		prefixed, err := Open(context.Background(), strings.Replace(s3Bucket(t, true), "?", "/some/prefix?", 1))
		if err != nil {
			t.Fatal(err)
		}
		out["s3 with prefix"] = prefixed
	}
	return out
}

// Evidence must be write-once, so a bucket without object lock is refused
// unless the URL says it is a throwaway.
func TestS3RequiresObjectLock(t *testing.T) {
	if os.Getenv(S3Env) == "" {
		t.Skipf("set %s to run against an S3-compatible store", S3Env)
	}
	ctx := context.Background()
	url := s3Bucket(t, false)
	if _, err := Open(ctx, url); err == nil || !strings.Contains(err.Error(), "object lock is not enabled") {
		t.Fatalf("a bucket without object lock was opened: %v", err)
	}
	if _, err := Open(ctx, url+"&allow_unlocked=1"); err != nil {
		t.Fatalf("allow_unlocked did not open the bucket: %v", err)
	}
	missing := strings.Replace(url, "s3://tg-test-", "s3://tg-none-", 1)
	if _, err := Open(ctx, missing); err == nil || !strings.Contains(err.Error(), "bucket does not exist") {
		t.Fatalf("a missing bucket was opened: %v", err)
	}

	// On a locked bucket a stored object cannot be removed or replaced, even
	// by going around the store.
	locked := s3Bucket(t, true)
	s, err := Open(ctx, locked)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "t/a/seg/1", []byte("evidence")); err != nil {
		t.Fatal(err)
	}
	raw := s.(*S3)
	raw.client.PutObject(ctx, raw.bucket, "t/a/seg/1", strings.NewReader("replaced"), 8, minio.PutObjectOptions{})
	raw.client.RemoveObject(ctx, raw.bucket, "t/a/seg/1", minio.RemoveObjectOptions{})
	versions := 0
	for obj := range raw.client.ListObjects(ctx, raw.bucket, minio.ListObjectsOptions{Prefix: "t/a/seg/1", WithVersions: true}) {
		if obj.Err == nil && !obj.IsDeleteMarker {
			versions++
		}
	}
	if versions < 1 {
		t.Fatal("the original version is gone from a bucket with object lock")
	}
}

func TestStore(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.Put(ctx, "t/a/seg/x/1", []byte("one")); err != nil {
				t.Fatal(err)
			}
			got, err := s.Get(ctx, "t/a/seg/x/1")
			if err != nil || string(got) != "one" {
				t.Fatalf("%q %v", got, err)
			}

			// Write once: a second write is refused and changes nothing.
			err = s.Put(ctx, "t/a/seg/x/1", []byte("two"))
			if !errors.Is(err, ErrExists) {
				t.Fatalf("overwrite: %v", err)
			}
			if got, _ := s.Get(ctx, "t/a/seg/x/1"); string(got) != "one" {
				t.Fatalf("object changed to %q", got)
			}

			if _, err := s.Get(ctx, "t/a/seg/x/missing"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing: %v", err)
			}

			for _, k := range []string{"t/a/seg/x/3", "t/a/seg/x/2", "t/a/seg/y/1", "t/a/ckpt/1", "t/b/seg/x/1"} {
				if err := s.Put(ctx, k, []byte(k)); err != nil {
					t.Fatal(err)
				}
			}
			list := func(prefix string) []string {
				keys, err := s.List(ctx, prefix)
				if err != nil {
					t.Fatal(err)
				}
				return keys
			}
			if got := list("t/a/seg/"); !reflect.DeepEqual(got, []string{"t/a/seg/x/1", "t/a/seg/x/2", "t/a/seg/x/3", "t/a/seg/y/1"}) {
				t.Fatalf("%v", got)
			}
			if got := list("t/a/seg/x/"); len(got) != 3 {
				t.Fatalf("%v", got)
			}
			if got := list("t/zzz/"); len(got) != 0 {
				t.Fatalf("%v", got)
			}
			if got := list(""); len(got) != 6 {
				t.Fatalf("%v", got)
			}
			children, err := s.Children(ctx, "t/")
			if err != nil || !reflect.DeepEqual(children, []string{"a", "b"}) {
				t.Fatalf("%v %v", children, err)
			}
			if c, err := s.Children(ctx, "nothing/"); err != nil || len(c) != 0 {
				t.Fatalf("%v %v", c, err)
			}

			for _, bad := range []string{"", "/abs", "a//b", "a/../b", "trailing/", "./x"} {
				if err := s.Put(ctx, bad, []byte("x")); err == nil {
					t.Errorf("put accepted key %q", bad)
				}
				if _, err := s.Get(ctx, bad); err == nil {
					t.Errorf("get accepted key %q", bad)
				}
			}
			if s.Describe() == "" {
				t.Error("no description")
			}
		})
	}
}

// Only one of many writers racing for a key wins.
func TestPutRace(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			var wg sync.WaitGroup
			var mu sync.Mutex
			wins := 0
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					err := s.Put(ctx, "race/key", []byte(fmt.Sprintf("writer-%d", i)))
					if err == nil {
						mu.Lock()
						wins++
						mu.Unlock()
					} else if !errors.Is(err, ErrExists) {
						t.Errorf("unexpected error: %v", err)
					}
				}(i)
			}
			wg.Wait()
			if wins != 1 {
				t.Fatalf("%d writers won", wins)
			}
		})
	}
}

func TestDirDetails(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "store")
	s, err := NewDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "a/b", []byte("x")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "a", "b"))
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("stored object should be read-only: %v %v", info.Mode(), err)
	}
	// No temporary file is left behind or listed.
	entries, _ := os.ReadDir(filepath.Join(root, "a"))
	if len(entries) != 1 {
		t.Fatalf("%d entries beside the object", len(entries))
	}
	// Reopening sees what was written.
	again, _ := NewDir(root)
	if got, err := again.Get(ctx, "a/b"); err != nil || string(got) != "x" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestOpen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, "file://"+dir)
	if err != nil || s.Describe() != "file://"+dir {
		t.Fatalf("%v %v", s, err)
	}
	for _, bad := range []string{"", "/plain/path", "http://x", "s3://%zz"} {
		if _, err := Open(ctx, bad); err == nil {
			t.Errorf("opened %q", bad)
		}
	}
	// An S3 endpoint that is not there fails clearly instead of hanging.
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := Open(short, "s3://bucket?endpoint=127.0.0.1:1&insecure=1"); err == nil {
		t.Error("opened an unreachable S3 endpoint")
	}
}
