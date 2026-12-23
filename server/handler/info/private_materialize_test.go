package info

import (
	"context"
	"io"
	"mime/multipart"
	"testing"

	"faynoSync/server/utils"

	"github.com/spf13/viper"
)

type upload struct {
	bucket string
	key    string
	public bool
	body   string
}

// Embedding a nil interface makes any storage call the test did not stub panic.
type recordingStorageClient struct {
	utils.StorageClient
	uploads []upload
}

func (r *recordingStorageClient) record(bucket, key string, file multipart.File, public bool) {
	body, _ := io.ReadAll(file)
	r.uploads = append(r.uploads, upload{bucket: bucket, key: key, public: public, body: string(body)})
}

func (r *recordingStorageClient) UploadObject(_ context.Context, bucket, key string, file multipart.File, _ string) error {
	r.record(bucket, key, file, false)
	return nil
}

func (r *recordingStorageClient) UploadPublicObject(_ context.Context, bucket, key string, file multipart.File, _ string) (string, error) {
	r.record(bucket, key, file, true)
	return "", nil
}

func TestFeedBucket(t *testing.T) {
	env := viper.New()
	env.Set("S3_BUCKET_NAME", "public")
	env.Set("S3_BUCKET_NAME_PRIVATE", "private")
	if got := feedBucket(env, true); got != "private" {
		t.Fatalf("private app feed bucket = %q, want private", got)
	}
	if got := feedBucket(env, false); got != "public" {
		t.Fatalf("public app feed bucket = %q, want public", got)
	}
}

func TestPrivateFeedsAreWrittenPrivately(t *testing.T) {
	ctx := context.Background()
	writers := map[string]func(utils.StorageClient, bool) error{
		"sparkle": func(s utils.StorageClient, private bool) error {
			return writeSparkleFeed(ctx, s, "bucket", "sparkle/acme/MyApp/darwin/arm64/appcast.nightly.xml", []byte("<rss/>"), private)
		},
		"velopack": func(s utils.StorageClient, private bool) error {
			return writeVelopackFeed(ctx, s, "bucket", "velopack/acme/MyApp/darwin/arm64/releases.nightly.json", []byte(`{"Assets":[]}`), private)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			for _, private := range []bool{true, false} {
				store := &recordingStorageClient{}
				if err := write(store, private); err != nil {
					t.Fatalf("private=%v: %v", private, err)
				}
				if len(store.uploads) != 1 {
					t.Fatalf("private=%v: %d uploads, want 1", private, len(store.uploads))
				}
				if store.uploads[0].public == private {
					t.Fatalf("private=%v: written with public ACL=%v", private, store.uploads[0].public)
				}
				if store.uploads[0].body == "" {
					t.Fatalf("private=%v: empty feed written", private)
				}
			}
		})
	}
}
