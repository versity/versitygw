// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//go:build linux && cgo && daos

package daos

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// holdLibraryRef keeps a container open for all tests. The last dfs_fini shuts
// the network of libdaos down, and doing that after every test aborts in libdaos
// now and then.
var (
	retainOnce  sync.Once
	retainedFS  *dfsFS
	retainedErr error
)

func holdLibraryRef(pool, sys, cont string) error {
	retainOnce.Do(func() {
		fs, err := openContainer(pool, sys, cont)
		retainedFS, retainedErr = fs, err
	})
	return retainedErr
}

func openLive(t *testing.T) (string, *Daos) {
	t.Helper()
	pool := os.Getenv("DAOS_POOL")
	cont := os.Getenv("DAOS_CONT")
	if pool == "" || cont == "" {
		t.Skip("DAOS_POOL and DAOS_CONT are required")
	}
	sys := os.Getenv("DAOS_SYS")
	if err := holdLibraryRef(pool, sys, cont); err != nil {
		t.Fatal(err)
	}
	bucket := "vgw-live-" + uuid.NewString()
	fs, err := openContainer(pool, sys, cont)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(bucket); err != nil {
		fs.Close()
		t.Fatal(err)
	}
	fs.Close()
	be, err := New(pool, cont, sys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		be.Shutdown()
		fs, err := openContainer(pool, sys, cont)
		if err != nil {
			t.Errorf("cleanup open: %v", err)
			return
		}
		defer fs.Close()
		if err := fs.Remove(bucket, true); err != nil && !errors.Is(err, errNotExist) {
			t.Errorf("cleanup bucket: %v", err)
		}
	})
	return bucket, be
}

func TestLivePutFileOverDirectoryIsConflict(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("dir/"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("dir/keep"),
		Body:   bytes.NewReader([]byte("keep")),
	}); err != nil {
		t.Fatal(err)
	}
	_, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("dir"),
		Body:   bytes.NewReader([]byte("file")),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)) {
		t.Fatalf("file over directory = %v", err)
	}
	got, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("dir/keep"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil || string(body) != "keep" {
		t.Fatalf("kept child %q %v", body, err)
	}
}

func TestLivePutLongComponentIsKeyTooLong(t *testing.T) {
	bucket, be := openLive(t)
	key := strings.Repeat("a", maxComponent+1)
	_, err := be.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString(key),
		Body:   bytes.NewReader([]byte("x")),
	})
	var long s3err.KeyTooLongError
	if !errors.As(err, &long) || long.Size != int64(maxComponent+1) || long.MaxSizeAllowed != int64(maxComponent) {
		t.Fatalf("long component = %v", err)
	}
	_, err = be.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString(key + "/child"),
		Body:   bytes.NewReader([]byte("x")),
	})
	long = s3err.KeyTooLongError{}
	if !errors.As(err, &long) || long.Size != int64(maxComponent+1) {
		t.Fatalf("long parent = %v", err)
	}
}

func TestLiveDeleteBucketKeepsAnUpload(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	created, err := be.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := be.DeleteBucket(ctx, bucket); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, bucket)) {
		t.Fatalf("delete = %v", err)
	}
	part := int32(1)
	if _, err := be.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        backend.GetPtrFromString(bucket),
		Key:           backend.GetPtrFromString("obj"),
		UploadId:      &created.UploadId,
		PartNumber:    &part,
		ContentLength: int64ptr(4),
		Body:          bytes.NewReader([]byte("part")),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLiveDeleteKeepsImplicitParents(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("a/b/c"),
		Body:   bytes.NewReader([]byte("c")),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := be.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("a/b/c"),
	}); err != nil {
		t.Fatal(err)
	}
	pool := os.Getenv("DAOS_POOL")
	fs, err := openContainer(pool, os.Getenv("DAOS_SYS"), os.Getenv("DAOS_CONT"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	for _, p := range []string{bucket + "/a", bucket + "/a/b"} {
		info, err := fs.Stat(p)
		if err != nil || !info.IsDir {
			t.Fatalf("%s = %+v %v", p, info, err)
		}
	}
	if err := be.DeleteBucket(ctx, bucket); err != nil {
		t.Fatalf("deletion of the bucket: %v", err)
	}
	if _, err := fs.Stat(bucket); !errors.Is(err, errNotExist) {
		t.Fatalf("the bucket after its deletion: %v", err)
	}
}

func TestLiveGetReadsTheWrittenObject(t *testing.T) {
	bucket, be := openLive(t)
	want := bytes.Repeat([]byte("z"), 1<<20)
	ctx := context.Background()
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("big"),
		Body:   bytes.NewReader(want),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("big"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, want) {
		t.Fatalf("got %d bytes, want %d", len(body), len(want))
	}
}

func TestLiveMultipartCompletes(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	key := "photos/a.jpg"
	ctype := "image/jpeg"
	created, err := be.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket:      backend.GetPtrFromString(bucket),
		Key:         backend.GetPtrFromString(key),
		ContentType: &ctype,
		Metadata:    map[string]string{"origin": "lab"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p1 := int32(1)
	p2 := int32(2)
	e1 := uploadLivePart(t, be, bucket, key, created.UploadId, p1, strings.Repeat("a", backend.MinPartSize))
	e2 := uploadLivePart(t, be, bucket, key, created.UploadId, p2, "world")
	listed, err := be.ListParts(ctx, &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString(bucket),
		Key:      backend.GetPtrFromString(key),
		UploadId: &created.UploadId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Parts) != 2 || listed.Parts[0].ETag != e1 || listed.Parts[1].ETag != e2 {
		t.Fatalf("parts = %+v", listed.Parts)
	}
	completed := []types.CompletedPart{
		{PartNumber: &p1, ETag: &e1},
		{PartNumber: &p2, ETag: &e2},
	}
	wantETag := `"2cfebadf2d1dc1268b6f9924a4e7c383-2"` // of the MD5 sums of both parts
	done, version, err := be.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          backend.GetPtrFromString(bucket),
		Key:             backend.GetPtrFromString(key),
		UploadId:        &created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		t.Fatal(err)
	}
	if version != "" || awsString(done.ETag) != wantETag {
		t.Fatalf("complete version %q etag %q want %q", version, awsString(done.ETag), wantETag)
	}
	got, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(body), strings.Repeat("a", backend.MinPartSize)) || !strings.HasSuffix(string(body), "world") || awsString(got.ContentType) != ctype || got.Metadata["origin"] != "lab" {
		t.Fatalf("object %q type %q meta %v", body, awsString(got.ContentType), got.Metadata)
	}
	if _, err := be.ListParts(ctx, &s3.ListPartsInput{
		Bucket:   backend.GetPtrFromString(bucket),
		Key:      backend.GetPtrFromString(key),
		UploadId: &created.UploadId,
	}); err == nil {
		t.Fatal("parts survived the completion")
	}
}

func TestLiveAbortLetsBucketDelete(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	created, err := be.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	p1 := int32(1)
	if _, err := be.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:        backend.GetPtrFromString(bucket),
		Key:           backend.GetPtrFromString("obj"),
		UploadId:      &created.UploadId,
		PartNumber:    &p1,
		ContentLength: int64ptr(4),
		Body:          bytes.NewReader([]byte("part")),
	}); err != nil {
		t.Fatal(err)
	}
	if err := be.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   backend.GetPtrFromString(bucket),
		Key:      backend.GetPtrFromString("obj"),
		UploadId: &created.UploadId,
	}); err != nil {
		t.Fatal(err)
	}
	if err := be.DeleteBucket(ctx, bucket); err != nil {
		t.Fatalf("delete after abort = %v", err)
	}
}

func TestLiveRangeGetSlicesTheObject(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	want := "0123456789"
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("ranged"),
		Body:   bytes.NewReader([]byte(want)),
	}); err != nil {
		t.Fatal(err)
	}
	rng := "bytes=2-5"
	got, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("ranged"),
		Range:  &rng,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "2345" {
		t.Fatalf("range = %q", body)
	}
}

func TestLiveCopyObjectPreservesMetadata(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	ctype := "text/plain"
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket:      backend.GetPtrFromString(bucket),
		Key:         backend.GetPtrFromString("src"),
		Body:        bytes.NewReader([]byte("copy me")),
		ContentType: &ctype,
		Metadata:    map[string]string{"origin": "lab"},
	}); err != nil {
		t.Fatal(err)
	}
	out, err := be.CopyObject(ctx, s3response.CopyObjectInput{
		Bucket:     backend.GetPtrFromString(bucket),
		Key:        backend.GetPtrFromString("dst/copied"),
		CopySource: backend.GetPtrFromString(bucket + "/src"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("dst/copied"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "copy me" || awsString(got.ContentType) != ctype || got.Metadata["origin"] != "lab" {
		t.Fatalf("copy %q type %q meta %v", body, awsString(got.ContentType), got.Metadata)
	}
	if awsString(got.ETag) != awsString(out.CopyObjectResult.ETag) {
		t.Fatalf("etag %q want %q", awsString(got.ETag), awsString(out.CopyObjectResult.ETag))
	}
}

func uploadLivePart(t *testing.T, be *Daos, bucket, key, uploadID string, n int32, body string) string {
	t.Helper()
	out, err := be.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:        backend.GetPtrFromString(bucket),
		Key:           backend.GetPtrFromString(key),
		UploadId:      &uploadID,
		PartNumber:    &n,
		ContentLength: int64ptr(int64(len(body))),
		Body:          bytes.NewReader([]byte(body)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return awsString(out.ETag)
}

func TestLiveRepeatedConnectionsOpenAndClose(t *testing.T) {
	pool := os.Getenv("DAOS_POOL")
	cont := os.Getenv("DAOS_CONT")
	if pool == "" || cont == "" {
		t.Skip("DAOS_POOL and DAOS_CONT are required")
	}
	sys := os.Getenv("DAOS_SYS")
	for i := 0; i < 8; i++ {
		handles := make([]*dfsFS, 4)
		for j := range handles {
			fs, err := openContainer(pool, sys, cont)
			if err != nil {
				t.Fatalf("round %d open %d: %v", i, j, err)
			}
			if _, err := fs.Stat(""); err == nil {
				t.Fatalf("round %d stat of empty path succeeded", i)
			}
			handles[j] = fs
		}
		for _, fs := range handles {
			if err := fs.Close(); err != nil {
				t.Fatalf("round %d close: %v", i, err)
			}
		}
	}
}

func TestLiveHeadReadsLongMetadata(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	for _, n := range []int{100, 256, 2000} {
		note := strings.Repeat("n", n)
		if _, err := be.PutObject(ctx, s3response.PutObjectInput{
			Bucket:   backend.GetPtrFromString(bucket),
			Key:      backend.GetPtrFromString("noted"),
			Body:     bytes.NewReader([]byte("x")),
			Metadata: map[string]string{"note": note},
		}); err != nil {
			t.Fatal(err)
		}
		head, err := be.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: backend.GetPtrFromString(bucket),
			Key:    backend.GetPtrFromString("noted"),
		})
		if err != nil {
			t.Fatalf("%d bytes of metadata: %v", n, err)
		}
		if head.Metadata["note"] != note {
			t.Fatalf("%d bytes of metadata came back as %d", n, len(head.Metadata["note"]))
		}
	}
}

// A name can go through a link that was made on the filesystem. A GET under
// one name has to survive what happens to its object under another.
func TestLiveReadersUnderALink(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	bucket, be := openLive(t)
	ctx := context.Background()
	put := func(t *testing.T, body []byte) {
		t.Helper()
		if _, err := be.PutObject(ctx, s3response.PutObjectInput{
			Bucket: backend.GetPtrFromString(bucket),
			Key:    backend.GetPtrFromString("data/obj"),
			Body:   bytes.NewReader(body),
		}); err != nil {
			t.Fatal(err)
		}
	}
	old := bytes.Repeat([]byte("old bytes "), 1<<20)
	put(t, old)
	if err := os.Symlink("data", filepath.Join(mount, bucket, "current")); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*testing.T){
		"overwrite": func(t *testing.T) { put(t, []byte("new")) },
		"delete": func(t *testing.T) {
			if _, err := be.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: backend.GetPtrFromString(bucket),
				Key:    backend.GetPtrFromString("data/obj"),
			}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			put(t, old)
			out, err := be.GetObject(ctx, &s3.GetObjectInput{
				Bucket: backend.GetPtrFromString(bucket),
				Key:    backend.GetPtrFromString("current/obj"),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer out.Body.Close()
			change(t)
			body, err := io.ReadAll(out.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(body, old) {
				t.Fatalf("%d bytes, not the ones of the opened object", len(body))
			}
		})
	}
}

// A key can be a link itself. Replacing it moves the link, and the object
// behind it keeps its readers.
func TestLiveOverwriteOfALink(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	bucket, be := openLive(t)
	ctx := context.Background()
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := be.PutObject(ctx, s3response.PutObjectInput{
			Bucket: backend.GetPtrFromString(bucket),
			Key:    backend.GetPtrFromString(key),
			Body:   bytes.NewReader(body),
		}); err != nil {
			t.Fatal(err)
		}
	}
	old := bytes.Repeat([]byte("old bytes "), 1<<20)
	put("real", old)
	for link, target := range map[string]string{"link": "real", "loop": "loop"} {
		if err := os.Symlink(target, filepath.Join(mount, bucket, link)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := be.GetObject(ctx, &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString(bucket),
		Key:    backend.GetPtrFromString("real"),
	})
	if err != nil {
		t.Fatal(err)
	}
	put("link", []byte("new"))
	put("loop", []byte("new"))
	put("real", []byte("new"))
	if body, err := io.ReadAll(out.Body); err != nil || !bytes.Equal(body, old) {
		t.Fatalf("%d bytes, %v", len(body), err)
	}
	out.Body.Close()
	ents, err := be.fs.ReadDir(bucket + "/" + tmpDirName)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if !ent.IsDir {
			t.Errorf("left behind: %s", ent.Name)
		}
	}
}

// Links made on the filesystem lead to the object, however many there are.
func TestLiveGetThroughLinks(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	bucket, be := openLive(t)
	ctx := context.Background()
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{
		Bucket: &bucket, Key: backend.GetPtrFromString("data/obj"), Body: strings.NewReader("bytes"),
	}); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"second": "data", "first": "second", "file": "data/obj", "alias": "file"} {
		if err := os.Symlink(target, filepath.Join(mount, bucket, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"data/obj", "second/obj", "first/obj", "file", "alias"} {
		out, err := be.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			t.Errorf("%s: %v", key, err)
			continue
		}
		body, err := io.ReadAll(out.Body)
		out.Body.Close()
		if err != nil || string(body) != "bytes" || *out.ETag != `"4b3a6218bb3e3a7303e8a171a60fcf92"` {
			t.Errorf("%s: %q with the ETag %s, %v", key, body, *out.ETag, err)
		}
	}
}

// A key that ends in a slash is a directory. Its DELETE leaves a file alone.
func TestLiveDeleteOfAFileAsADirectory(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	key, dir := "obj", "obj/"
	if _, err := be.PutObject(ctx, s3response.PutObjectInput{Bucket: &bucket, Key: &key, Body: strings.NewReader("bytes")}); err != nil {
		t.Fatal(err)
	}
	if _, err := be.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &dir}); err != nil {
		t.Error(err)
	}
	if _, err := be.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key}); err != nil {
		t.Errorf("the file after DELETE %s: %v", dir, err)
	}
}

// An overwrite between the lookup of a GET and the attributes it reads must not
// change what the GET returns.
func TestLiveGetDuringAnOverwrite(t *testing.T) {
	bucket, be := openLive(t)
	ctx := context.Background()
	key := "obj"
	put := func(body string) error {
		_, err := be.PutObject(ctx, s3response.PutObjectInput{Bucket: &bucket, Key: &key, Body: strings.NewReader(body)})
		return err
	}
	if err := put("old"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	be.fs = &attrHookFS{FS: be.fs, hook: func() {
		go func() { done <- put("new") }()
		time.Sleep(time.Second)
	}}
	out, err := be.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(out.Body)
	out.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%q", fmt.Sprintf("%x", md5.Sum(body))); *out.ETag != want {
		t.Errorf("%q with the ETag %s, want %s", body, *out.ETag, want)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// kind has to agree with the calls that also return the size, and a DELETE has
// to work in a bucket that the gateway never wrote to.
func TestLiveDeleteOfAForeignObject(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	bucket, be := openLive(t)
	dir := filepath.Join(mount, bucket)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{bucket, bucket + "/file", bucket + "/link"} {
		obj, want, err := lookupStat(be.fs, p, openRead|openNoFollow)
		if err != nil {
			t.Fatal(err)
		}
		be.fs.Release(obj)
		got, err := kind(be.fs, p)
		if err != nil || got.IsDir != want.IsDir || got.IsLink != want.IsLink || got.ID != want.ID {
			t.Errorf("%s: %+v, %v, want %+v", p, got, err, want)
		}
	}
	if _, err := kind(be.fs, bucket+"/gone"); !errors.Is(err, errNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	for _, key := range []string{"link", "file", "gone"} {
		if _, err := be.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key}); err != nil {
			t.Errorf("DELETE %s: %v", key, err)
		}
	}
	left, err := be.fs.ReadDir(bucket)
	if err != nil || len(left) != 1 || left[0].Name != tmpDirName {
		t.Errorf("left in the bucket: %+v, %v", left, err)
	}
}

// Run it with DFS_USE_DTX=1 as well.
func TestLiveLinksCanBeDeleted(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	bucket, be := openLive(t)
	dir := filepath.Join(mount, bucket)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "dangling", "replaced"} {
		target := "file"
		if name == "dangling" {
			target = "nowhere"
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"link", "dangling"} {
		if _, err := be.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key}); err != nil {
			t.Errorf("DELETE %s: %v", key, err)
		}
	}
	if err := tryPut(be, bucket, "replaced", "new"); err != nil {
		t.Errorf("PUT onto a link: %v", err)
	}
	for key, want := range map[string]string{"replaced": "new", "file": "bytes"} {
		if body, err := tryRead(be, bucket, key); err != nil || body != want {
			t.Errorf("%s: read %q, %v", key, body, err)
		}
	}
	left, err := be.fs.ReadDir(bucket)
	if err != nil || len(left) != 3 {
		t.Errorf("left in the bucket: %+v, %v", left, err)
	}
}

// listWhile lists a directory of 20 objects again and again for some seconds,
// while change runs in a loop. check gets every listing.
func listWhile(t *testing.T, bucket string, be *Daos, change func(round int) error, check func([]s3response.Object)) {
	t.Helper()
	for i := range 20 {
		if err := tryPut(be, bucket, fmt.Sprintf("dir/obj%02d", i), "x"); err != nil {
			t.Fatal(err)
		}
	}
	end, done := time.Now().Add(8*time.Second), make(chan error, 1)
	go func() {
		for n := 0; time.Now().Before(end); n++ {
			if err := change(n); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for time.Now().Before(end) {
		out, err := be.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{Bucket: &bucket, MaxKeys: int32ptr(100)})
		if err != nil {
			t.Error(err)
			break
		}
		check(out.Contents)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestLiveListingWhileAFileIsRemoved(t *testing.T) {
	bucket, be := openLive(t)
	key, all, short := "dir/other", 0, 0
	listWhile(t, bucket, be, func(int) error {
		if err := tryPut(be, bucket, key, "x"); err != nil {
			return err
		}
		_, err := be.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
		return err
	}, func(objs []s3response.Object) {
		all++
		if len(objs) < 20 {
			short++
		}
	})
	if all == 0 || short > 0 {
		t.Errorf("%d of %d listings miss objects that nobody removed", short, all)
	}
}

func TestLiveListingDuringOverwrites(t *testing.T) {
	bucket, be := openLive(t)
	key, bodies := "dir/other", []string{"x", "longer"}
	if err := tryPut(be, bucket, key, bodies[0]); err != nil {
		t.Fatal(err)
	}
	want := 21
	if mount := os.Getenv("DAOS_DFUSE"); mount != "" {
		// A link to the same object.
		if err := os.Symlink("other", filepath.Join(mount, bucket, "dir", "zlink")); err != nil {
			t.Fatal(err)
		}
		want++
	}
	all, short, torn := 0, 0, 0
	listWhile(t, bucket, be, func(round int) error {
		return tryPut(be, bucket, key, bodies[round%2])
	}, func(objs []s3response.Object) {
		all++
		if len(objs) != want {
			short++
		}
		for _, obj := range objs {
			body := bodies[0]
			if *obj.Size > 1 {
				body = bodies[1]
			}
			// Through a link the ETag can be missing for a moment.
			if *obj.ETag != fmt.Sprintf("%q", fmt.Sprintf("%x", md5.Sum([]byte(body)))) && !strings.HasSuffix(*obj.Key, "zlink") {
				torn++
			}
		}
	})
	if all == 0 || short > 0 || torn > 0 {
		t.Errorf("of %d listings %d miss an object, and %d objects have the ETag of another version", all, short, torn)
	}
}

// The size of a file takes much longer to get than its kind. Reading a
// directory must not ask for it.
func TestLiveReadDirReturnsKinds(t *testing.T) {
	bucket, be := openLive(t)
	dir := bucket + "/dir"
	if err := tryPut(be, bucket, "dir/file", "bytes"); err != nil {
		t.Fatal(err)
	}
	if err := be.fs.Mkdir(dir + "/sub"); err != nil {
		t.Fatal(err)
	}
	want := map[string]Info{"file": {Name: "file"}, "sub": {Name: "sub", IsDir: true}}
	if mount := os.Getenv("DAOS_DFUSE"); mount != "" {
		if err := os.Symlink("nowhere", filepath.Join(mount, dir, "link")); err != nil {
			t.Fatal(err)
		}
		want["link"] = Info{Name: "link", IsLink: true}
	}
	ents, err := be.fs.ReadDir(dir)
	if err != nil || len(ents) != len(want) {
		t.Fatalf("read %+v, %v", ents, err)
	}
	for _, ent := range ents {
		ent.ID = nil
		if ent != want[ent.Name] {
			t.Errorf("read %+v, want %+v", ent, want[ent.Name])
		}
	}
}

// While its only object is replaced through links, neither the directory nor a
// link on the way to it is deleted.
func TestLiveDeleteOfADirectoryDuringAnOverwrite(t *testing.T) {
	mount := os.Getenv("DAOS_DFUSE")
	if mount == "" {
		t.Skip("DAOS_DFUSE is required")
	}
	for dir, want := range map[string]error{"data/sub/": s3err.GetAPIError(s3err.ErrDirectoryNotEmpty), "inner/": nil} {
		bucket, be := openLive(t)
		remove := func(key string) error {
			_, err := be.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
			return err
		}
		if err := tryPut(be, bucket, "data/sub/obj", "old"); err != nil {
			t.Fatal(err)
		}
		for link, target := range map[string]string{"inner": "data", "outer": "inner/sub"} {
			if err := os.Symlink(target, filepath.Join(mount, bucket, link)); err != nil {
				t.Fatal(err)
			}
		}
		fs := be.fs
		var done chan error
		be.fs = &retireHookFS{FS: fs, hook: func() {
			done = make(chan error, 1)
			go func() { done <- remove(dir) }()
			time.Sleep(300 * time.Millisecond)
		}}
		if err := tryPut(be, bucket, "outer/obj", "new"); err != nil {
			t.Errorf("%s: the PUT returned %v", dir, err)
		}
		if done == nil {
			t.Fatalf("%s: the old object was not moved aside", dir)
		}
		if err := <-done; !errors.Is(err, want) {
			t.Errorf("%s: the DELETE returned %v, want %v", dir, err, want)
		}
		be.fs = fs
		if body, err := tryRead(be, bucket, "data/sub/obj"); err != nil || body != "new" {
			t.Errorf("%s: read %q, %v", dir, body, err)
		}
		for _, key := range []string{"data/sub/obj", "data/sub/", "data/"} {
			if err := remove(key); err != nil {
				t.Errorf("%s: then the DELETE of %s returned %v", dir, key, err)
			}
		}
	}
}
