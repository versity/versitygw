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

package daos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func newTest(t *testing.T) (*Daos, *Fake) {
	t.Helper()
	fs := NewFake()
	if err := fs.Mkdir("bucket"); err != nil {
		t.Fatal(err)
	}
	return NewWithFS(fs), fs
}

func put(t *testing.T, d *Daos, key, body, ctype string, meta map[string]string) string {
	t.Helper()
	out, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:      backend.GetPtrFromString("bucket"),
		Key:         backend.GetPtrFromString(key),
		Body:        bytes.NewReader([]byte(body)),
		ContentType: backend.GetPtrFromString(ctype),
		Metadata:    meta,
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.ETag
}

func TestPutGetHeadRoundTrip(t *testing.T) {
	d, _ := newTest(t)
	etag := put(t, d, "dir/obj", "hello", "text/plain", map[string]string{"color": "blue"})

	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("dir/obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello" || awsString(got.ETag) != etag || awsString(got.ContentType) != "text/plain" {
		t.Fatalf("get = %q etag %q type %q", body, awsString(got.ETag), awsString(got.ContentType))
	}
	if got.Metadata["color"] != "blue" {
		t.Fatalf("metadata = %v", got.Metadata)
	}

	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("dir/obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if awsString(head.ETag) != etag || head.ContentLength == nil || *head.ContentLength != 5 {
		t.Fatalf("head etag %q len %v", awsString(head.ETag), head.ContentLength)
	}
}

func TestReplaceDoesNotServeTheOldObject(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "obj", "one", "", nil)
	put(t, d, "obj", "two", "", nil)

	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "two" {
		t.Fatalf("live object = %q", body)
	}
}

func TestMissingBucketAndKey(t *testing.T) {
	d, _ := newTest(t)
	_, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("missing"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "missing")) {
		t.Fatalf("bucket err = %v", err)
	}
	_, err = d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("missing"),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
		t.Fatalf("key err = %v", err)
	}
}

func TestDirectoryObject(t *testing.T) {
	d, _ := newTest(t)
	etag := put(t, d, "folder/", "", "", nil)
	if etag != emptyMD5 {
		t.Fatalf("etag = %q", etag)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("folder/"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if awsString(got.ContentType) != backend.DirContentType {
		t.Fatalf("type = %q", awsString(got.ContentType))
	}
	_, err = d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("folder/"),
		Body:   bytes.NewReader([]byte("x")),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)) {
		t.Fatalf("data err = %v", err)
	}
}

func TestConditionalAndVersionRejects(t *testing.T) {
	d, _ := newTest(t)
	match := "\"abc\""
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:  backend.GetPtrFromString("bucket"),
		Key:     backend.GetPtrFromString("obj"),
		IfMatch: &match,
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented)) {
		t.Fatalf("put match = %v", err)
	}
	ver := "1"
	_, err = d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket:    backend.GetPtrFromString("bucket"),
		Key:       backend.GetPtrFromString("obj"),
		VersionId: &ver,
	})
	if err == nil || !errors.Is(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, "1")) {
		t.Fatalf("version = %v", err)
	}
	algo := "AES256"
	_, err = d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:               backend.GetPtrFromString("bucket"),
		Key:                  backend.GetPtrFromString("obj"),
		SSECustomerAlgorithm: &algo,
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented)) {
		t.Fatalf("sse = %v", err)
	}
}

func TestDeleteAndDeleteObjects(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "a", "a", "", nil)
	put(t, d, "keep/", "", "", nil)
	put(t, d, "keep/child", "c", "", nil)
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a"),
	}); err != nil {
		t.Fatal(err)
	}
	ver := "1"
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:    backend.GetPtrFromString("bucket"),
		Key:       backend.GetPtrFromString("a"),
		VersionId: &ver,
	}); !errors.Is(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, "1")) {
		t.Fatalf("version = %v", err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("missing"),
		Key:    backend.GetPtrFromString("a"),
	}); !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "missing")) {
		t.Fatalf("bucket = %v", err)
	}
	_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("keep/"),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)) {
		t.Fatalf("dir delete = %v", err)
	}
	res, err := d.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: backend.GetPtrFromString("keep/child")},
			{Key: backend.GetPtrFromString("gone")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 2 || len(res.Error) != 0 {
		t.Fatalf("result deleted %d errors %d", len(res.Deleted), len(res.Error))
	}
}

func TestReadGetters(t *testing.T) {
	d, _ := newTest(t)
	acl, err := d.GetBucketAcl(context.Background(), &s3.GetBucketAclInput{Bucket: backend.GetPtrFromString("bucket")})
	if err != nil || len(acl) != 0 {
		t.Fatalf("acl %q err %v", acl, err)
	}
	_, err = d.GetBucketPolicy(context.Background(), "bucket")
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucketPolicy)) {
		t.Fatalf("policy = %v", err)
	}
	_, err = d.GetObjectLockConfiguration(context.Background(), "bucket")
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)) {
		t.Fatalf("lock = %v", err)
	}
	_, err = d.GetBucketAcl(context.Background(), &s3.GetBucketAclInput{Bucket: backend.GetPtrFromString("nope")})
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "nope")) {
		t.Fatalf("missing acl = %v", err)
	}
}

func TestFailedPutRemovesTemporaryName(t *testing.T) {
	d, fs := newTest(t)
	fs.FailNextMove()
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
		Body:   bytes.NewReader([]byte("hello")),
	})
	if err == nil {
		t.Fatal("put succeeded")
	}
	left, err := fs.ReadDir("bucket/.sgwtmp")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temporary names left: %+v", left)
	}
	if _, err := fs.Stat("bucket/obj"); !errors.Is(err, errNotExist) {
		t.Fatalf("destination stat = %v", err)
	}
}

func TestObjectLockWriteNotImplemented(t *testing.T) {
	d, _ := newTest(t)
	mode := types.ObjectLockModeGovernance
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:         backend.GetPtrFromString("bucket"),
		Key:            backend.GetPtrFromString("obj"),
		ObjectLockMode: mode,
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented)) {
		t.Fatalf("lock write = %v", err)
	}
}

func TestXattrLimit(t *testing.T) {
	fs := NewFake()
	obj, err := fs.Open("wide", openWrite|openCreate)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.SetXattr(obj, "n", bytes.Repeat([]byte("a"), maxXattrLen+1)); !errors.Is(err, errNameLong) {
		t.Fatalf("limit = %v", err)
	}
}

func TestPutHeadersRoundTrip(t *testing.T) {
	d, _ := newTest(t)
	enc := "gzip"
	lang := "en"
	disp := "attachment"
	cache := "max-age=60"
	exp := "Wed, 21 Oct 2015 07:28:00 GMT"
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:             backend.GetPtrFromString("bucket"),
		Key:                backend.GetPtrFromString("obj"),
		Body:               bytes.NewReader([]byte("hello")),
		ContentEncoding:    &enc,
		ContentLanguage:    &lang,
		ContentDisposition: &disp,
		CacheControl:       &cache,
		Expires:            &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if awsString(got.ContentEncoding) != enc || awsString(got.ContentLanguage) != lang || awsString(got.ContentDisposition) != disp || awsString(got.CacheControl) != cache || awsString(got.ExpiresString) != exp {
		t.Fatalf("get headers enc %q lang %q disp %q cache %q exp %q", awsString(got.ContentEncoding), awsString(got.ContentLanguage), awsString(got.ContentDisposition), awsString(got.CacheControl), awsString(got.ExpiresString))
	}
	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if awsString(head.ContentEncoding) != enc || awsString(head.ExpiresString) != exp {
		t.Fatalf("head enc %q exp %q", awsString(head.ContentEncoding), awsString(head.ExpiresString))
	}
}

func TestDirectoryPutKeepsMetadata(t *testing.T) {
	d, _ := newTest(t)
	cache := "max-age=60"
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:       backend.GetPtrFromString("bucket"),
		Key:          backend.GetPtrFromString("folder/"),
		Body:         bytes.NewReader(nil),
		Metadata:     map[string]string{"origin": "lab"},
		CacheControl: &cache,
	})
	if err != nil {
		t.Fatal(err)
	}
	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("folder/"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if head.Metadata["origin"] != "lab" || awsString(head.ContentType) != backend.DirContentType || awsString(head.CacheControl) != "max-age=60" {
		t.Fatalf("head meta %v type %q", head.Metadata, awsString(head.ContentType))
	}
	_, err = d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("folder/"),
		Body:   bytes.NewReader(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	head, err = d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("folder/"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if head.Metadata["origin"] != "" || awsString(head.CacheControl) != "" {
		t.Fatalf("cleared head meta %v cache %q", head.Metadata, awsString(head.CacheControl))
	}
}

func TestPutLongComponentIsKeyTooLong(t *testing.T) {
	d, _ := newTest(t)
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(strings.Repeat("a", maxComponent+1)),
		Body:   bytes.NewReader([]byte("x")),
	})
	var long s3err.KeyTooLongError
	if !errors.As(err, &long) {
		t.Fatalf("put = %v", err)
	}
	if long.Size != int64(maxComponent+1) || long.MaxSizeAllowed != int64(maxComponent) {
		t.Fatalf("size %d max %d", long.Size, long.MaxSizeAllowed)
	}
	_, err = d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(strings.Repeat("b", maxComponent+1) + "/child"),
		Body:   bytes.NewReader([]byte("x")),
	})
	if !errors.As(err, &long) || long.Size != int64(maxComponent+1) {
		t.Fatalf("parent put = %v size %d", err, long.Size)
	}
}

func TestDeleteSlashKeyDoesNotRemoveSibling(t *testing.T) {
	d, _ := newTest(t)
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a/b"),
		Body:   bytes.NewReader([]byte("keep")),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a/b/"),
	})
	if err != nil {
		t.Fatalf("delete = %v", err)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a/b"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "keep" {
		t.Fatalf("body %q", body)
	}
}

func TestReservedTempKeyIsRejected(t *testing.T) {
	d, fs := newTest(t)
	for _, key := range []string{".sgwtmp/user-data", "foo/../.sgwtmp/x", ".sgwtmp", ".SGWTMP/file"} {
		_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
			Bucket: backend.GetPtrFromString("bucket"),
			Key:    backend.GetPtrFromString(key),
			Body:   bytes.NewReader([]byte("hidden")),
		})
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)) {
			t.Fatalf("put %s = %v", key, err)
		}
	}
	put(t, d, ".sgwtmp/../ok", "visible", "", nil)
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("ok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	got.Body.Close()
	if string(body) != "visible" {
		t.Fatalf("body %q", body)
	}
	_, err = d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString(".sgwtmp/copied"),
		CopySource: backend.GetPtrFromString("bucket/ok"),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)) {
		t.Fatalf("copy = %v", err)
	}
	_, err = d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(".sgwtmp/parted"),
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)) {
		t.Fatalf("create = %v", err)
	}
	if _, err := fs.Stat("bucket/.sgwtmp/user-data"); !errors.Is(err, errNotExist) {
		t.Fatalf("reserved object stat = %v", err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("ok"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteKeepsImplicitParents(t *testing.T) {
	d, fs := newTest(t)
	put(t, d, "a/b/c", "nested", "", nil)
	put(t, d, "a/keep", "stay", "", nil)
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a/b/c"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat("bucket/a/b"); err != nil {
		t.Fatalf("parent = %v", err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("a/keep"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat("bucket/a"); err != nil {
		t.Fatalf("ancestor = %v", err)
	}
	if err := d.DeleteBucket(context.Background(), "bucket"); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("bucket = %v", err)
	}
	if err := fs.Mkdir("bucket/plain"); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Open("bucket/plain/child", openCreate|openWrite); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("plain/child"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat("bucket/plain"); err != nil {
		t.Fatalf("unmarked dir = %v", err)
	}
}

func TestDeleteKeepsExplicitDirectory(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "keep/", "", "", nil)
	put(t, d, "keep/file", "child", "", nil)
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("keep/file"),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("keep/"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = got.Body.Close()
	if err := d.DeleteBucket(context.Background(), "bucket"); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("explicit directory bucket = %v", err)
	}
}

func TestGetRanges(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "obj", "0123456789", "", nil)
	put(t, d, "empty", "", "", nil)
	get := func(key, spec string) (*s3.GetObjectOutput, error) {
		return d.GetObject(context.Background(), &s3.GetObjectInput{
			Bucket: backend.GetPtrFromString("bucket"),
			Key:    &key,
			Range:  &spec,
		})
	}
	for _, tt := range []struct{ key, spec, body, contentRange string }{
		{"obj", "bytes=2-4", "234", "bytes 2-4/10"},
		{"obj", "bytes=4-", "456789", "bytes 4-9/10"},
		{"obj", "bytes=-3", "789", "bytes 7-9/10"},
		{"obj", "bytes=8-20", "89", "bytes 8-9/10"},
		// These are ignored.
		{"obj", "bytes=5-2", "0123456789", ""},
		{"obj", "2-4", "0123456789", ""},
		{"empty", "bytes=-1", "", ""},
	} {
		out, err := get(tt.key, tt.spec)
		if err != nil {
			t.Errorf("%s of %s: %v", tt.spec, tt.key, err)
			continue
		}
		body, err := io.ReadAll(out.Body)
		out.Body.Close()
		if err != nil || string(body) != tt.body || awsString(out.ContentRange) != tt.contentRange {
			t.Errorf("%s of %s: body %q, range %q, %v", tt.spec, tt.key, body, awsString(out.ContentRange), err)
		}
	}
	if _, err := get("obj", "bytes=10-"); !errors.Is(err, s3err.GetInvalidRangeErr("bytes=10-", 10)) {
		t.Errorf("range after the end: %v", err)
	}
}

// countingWriter keeps the size of every Write.
type countingWriter struct {
	sizes []int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.sizes = append(c.sizes, len(p))
	return len(p), nil
}

func TestGetBodyWriteToBatchesReads(t *testing.T) {
	d, fs := newTest(t)
	const size = 1 << 20
	body := make([]byte, size)
	for i := range body {
		body[i] = byte(i)
	}
	fs.SetDefaultChunk(size)
	put(t, d, "big", string(body), "", nil)

	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("big"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	cw := &countingWriter{}
	n, err := got.Body.(io.WriterTo).WriteTo(cw)
	if err != nil {
		t.Fatal(err)
	}
	if n != size {
		t.Fatalf("wrote %d bytes, want %d", n, size)
	}
	if calls := fs.ReadCalls(); calls != 1 {
		t.Fatalf("Read calls = %d, want 1", calls)
	}
	if len(cw.sizes) != 1 || cw.sizes[0] != size {
		t.Fatalf("write sizes = %v, want one %d", cw.sizes, size)
	}
}

func TestGetBodyWriteToOfARange(t *testing.T) {
	d, fs := newTest(t)
	const size = 1 << 20
	fs.SetDefaultChunk(size)
	body := make([]byte, 3*size)
	for i := range body {
		body[i] = byte(i / 5000)
	}
	put(t, d, "big", string(body), "", nil)

	start, end := size/2, size/2+2*size
	rng := fmt.Sprintf("bytes=%d-%d", start, end-1)
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("big"),
		Range:  &rng,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	var out bytes.Buffer
	if _, err := got.Body.(io.WriterTo).WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), body[start:end]) {
		t.Fatalf("read %d bytes, and not those of the range", out.Len())
	}
	if calls := fs.ReadCalls(); calls != 2 {
		t.Fatalf("Read calls = %d, want 2", calls)
	}
}

func TestGetBodyWriteToSmallGetSkipsChunkQuery(t *testing.T) {
	d, fs := newTest(t)
	fs.SetDefaultChunk(1 << 20)
	put(t, d, "small", "hello", "", nil)

	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("small"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	before := fs.ChunkSizeReads()
	cw := &countingWriter{}
	n, err := got.Body.(io.WriterTo).WriteTo(cw)
	if err != nil || n != 5 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	if calls := fs.ChunkSizeReads() - before; calls != 0 {
		t.Fatalf("ChunkSize calls = %d, want 0", calls)
	}
	if calls := fs.ReadCalls(); calls != 1 {
		t.Fatalf("Read calls = %d, want 1", calls)
	}
}

func TestGetBodyWriteToSurfacesShortRead(t *testing.T) {
	d, fs := newTest(t)
	// The object gets shorter while it is read.
	put(t, d, "vanish", "0123456789", "", nil)
	fs.SetDefaultChunk(1 << 20)
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("vanish"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	if err := fs.Truncate("bucket/vanish", 4); err != nil {
		t.Fatal(err)
	}
	cw := &countingWriter{}
	_, err = got.Body.(io.WriterTo).WriteTo(cw)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want ErrUnexpectedEOF", err)
	}
	if got := cw.sizes; len(got) != 1 || got[0] != 4 {
		t.Fatalf("write sizes = %v, want one 4 before the error", got)
	}
}

func TestGetBodyWriteToPropagatesWriteError(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "obj", "0123456789", "", nil)
	got, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	errFail := errors.New("sink failed")
	n, err := got.Body.(io.WriterTo).WriteTo(failWriter{errFail})
	if !errors.Is(err, errFail) {
		t.Fatalf("err = %v, want %v", err, errFail)
	}
	if n != 0 {
		t.Fatalf("wrote %d bytes before failure, want 0", n)
	}
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func TestPutRemovesNoTags(t *testing.T) {
	d, fs := newTest(t)
	rmCalls := fs.RemovedXattrs()
	put(t, d, "obj", "one", "", nil)
	put(t, d, "obj", "two", "", nil)
	if got := fs.RemovedXattrs() - rmCalls; got != 0 {
		t.Fatalf("xattr removals = %d, want 0", got)
	}
}

func TestUploadPartCopyReadsInChunks(t *testing.T) {
	d, fs := newTest(t)
	src := strings.Repeat("a", 8<<20)
	put(t, d, "big", src, "", nil)
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("photos/b.jpg"),
	})
	if err != nil {
		t.Fatal(err)
	}
	partNumber := int32(1)
	res, err := d.UploadPartCopy(context.Background(), &s3.UploadPartCopyInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString("photos/b.jpg"),
		UploadId:   &created.UploadId,
		PartNumber: &partNumber,
		CopySource: backend.GetPtrFromString("/bucket/big"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ETag == nil {
		t.Fatal("missing etag")
	}
	if got := fs.ReadCalls(); got < 2 {
		t.Fatalf("source reads = %d", got)
	}
}

func TestTemporaryNameFurtherDown(t *testing.T) {
	d, _ := newTest(t)
	key := "dir/" + tmpDirName + "/file"
	put(t, d, key, "x", "", nil)
	got, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{Bucket: backend.GetPtrFromString("bucket")})
	if err != nil || !slices.Equal(objectKeys(got.Contents), []string{key}) {
		t.Fatalf("listed %q, %v", objectKeys(got.Contents), err)
	}
}

func TestTemporaryFilesCannotBeDeleted(t *testing.T) {
	d, fs := newTest(t)
	id := startUpload(t, d, "obj").UploadId
	uploadPart(t, d, "obj", id, 1, "part")
	part := path.Join(mpHashDir("bucket", "obj"), id, "1")
	key := strings.TrimPrefix(part, "bucket/")
	_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    &key,
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)) {
		t.Errorf("got %v", err)
	}
	if _, err := fs.Stat(part); err != nil {
		t.Errorf("the part: %v", err)
	}
}
