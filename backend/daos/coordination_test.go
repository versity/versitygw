// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.  See the License for the specific language governing
// permissions and limitations under the License.

package daos

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3response"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func putBody(t *testing.T, d *Daos, key string, body []byte) {
	t.Helper()
	if _, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(key),
		Body:   bytes.NewReader(body),
	}); err != nil {
		t.Fatal(err)
	}
}

// A GET that began before an overwrite returns the old object to its end.
func TestOverwriteKeepsTheReader(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "obj", bytes.Repeat([]byte("a"), 1024))
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	putBody(t, d, "obj", bytes.Repeat([]byte("b"), 1024))
	got, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.Repeat([]byte("a"), 1024)) {
		t.Fatalf("read %q after the overwrite", got[:8])
	}
	out.Body.Close()
}

// So does one that began before a DELETE.
func TestDeleteKeepsTheReader(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "obj", bytes.Repeat([]byte("x"), 512))
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 512 {
		t.Fatalf("read %d bytes after the DELETE, want 512", len(got))
	}
	out.Body.Close()
}

// The last reader of an object that was replaced removes it.
func TestLastReaderRemovesTheObject(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("v1"))
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	putBody(t, d, "obj", []byte("v2"))
	out.Body.Close()
	ents, err := fs.ReadDir("bucket/.sgwtmp")
	if err == nil {
		for _, ent := range ents {
			if strings.HasPrefix(ent.Name, "retire-") {
				t.Fatalf("%s is still there", ent.Name)
			}
		}
	}
}

func TestCopyIfMatchMissingDestIsRejected(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "src", []byte("data"))
	m := `"deadbeef"`
	_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString("dst"),
		CopySource: backend.GetPtrFromString("/bucket/src"),
		IfMatch:    &m,
	})
	if err == nil || !strings.Contains(err.Error(), "NoSuchKey") {
		t.Fatalf("copy with If-Match on missing dest = %v, want NoSuchKey", err)
	}
}

// Two operations on one key never move their files to the same name.
func TestRetireNamesDiffer(t *testing.T) {
	a, b := retireName("obj"), retireName("obj")
	if a == b {
		t.Fatalf("two operations on one key share retire name %s", a)
	}
	if len(a) > 255 {
		t.Fatalf("retire name %d bytes exceeds component limit", len(a))
	}
}

// If the new object cannot get its name, the old one gets it back.
func TestPublishFailurePreservesOldObject(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	fs.FailMoveOn(2) // the first one moves the old object aside
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
		Body:   bytes.NewReader([]byte("new")),
	})
	if err == nil {
		t.Fatal("put unexpectedly succeeded with injected publish failure")
	}
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(out.Body)
	out.Body.Close()
	if string(got) != "old" {
		t.Fatalf("destination holds %q after failed publish, want old", got)
	}
}

// An upload that was left half way takes no more parts and is not completed.
func TestHeldUploadIsRefused(t *testing.T) {
	d, _ := newTest(t)
	created := startUpload(t, d, "obj")
	id := created.UploadId
	etag := uploadPart(t, d, "obj", id, 1, "part-1")
	if err := d.coord.holdUpload("bucket", "obj", id, nil); err == nil {
		t.Fatal("no error")
	}
	if _, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString("obj"),
		UploadId:   &id,
		PartNumber: int32ptr(2),
		Body:       bytes.NewReader([]byte("part-2")),
	}); err == nil {
		t.Fatal("it took a part")
	}
	if _, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:          backend.GetPtrFromString("bucket"),
		Key:             backend.GetPtrFromString("obj"),
		UploadId:        &id,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: int32ptr(1), ETag: &etag}}},
	}); err == nil {
		t.Fatal("it was completed")
	}
}

// A moved file that has no record keeps its bucket after a restart.
func TestRestartFindsAFileWithoutARecord(t *testing.T) {
	_, fs := newTest(t)
	if err := fs.Mkdir("bucket/.sgwtmp"); err != nil {
		t.Fatal(err)
	}
	if err := plantFile(fs, "bucket/.sgwtmp/retire-1"); err != nil {
		t.Fatal(err)
	}
	c := newCoord()
	c.findLeftovers(fs)
	if !c.bucketHeld("bucket") {
		t.Fatal("the bucket can be deleted")
	}
}

// plantFile creates an empty file.
func plantFile(fs FS, p string) error {
	obj, err := fs.Open(p, openWrite|openCreate|openExcl)
	if err != nil {
		return err
	}
	return fs.Release(obj)
}
