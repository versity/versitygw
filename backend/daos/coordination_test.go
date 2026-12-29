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
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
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

// retireHookFS calls hook once, right after a file was moved aside.
type retireHookFS struct {
	FS
	hook func()
}

func (r *retireHookFS) Move(src, dst string) error {
	err := r.FS.Move(src, dst)
	if hook := r.hook; hook != nil && err == nil && strings.Contains(dst, "/retire-") {
		r.hook = nil
		hook()
	}
	return err
}

// deleteBucketMidway starts a bucket deletion once d has moved a file aside,
// and gives it time to finish before d goes on. The returned function waits
// for its result.
func deleteBucketMidway(d *Daos) func() error {
	done := make(chan error, 1)
	d.fs = &retireHookFS{FS: d.fs, hook: func() {
		go func() { done <- d.DeleteBucket(context.Background(), "bucket") }()
		select {
		case err := <-done:
			done <- err
		case <-time.After(100 * time.Millisecond):
		}
	}}
	return func() error { return <-done }
}

// While an object is being replaced, its bucket holds only temporary files. A
// bucket deletion must not take it for empty.
func TestBucketDeletionDuringAnOverwrite(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	result := deleteBucketMidway(d)
	putBody(t, d, "obj", []byte("new"))
	if err := result(); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("bucket deletion = %v", err)
	}
}

// DeleteBucket and the operations that move an object aside exclude each other.
func TestBucketLockIsHeld(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	gate := d.coord.bucketLock("bucket")
	moved := 0
	held := func() {
		moved++
		if gate.TryLock() {
			gate.Unlock()
			t.Error("an object is moved aside without the lock")
		}
	}
	d.fs = &retireHookFS{FS: fs, hook: held}
	putBody(t, d, "obj", []byte("new"))
	d.fs = &retireHookFS{FS: fs, hook: held}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	}); err != nil {
		t.Fatal(err)
	}
	if moved != 2 {
		t.Fatalf("%d objects moved aside", moved)
	}
	list := &listHookFS{FS: fs, hook: func() {
		if gate.TryRLock() {
			gate.RUnlock()
			t.Error("DeleteBucket does not hold the lock alone")
		}
	}}
	d.fs = list
	_ = d.DeleteBucket(context.Background(), "bucket")
	if list.hook != nil {
		t.Fatal("DeleteBucket did not list the bucket")
	}
}

// listHookFS calls hook once, when a directory is listed.
type listHookFS struct {
	FS
	hook func()
}

func (l *listHookFS) ReadDir(p string) ([]Info, error) {
	if hook := l.hook; hook != nil {
		l.hook = nil
		hook()
	}
	return l.FS.ReadDir(p)
}

// temporaryNames lists what an operation left under the bucket's temporary
// root.
func temporaryNames(t *testing.T, fs FS) (names []string) {
	t.Helper()
	ents, err := fs.ReadDir("bucket/" + tmpDirName)
	if errors.Is(err, errNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		names = append(names, ent.Name)
	}
	return names
}

func deleteKey(t *testing.T, d *Daos, key string) {
	t.Helper()
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(key),
	}); err != nil {
		t.Fatal(err)
	}
}

func wantNotEmpty(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("bucket deletion = %v", err)
	}
}

// bodySurvives checks that a body opened before change still reads as want
// after it.
func bodySurvives(t *testing.T, d *Daos, key, want string, change func()) {
	t.Helper()
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	change()
	if body, err := io.ReadAll(out.Body); err != nil || string(body) != want {
		t.Fatalf("open body = %q, %v, want %q", body, err, want)
	}
}

// linkDirectory makes name lead to the directory target, as a link made on the
// filesystem does.
func linkDirectory(fs *Fake, name, target string) {
	bucket := fs.root.kids["bucket"]
	bucket.kids[name] = bucket.kids[target]
}

// Without readers, nothing of the old object stays.
func TestOverwriteLeavesNoTemporaryFile(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	putBody(t, d, "obj", []byte("new"))
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// An object can have readers under several names.
func TestOverwriteSeesReadersUnderEveryName(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "data/obj", []byte("one"))
	linkDirectory(fs, "current", "data")
	bodySurvives(t, d, "current/obj", "one", func() {
		putBody(t, d, "data/obj", []byte("two"))
	})
	bodySurvives(t, d, "data/obj", "two", func() {
		bodySurvives(t, d, "current/obj", "two", func() {
			putBody(t, d, "data/obj", []byte("three"))
		})
	})
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// beforeRetireFS calls hook once, right before a file is moved aside.
type beforeRetireFS struct {
	FS
	hook func()
}

func (b *beforeRetireFS) Move(src, dst string) error {
	if hook := b.hook; hook != nil && strings.Contains(dst, "/retire-") {
		b.hook = nil
		hook()
	}
	return b.FS.Move(src, dst)
}

// The object that is moved aside counts, not the one that had the name before.
func TestObjectReplacedBeforeItIsRetired(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *Daos){
		"overwrite": func(t *testing.T, d *Daos) { putBody(t, d, "obj", []byte("new")) },
		"delete":    func(t *testing.T, d *Daos) { deleteKey(t, d, "obj") },
	} {
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			putBody(t, d, "obj", []byte("first"))
			putBody(t, d, "other", []byte("second"))
			d.fs = &beforeRetireFS{FS: fs, hook: func() {
				if err := fs.Move("bucket/other", "bucket/obj"); err != nil {
					t.Fatal(err)
				}
			}}
			bodySurvives(t, d, "other", "second", func() { change(t, d) })
		})
	}
}

// The file that an operation moved aside goes when the last reader closes.
// With an overwrite, so does its record. A DELETE has none.
func TestLastReaderRemovesTheRecord(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *Daos){
		"overwrite": func(t *testing.T, d *Daos) { putBody(t, d, "obj", []byte("new")) },
		"delete":    func(t *testing.T, d *Daos) { deleteKey(t, d, "obj") },
	} {
		want := map[string]int{"overwrite": 2, "delete": 1}[name]
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			putBody(t, d, "obj", []byte("old"))
			bodySurvives(t, d, "obj", "old", func() {
				change(t, d)
				wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
				if left := temporaryNames(t, fs); len(left) != want {
					t.Fatalf("with a reader: %q, want %d", left, want)
				}
			})
			if left := temporaryNames(t, fs); len(left) != 0 {
				t.Fatalf("left behind: %q", left)
			}
		})
	}
}

// keepRetiredFS refuses to remove retired files.
type keepRetiredFS struct{ FS }

func (k keepRetiredFS) Remove(p string, force bool) error {
	if strings.Contains(p, "/retire-") {
		return errInvalid
	}
	return k.FS.Remove(p, force)
}

// A retired file that cannot be removed keeps its record.
func TestRecordStaysWithItsFile(t *testing.T) {
	d, fs := newTest(t)
	d.fs = keepRetiredFS{fs}
	putBody(t, d, "obj", []byte("one"))
	bodySurvives(t, d, "obj", "one", func() { putBody(t, d, "obj", []byte("two")) })
	putBody(t, d, "obj", []byte("three"))
	if left := temporaryNames(t, fs); len(left) != 4 {
		t.Fatalf("left %q, want two retired files and their records", left)
	}
}

// A copy onto itself holds a lease on the object it replaces.
func TestCopyOntoItselfLeavesNothing(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	if _, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket:            backend.GetPtrFromString("bucket"),
		Key:               backend.GetPtrFromString("obj"),
		CopySource:        backend.GetPtrFromString("bucket/obj"),
		MetadataDirective: types.MetadataDirectiveReplace,
	}); err != nil {
		t.Fatal(err)
	}
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// A reader in one bucket does not keep another from being deleted.
func TestReadersDoNotProtectOtherBuckets(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	bodySurvives(t, d, "obj", "old", func() {
		putBody(t, d, "obj", []byte("new"))
		if err := fs.Mkdir("other"); err != nil {
			t.Fatal(err)
		}
		if err := d.writeRecord(opRecord{ID: newOpID(), Kind: recKindDelete, Bucket: "other", Key: "gone"}); err != nil {
			t.Fatal(err)
		}
		if err := d.DeleteBucket(context.Background(), "other"); err != nil {
			t.Fatalf("bucket with a leftover record: %v", err)
		}
	})
}

// failMoveInFS does not give a new object its name.
type failMoveInFS struct{ FS }

func (f failMoveInFS) Move(src, dst string) error {
	if strings.Contains(src, "/put-") {
		return errInvalid
	}
	return f.FS.Move(src, dst)
}

// failOverwrite lets an overwrite of obj fail after the old object was moved
// aside, on top of fs.
func failOverwrite(t *testing.T, d *Daos, fs FS) {
	t.Helper()
	d.fs = failMoveInFS{fs}
	if err := tryPut(d, "bucket", "obj", "lost"); err == nil {
		t.Fatal("the overwrite did not fail")
	}
	d.fs = fs
}

// An overwrite that fails puts the object back, and its readers stay with it.
func TestFailedOverwriteKeepsReaders(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	bodySurvives(t, d, "obj", "old", func() {
		failOverwrite(t, d, fs)
		putBody(t, d, "obj", []byte("new"))
	})
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// halfRestoreFS puts a retired file back under its name, leaves the other name
// in place and reports an error.
type halfRestoreFS struct {
	FS
	fake *Fake
}

func (h halfRestoreFS) Move(src, dst string) error {
	if !strings.Contains(src, "/retire-") {
		return h.FS.Move(src, dst)
	}
	n, err := h.fake.walk(src, false)
	if err != nil {
		return err
	}
	parent, base, err := h.fake.parent(dst, false)
	if err != nil {
		return err
	}
	parent.kids[base] = n
	return errInvalid
}

// A restore can stop half way and leave the object two names. Its readers
// count under both, and without readers the bucket still waits for someone to
// look at it.
func TestHalfRestoredObject(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	bodySurvives(t, d, "obj", "old", func() {
		failOverwrite(t, d, halfRestoreFS{fs, fs})
		deleteKey(t, d, "obj")
		wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
	})
	wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
}

// hideRetiredFS cannot open retired files.
type hideRetiredFS struct{ FS }

func (h hideRetiredFS) Open(p string, flags int) (Object, error) {
	if strings.Contains(p, "/retire-") {
		return nil, errInvalid
	}
	return h.FS.Open(p, flags)
}

// The readers of a retired file that cannot be identified are unknown. It
// stays until the bucket is deleted.
func TestUnidentifiedFileStays(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *Daos){
		"overwrite": func(t *testing.T, d *Daos) { putBody(t, d, "obj", []byte("new")) },
		"delete":    func(t *testing.T, d *Daos) { deleteKey(t, d, "obj") },
	} {
		want := map[string]int{"overwrite": 2, "delete": 1}[name]
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			d.fs = hideRetiredFS{fs}
			putBody(t, d, "obj", []byte("old"))
			bodySurvives(t, d, "obj", "old", func() { change(t, d) })
			if left := temporaryNames(t, fs); len(left) != want {
				t.Fatalf("left %q, want %d", left, want)
			}
			d.fs = fs
			deleteKey(t, d, "obj")
			if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Retired files are not objects. A client cannot open one by its name.
func TestTemporaryFilesCannotBeRead(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	bodySurvives(t, d, "obj", "old", func() {
		putBody(t, d, "obj", []byte("new"))
		for _, name := range temporaryNames(t, fs) {
			_, err := d.GetObject(context.Background(), &s3.GetObjectInput{
				Bucket: backend.GetPtrFromString("bucket"),
				Key:    backend.GetPtrFromString(tmpDirName + "/" + name),
			})
			if !errors.Is(err, s3err.GetAPIError(s3err.ErrReservedObjectKey)) {
				t.Errorf("get of %s = %v", name, err)
			}
		}
	})
	// Only the directory at the top of the bucket is the gateway's.
	for _, dir := range []string{"bucket/archive", "bucket/archive/" + tmpDirName} {
		if err := fs.Mkdir(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := fs.Move("bucket/obj", "bucket/archive/"+tmpDirName+"/obj"); err != nil {
		t.Fatal(err)
	}
	bodySurvives(t, d, "archive/"+tmpDirName+"/obj", "new", func() {})
}

// Only objects with a reader are registered.
func TestReadersAreForgotten(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	bodySurvives(t, d, "obj", "bytes", func() {
		if n := len(d.coord.readers); n != 1 {
			t.Fatalf("%d objects registered under a reader", n)
		}
	})
	if n := len(d.coord.readers); n != 0 {
		t.Fatalf("%d objects registered without a reader", n)
	}
}

// A DELETE moves the object aside for its readers. With none, nothing stays.
func TestDeleteLeavesNoTemporaryFile(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	deleteKey(t, d, "obj")
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
	// The bucket can also be deleted after a restart.
	if err := NewWithFS(fs).DeleteBucket(context.Background(), "bucket"); err != nil {
		t.Fatal(err)
	}
}

// removeHookFS calls hook for every retired file that is removed.
type removeHookFS struct {
	FS
	hook func()
}

func (r removeHookFS) Remove(p string, force bool) error {
	if strings.Contains(p, "/retire-") {
		r.hook()
	}
	return r.FS.Remove(p, force)
}

// DeleteBucket would stumble over files that go away while it lists them.
func TestDeleteRemovesUnderTheLock(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	gate := d.coord.bucketLock("bucket")
	removed := 0
	d.fs = removeHookFS{FS: fs, hook: func() {
		removed++
		if gate.TryLock() {
			gate.Unlock()
			t.Error("the bucket is not locked")
		}
	}}
	deleteKey(t, d, "obj")
	if removed != 1 {
		t.Fatalf("%d files removed", removed)
	}
}

// The deletion of a bucket and of its last object can come together. The
// object goes first, and a reader keeps the bucket.
func TestBucketDeletionDuringADelete(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	bodySurvives(t, d, "obj", "bytes", func() {
		result := deleteBucketMidway(d)
		deleteKey(t, d, "obj")
		wantNotEmpty(t, result())
	})
	putBody(t, d, "obj", []byte("again"))
	result := deleteBucketMidway(d)
	deleteKey(t, d, "obj")
	if err := result(); err != nil {
		t.Fatalf("deletion of the empty bucket = %v", err)
	}
}

// DELETE sees the readers under another name too.
func TestDeleteSeesReadersUnderEveryName(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "data/obj", []byte("old"))
	linkDirectory(fs, "current", "data")
	bodySurvives(t, d, "current/obj", "old", func() { deleteKey(t, d, "data/obj") })
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// An object can leave its name and come back, by renames on the filesystem.
func TestReaderOfARenamedObject(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	bodySurvives(t, d, "obj", "old", func() {
		if err := fs.Move("bucket/obj", "bucket/saved"); err != nil {
			t.Fatal(err)
		}
		if err := plantFile(fs, "bucket/obj"); err != nil {
			t.Fatal(err)
		}
		deleteKey(t, d, "obj")
		if err := fs.Move("bucket/saved", "bucket/obj"); err != nil {
			t.Fatal(err)
		}
		deleteKey(t, d, "obj")
		wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
	})
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Fatalf("left behind: %q", left)
	}
}

// After a restart, the record of an operation that did not finish keeps the
// bucket.
func TestRestartReadsARecord(t *testing.T) {
	d, fs := newTest(t)
	id := newOpID()
	if err := d.writeRecord(opRecord{ID: id, Kind: recKindPut, Bucket: "bucket", Key: "dir/obj"}); err != nil {
		t.Fatal(err)
	}
	c := newCoord()
	c.findLeftovers(fs)
	if !c.bucketHeld("bucket") {
		t.Fatal("the bucket can be deleted")
	}
	if r := c.recovery[id]; r == nil || r.Bucket != "bucket" || r.Key != "dir/obj" {
		t.Fatalf("read as %+v", r)
	}
}

// A bucket can be renamed on the filesystem. Its records then name another
// bucket, and hold the one they are in.
func TestRestartAfterABucketWasRenamed(t *testing.T) {
	d, fs := newTest(t)
	if err := d.writeRecord(opRecord{ID: newOpID(), Kind: recKindDelete, Bucket: "bucket", Key: "obj"}); err != nil {
		t.Fatal(err)
	}
	if err := fs.Move("bucket", "renamed"); err != nil {
		t.Fatal(err)
	}
	c := newCoord()
	c.findLeftovers(fs)
	if !c.bucketHeld("renamed") || c.bucketHeld("bucket") {
		t.Fatalf("held: %v, registered: %d", c.hold, len(c.recovery))
	}
}

// An upload that is open at a restart can be completed or aborted, and does not
// keep the bucket from being deleted afterwards.
func TestOpenUploadSurvivesARestart(t *testing.T) {
	for _, finish := range []string{"complete", "abort"} {
		t.Run(finish, func(t *testing.T) {
			d, fs := newTest(t)
			id := startUpload(t, d, "obj").UploadId
			etag := uploadPart(t, d, "obj", id, 1, "part")
			d = NewWithFS(fs)
			if d.coord.bucketHeld("bucket") {
				t.Fatal("the upload holds the bucket")
			}
			var err error
			if finish == "complete" {
				_, _, err = d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
					Bucket:          backend.GetPtrFromString("bucket"),
					Key:             backend.GetPtrFromString("obj"),
					UploadId:        &id,
					MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: int32ptr(1), ETag: &etag}}},
				})
			} else {
				err = d.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{
					Bucket:   backend.GetPtrFromString("bucket"),
					Key:      backend.GetPtrFromString("obj"),
					UploadId: &id,
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			if finish == "complete" {
				deleteKey(t, d, "obj")
			}
			if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
				t.Fatalf("bucket with nothing left in it: %v", err)
			}
		})
	}
}

func tryPut(d *Daos, bucket, key, body string) error {
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: &bucket, Key: &key, Body: strings.NewReader(body),
	})
	return err
}

func tryRead(d *Daos, bucket, key string) (string, error) {
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		return "", err
	}
	defer out.Body.Close()
	body, err := io.ReadAll(out.Body)
	return string(body), err
}

// duringOverwrite runs f while the object of the key is moved aside and the
// new one is not there yet. It reports whether f was still waiting for the
// overwrite after the time that it got.
func duringOverwrite(t *testing.T, d *Daos, key string, limit time.Duration, f func() error) (waited bool, err error) {
	t.Helper()
	done, started := make(chan error, 1), make(chan struct{})
	fs := d.fs
	d.fs = &retireHookFS{FS: fs, hook: func() {
		go func() { close(started); done <- f() }()
		<-started
		select {
		case err := <-done:
			done <- err
		case <-time.After(limit):
			waited = true
		}
	}}
	putBody(t, d, key, []byte("new"))
	err = <-done
	d.fs = fs
	return waited, err
}

func TestUnrelatedKeysDoNotWait(t *testing.T) {
	for _, keys := range [][2]string{{"one", "two"}, {"data/run/one", "data/run/two"}, {"a/one", "b/two"}} {
		d, _ := newTest(t)
		putBody(t, d, keys[0], []byte("old"))
		waited, err := duringOverwrite(t, d, keys[0], 10*time.Second, func() error { return tryPut(d, "bucket", keys[1], "x") })
		if waited || err != nil {
			t.Errorf("%v: waited %v, %v", keys, waited, err)
		}
	}
}

// linkFS makes the file at one path a link to an object of another name.
type linkFS struct {
	FS
	link, target string
	itself       Object
}

func (l *linkFS) Open(p string, flags int) (Object, error) {
	if p == l.link && flags&openNoFollow == 0 {
		p = l.target
	}
	obj, err := l.FS.Open(p, flags)
	if p == l.link {
		l.itself = obj
	}
	return obj, err
}

func (l *linkFS) StatObj(obj Object) (Info, error) {
	info, err := l.FS.StatObj(obj)
	info.IsLink = obj == l.itself
	return info, err
}

// slowOpenFS calls hook once, between finding an object and returning it.
type slowOpenFS struct {
	FS
	hook func()
}

func (s *slowOpenFS) StatObj(obj Object) (Info, error) {
	info, err := s.FS.StatObj(obj)
	if hook := s.hook; hook != nil && !info.IsDir && !info.IsLink {
		s.hook = nil
		hook()
	}
	return info, err
}

// A DELETE must not remove an object that a GET has found and does not read
// yet, by whatever name.
func TestDeleteWaitsForAnOpen(t *testing.T) {
	bucket, key := "bucket", "dir/obj"
	for _, name := range [][2]string{{"bucket", "dir/obj"}, {"linked", "dir/obj"}, {"linked", "latest"}} {
		d, fs := newTest(t)
		if err := fs.Mkdir("linked"); err != nil {
			t.Fatal(err)
		}
		putBody(t, d, key, []byte("bytes"))
		fs.root.kids["linked"].kids["dir"] = fs.root.kids[bucket].kids["dir"]
		if err := tryPut(d, "linked", "latest", ""); err != nil {
			t.Fatal(err)
		}
		deleted := make(chan error, 1)
		d.fs = &slowOpenFS{FS: &linkFS{FS: fs, link: "linked/latest", target: "bucket/dir/obj"}, hook: func() {
			go func() {
				_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
				deleted <- err
			}()
			time.Sleep(100 * time.Millisecond)
			if fs.root.kids[bucket].kids["dir"].kids["obj"] == nil {
				t.Errorf("%v: the object was moved before the GET counted", name)
			}
		}}
		out, err := d.GetObject(context.Background(), &s3.GetObjectInput{Bucket: &name[0], Key: &name[1]})
		if err != nil {
			t.Fatalf("%v: %v", name, err)
		}
		if err := <-deleted; err != nil {
			t.Errorf("%v: DELETE: %v", name, err)
		}
		if body, err := io.ReadAll(out.Body); err != nil || string(body) != "bytes" {
			t.Errorf("%v: open body = %q, %v", name, body, err)
		}
		out.Body.Close()
		if left := temporaryNames(t, fs); len(left) != 0 {
			t.Errorf("%v: left behind: %q", name, left)
		}
	}
}

// A GET must not find a key missing while its object is replaced, by whatever
// name it asks for it.
func TestGetWaitsForAnOverwrite(t *testing.T) {
	d, fs := newTest(t)
	if err := fs.Mkdir("other"); err != nil {
		t.Fatal(err)
	}
	putBody(t, d, "data/obj", []byte("old"))
	linkDirectory(fs, "current", "data")
	fs.root.kids["other"].kids["far"] = fs.root.kids["bucket"].kids["data"]
	putBody(t, d, "latest", nil)
	d.fs = &linkFS{FS: fs, link: "bucket/latest", target: "bucket/data/obj"}
	for _, name := range [][2]string{{"bucket", "data/obj"}, {"bucket", "current/obj"}, {"other", "far/obj"}, {"bucket", "latest"}} {
		var body string
		waited, err := duringOverwrite(t, d, "data/obj", 200*time.Millisecond, func() (err error) {
			body, err = tryRead(d, name[0], name[1])
			return err
		})
		if !waited || err != nil || body != "new" {
			t.Errorf("%v: waited %v, read %q, %v", name, waited, body, err)
		}
	}
}

// The condition of a copy is checked once an overwrite of the key is over.
func TestConditionWaitsForAnOverwrite(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "source", []byte("copied"))
	putBody(t, d, "obj", []byte("old"))
	waited, err := duringOverwrite(t, d, "obj", 200*time.Millisecond, func() error {
		_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
			Bucket:     backend.GetPtrFromString("bucket"),
			Key:        backend.GetPtrFromString("obj"),
			CopySource: backend.GetPtrFromString("bucket/source"),
			IfMatch:    backend.GetPtrFromString(fmt.Sprintf("%x", md5.Sum([]byte("new")))),
		})
		return err
	})
	if !waited || err != nil {
		t.Errorf("waited %v, %v", waited, err)
	}
}

// The condition of a copy onto a link is about the object the link leads to.
func TestConditionOnALinkWaitsForAnOverwrite(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "source", []byte("copied"))
	putBody(t, d, "obj", []byte("new"))
	putBody(t, d, "latest", nil)
	d.fs = &linkFS{FS: fs, link: "bucket/latest", target: "bucket/obj"}
	waited, err := duringOverwrite(t, d, "obj", 200*time.Millisecond, func() error {
		_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
			Bucket:     backend.GetPtrFromString("bucket"),
			Key:        backend.GetPtrFromString("latest"),
			CopySource: backend.GetPtrFromString("bucket/source"),
			IfMatch:    backend.GetPtrFromString(fmt.Sprintf("%x", md5.Sum([]byte("new")))),
		})
		return err
	})
	if !waited || err != nil {
		t.Errorf("waited %v, %v", waited, err)
	}
}

// If a/b made a directory of a while the file a is replaced, the overwrite
// could neither finish nor be undone.
func TestFileAndDirectoryOfOneName(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "a", []byte("old"))
	waited, err := duringOverwrite(t, d, "a", 200*time.Millisecond, func() error { return tryPut(d, "bucket", "a/b", "x") })
	if !waited || err == nil {
		t.Errorf("a/b beside the file a: waited %v, %v", waited, err)
	}
	if body, err := tryRead(d, "bucket", "a"); err != nil || body != "new" {
		t.Errorf("a = %q, %v", body, err)
	}
	if n := len(d.coord.recovery); n != 0 {
		t.Errorf("%d unresolved operations", n)
	}
}

// A GET of obj/ finds the file obj and is refused. It must not count as a
// reader after that.
func TestRefusedGetIsNoReader(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	if body, err := tryRead(d, "bucket", "obj/"); err == nil {
		t.Fatalf("obj/ = %q", body)
	}
	putBody(t, d, "obj", []byte("new"))
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// Many operations on few names, each of which is an object of one key and a
// directory of another.
func TestOperationsOnSharedNames(t *testing.T) {
	d, fs := newTest(t)
	keys := []string{"x/a/b", "x/b/a", "y/a/c/b", "y/b/c/a", "z/c", "z/a/b/c"}
	whole := func(body string) bool { return len(body) == 64 && strings.Trim(body, body[:1]) == "" }
	for _, key := range keys {
		putBody(t, d, key, bytes.Repeat([]byte("0"), 64))
	}
	linkDirectory(fs, "link", "x")
	keys = append(keys, "link/a/b", "link/b/a")
	var workers sync.WaitGroup
	for w := 0; w < 8; w++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 200; i++ {
				key := keys[(i*(w+1)+w)%len(keys)]
				if i%3 == w%3 {
					if err := tryPut(d, "bucket", key, strings.Repeat(strconv.Itoa(w), 64)); err != nil {
						t.Errorf("PUT %s: %v", key, err)
						return
					}
				} else if body, err := tryRead(d, "bucket", key); err != nil || !whole(body) {
					t.Errorf("GET %s: %q, %v", key, body, err)
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the operations wait for each other")
	}
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// attrHookFS runs a hook before the first read or change of an attribute.
type attrHookFS struct {
	FS
	hook, set func()
}

func (a *attrHookFS) SetXattr(obj Object, name string, value []byte) error {
	if hook := a.set; hook != nil {
		a.set = nil
		hook()
	}
	return a.FS.SetXattr(obj, name, value)
}

func (a *attrHookFS) GetXattr(obj Object, name string) ([]byte, error) {
	if hook := a.hook; hook != nil {
		a.hook = nil
		hook()
	}
	return a.FS.GetXattr(obj, name)
}

// libdfs finds the attributes of an open object by its name. An overwrite must
// not come between the two, or the answer has the old bytes and the new ETag.
func TestOverwriteWaitsForTheAttributes(t *testing.T) {
	bucket, key := "bucket", "obj"
	source := bucket + "/" + key
	for name, read := range map[string]func(*Daos) error{
		"GET": func(d *Daos) error {
			out, err := d.GetObject(context.Background(), &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			if err == nil {
				err = out.Body.Close()
			}
			return err
		},
		"HEAD": func(d *Daos) error {
			_, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
			return err
		},
		"tags": func(d *Daos) error {
			_, err := d.GetObjectTagging(context.Background(), bucket, key, "")
			return err
		},
		"PUT of tags": func(d *Daos) error {
			return d.PutObjectTagging(context.Background(), bucket, key, "", map[string]string{"a": "b"})
		},
		"copy": func(d *Daos) error {
			_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
				Bucket: &bucket, Key: backend.GetPtrFromString("copy"), CopySource: &source,
			})
			return err
		},
		"copy onto itself": func(d *Daos) error {
			_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
				Bucket: &bucket, Key: &key, CopySource: &source, MetadataDirective: types.MetadataDirectiveReplace,
			})
			return err
		},
		"part copy": func(d *Daos) error {
			id, part := startUpload(t, d, "parts").UploadId, int32(1)
			_, err := d.UploadPartCopy(context.Background(), &s3.UploadPartCopyInput{
				Bucket: &bucket, Key: backend.GetPtrFromString("parts"), UploadId: &id, PartNumber: &part, CopySource: &source,
			})
			return err
		},
	} {
		d, fs := newTest(t)
		putBody(t, d, key, []byte("old"))
		done := make(chan error, 1)
		hook := func() {
			go func() { done <- tryPut(d, bucket, key, "new") }()
			time.Sleep(100 * time.Millisecond)
			if fs.root.kids[bucket].kids[key] == nil || string(fs.root.kids[bucket].kids[key].data) != "old" {
				t.Errorf("%s: the object was replaced before its attributes were used", name)
			}
		}
		if name == "PUT of tags" {
			d.fs = &attrHookFS{FS: fs, set: hook}
		} else {
			d.fs = &attrHookFS{FS: fs, hook: hook}
		}
		if err := read(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: PUT: %v", name, err)
		}
	}
}

// Other requests must not take an object for missing while it is replaced.
func TestRequestsDuringAnOverwrite(t *testing.T) {
	bucket, key := "bucket", "dir/obj"
	for name, c := range map[string]struct {
		request func(*Daos) error
		fails   bool
		left    bool // the object is there afterwards
	}{
		"DELETE": {left: false, request: func(d *Daos) error {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
			return err
		}},
		"DELETE of the directory": {left: true, fails: true, request: func(d *Daos) error {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: backend.GetPtrFromString("dir/")})
			return err
		}},
		"PUT of a directory below": {left: true, fails: true, request: func(d *Daos) error {
			return tryPut(d, bucket, "dir/obj/below/", "")
		}},
		"PUT of tags": {left: true, request: func(d *Daos) error {
			return d.PutObjectTagging(context.Background(), bucket, key, "", map[string]string{"a": "b"})
		}},
	} {
		d, _ := newTest(t)
		putBody(t, d, key, []byte("old"))
		waited, err := duringOverwrite(t, d, key, 200*time.Millisecond, func() error { return c.request(d) })
		if !waited || (err != nil) != c.fails {
			t.Errorf("%s: waited %v, %v", name, waited, err)
		}
		if body, err := tryRead(d, bucket, key); (err == nil) != c.left || c.left && body != "new" {
			t.Errorf("%s: read %q, %v", name, body, err)
		}
	}
}

// goneFS has no object at a path any more once one was moved there.
type goneFS struct {
	FS
	path string
	gone bool
}

func (g *goneFS) Move(src, dst string) error {
	err := g.FS.Move(src, dst)
	if err == nil && dst == g.path {
		g.gone = true
	}
	return err
}

func (g *goneFS) Open(p string, flags int) (Object, error) {
	if g.gone && p == g.path {
		return nil, errNotExist
	}
	return g.FS.Open(p, flags)
}

func (g *goneFS) Stat(p string) (Info, error) {
	if g.gone && p == g.path {
		return Info{}, errNotExist
	}
	return g.FS.Stat(p)
}

func TestCopyThatIsDeletedAtOnce(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	d.fs = &goneFS{FS: fs, path: "bucket/copy"}
	out, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket:     backend.GetPtrFromString("bucket"),
		Key:        backend.GetPtrFromString("copy"),
		CopySource: backend.GetPtrFromString("bucket/obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if at := out.CopyObjectResult.LastModified; at == nil || time.Since(*at) > time.Minute {
		t.Errorf("last modified %v", at)
	}
}

// Conditions of a copy onto a directory are not supported. They must not be
// ignored.
func TestConditionalCopyOntoADirectory(t *testing.T) {
	bucket, key, source, star := "bucket", "dir/", "bucket/empty", "*"
	d, fs := newTest(t)
	putBody(t, d, "empty", nil)
	_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket: &bucket, Key: &key, CopySource: &source, IfNoneMatch: &star,
	})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented)) || fs.root.kids[bucket].kids["dir"] != nil {
		t.Errorf("copied, %v", err)
	}
}

// unreadableFS fails to read one attribute.
type unreadableFS struct {
	FS
	name string
}

func (u unreadableFS) GetXattr(obj Object, name string) ([]byte, error) {
	if name == u.name {
		return nil, errInvalid
	}
	return u.FS.GetXattr(obj, name)
}

// stuckFS does not give an upload its name back.
type stuckFS struct{ FS }

func (s stuckFS) Move(src, dst string) error {
	if strings.HasSuffix(src, inProgressSuffix) {
		return errInvalid
	}
	return s.FS.Move(src, dst)
}

// An attribute that cannot be read is not one that is missing.
func TestUnreadableAttributes(t *testing.T) {
	ctx, bucket, key, copied, source := context.Background(), "bucket", "obj", "copy", "bucket/obj"
	d, fs := newTest(t)
	putBody(t, d, key, []byte("bytes"))
	upload := startUpload(t, d, "parts").UploadId
	part := types.CompletedPart{ETag: backend.GetPtrFromString(uploadPart(t, d, "parts", upload, 1, "part"))}
	part.PartNumber = new(int32)
	*part.PartNumber = 1

	d.fs = unreadableFS{fs, attrTags}
	if _, err := d.CopyObject(ctx, s3response.CopyObjectInput{Bucket: &bucket, Key: &copied, CopySource: &source}); err == nil {
		t.Error("copied without the tags")
	}
	parts := "parts"
	complete := &s3.CompleteMultipartUploadInput{
		Bucket: &bucket, Key: &parts, UploadId: &upload,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{part}},
	}
	if _, _, err := d.CompleteMultipartUpload(ctx, complete); err == nil {
		t.Error("completed an upload without its tags")
	}
	d.fs = fs
	if list, err := d.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &bucket}); err != nil || len(list.Uploads) != 1 {
		t.Errorf("uploads after the error: %d, %v", len(list.Uploads), err)
	}
	d.fs = stuckFS{unreadableFS{fs, attrTags}}
	if _, _, err := d.CompleteMultipartUpload(ctx, complete); err == nil || !d.coord.uploadHeld(upload) {
		t.Errorf("an upload that cannot get its name back is not held, %v", err)
	}
	d.fs = unreadableFS{fs, attrChecksums}
	if out, err := d.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key, ChecksumMode: types.ChecksumModeEnabled}); err == nil {
		out.Body.Close()
		t.Error("GET without the checksum that was asked for")
	}
}

// A listing does not leave out what it cannot read, or show it without an ETag.
func TestListingsReportErrors(t *testing.T) {
	ctx, bucket, key := context.Background(), "bucket", "parts"
	d, fs := newTest(t)
	putBody(t, d, "dir/", nil)
	upload := startUpload(t, d, key).UploadId
	uploadPart(t, d, key, upload, 1, "part")
	d.fs = unreadableFS{fs, attrETag}
	if _, err := d.ListParts(ctx, &s3.ListPartsInput{Bucket: &bucket, Key: &key, UploadId: &upload}); err == nil {
		t.Error("listed a part without its ETag")
	}
	d.fs = unreadableFS{fs, attrPacked}
	if _, err := d.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket, MaxKeys: int32ptr(10)}); err == nil {
		t.Error("listed a directory object that cannot be read")
	}
	d.fs = unreadableFS{fs, attrObjName}
	if _, err := d.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &bucket}); err == nil {
		t.Error("left out an upload that cannot be read")
	}
	d.fs = noStatFS{fs}
	part := []types.CompletedPart{{PartNumber: int32ptr(1), ETag: backend.GetPtrFromString(emptyMD5)}}
	_, _, err := d.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &bucket, Key: &key, UploadId: &upload, MultipartUpload: &types.CompletedMultipartUpload{Parts: part},
	})
	if err == nil || errors.Is(err, s3err.GetNoSuchUploadErr(upload)) {
		t.Errorf("completing an upload that cannot be read: %v", err)
	}
}

// noStatFS finds the directory of an upload only by its first name, and cannot
// read the other one.
type noStatFS struct{ FS }

func (n noStatFS) Stat(p string) (Info, error) {
	if strings.HasSuffix(p, inProgressSuffix) {
		return Info{}, errInvalid
	}
	if strings.Contains(p, "/"+mpDirName+"/") {
		return Info{}, errNotExist
	}
	return n.FS.Stat(p)
}

// partGapFS replaces a part as dfs_move does: the old one is gone some time
// before the new one is there. start runs once the parts were listed.
type partGapFS struct {
	FS
	dir   string
	start func()
	gone  chan struct{}
}

func (g *partGapFS) ReadDir(p string) ([]Info, error) {
	ents, err := g.FS.ReadDir(p)
	if start := g.start; start != nil && p == g.dir {
		g.start = nil
		start()
	}
	return ents, err
}

func (g *partGapFS) Move(src, dst string) error {
	if dst == g.dir+"/1" {
		if err := g.Remove(dst, false); err != nil {
			return err
		}
		close(g.gone)
		time.Sleep(100 * time.Millisecond)
	}
	return g.FS.Move(src, dst)
}

// A part that is uploaded again stays in the list, with what belongs together.
func TestListPartsWhileAPartIsReplaced(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	uploadPart(t, d, key, upload, 1, "old")
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	gap, done := &partGapFS{FS: fs, dir: dir, gone: make(chan struct{})}, make(chan error, 1)
	gap.start = func() {
		go func() {
			_, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
				Bucket: &bucket, Key: &key, UploadId: &upload, PartNumber: int32ptr(1), Body: strings.NewReader("longer"),
			})
			done <- err
		}()
		<-gap.gone
	}
	d.fs = gap
	list, err := d.ListParts(context.Background(), &s3.ListPartsInput{Bucket: &bucket, Key: &key, UploadId: &upload})
	if err != nil || len(list.Parts) != 1 || list.Parts[0].Size != 6 || list.Parts[0].ETag != fmt.Sprintf("%q", fmt.Sprintf("%x", md5.Sum([]byte("longer")))) {
		t.Errorf("listed %+v, %v", list.Parts, err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// Objects can come from the filesystem side. The first request to the bucket
// may then be a DELETE, before the gateway has made its own directory.
func TestDeleteInABucketWithoutTemporaryFiles(t *testing.T) {
	d, fs := newTest(t)
	obj, err := fs.Open("bucket/obj", openWrite|openCreate)
	if err != nil {
		t.Fatal(err)
	}
	fs.Release(obj)
	deleteKey(t, d, "obj")
	if fs.root.kids["bucket"].kids["obj"] != nil {
		t.Error("the object is still there")
	}
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

func TestAFileIsNotABucket(t *testing.T) {
	d, fs := newTest(t)
	obj, err := fs.Open("file", openWrite|openCreate)
	if err != nil {
		t.Fatal(err)
	}
	fs.Release(obj)
	if err := d.bucketExists("file"); !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "file")) {
		t.Errorf("a file at the top: %v", err)
	}
}

// A gateway that stops in the middle of a DELETE leaves the file that it moved
// aside. The next one does not delete the bucket with it.
func TestRestartAfterAnInterruptedDelete(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	d.fs = keepRetiredFS{fs}
	deleteKey(t, d, "obj")
	wantNotEmpty(t, NewWithFS(fs).DeleteBucket(context.Background(), "bucket"))
}

// pairFS holds every move back until another one has come.
type pairFS struct {
	FS
	came  atomic.Int32
	alone atomic.Bool
}

func (p *pairFS) Move(src, dst string) error {
	p.came.Add(1)
	for wait := time.Now().Add(10 * time.Second); p.came.Load() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(wait) {
			p.alone.Store(true)
			break
		}
	}
	return p.FS.Move(src, dst)
}

func deleteAll(t *testing.T, d *Daos, keys ...string) (deleted, failed []string) {
	t.Helper()
	in := &s3.DeleteObjectsInput{Bucket: backend.GetPtrFromString("bucket"), Delete: &types.Delete{}}
	for _, key := range keys {
		in.Delete.Objects = append(in.Delete.Objects, types.ObjectIdentifier{Key: &key})
	}
	res, err := d.DeleteObjects(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range res.Deleted {
		deleted = append(deleted, *obj.Key)
	}
	for _, obj := range res.Error {
		failed = append(failed, *obj.Key)
	}
	return deleted, failed
}

func TestDeleteObjectsAtTheSameTime(t *testing.T) {
	d, fs := newTest(t)
	if d.coord.ns.stripe("one") == d.coord.ns.stripe("two") {
		t.Fatal("the names share a lock")
	}
	putBody(t, d, "one", []byte("1"))
	putBody(t, d, "two", []byte("2"))
	pair := &pairFS{FS: fs}
	d.fs = pair
	if deleted, failed := deleteAll(t, d, "one", "two"); len(deleted) != 2 || len(failed) != 0 {
		t.Errorf("deleted %q, failed %q", deleted, failed)
	}
	if pair.alone.Load() {
		t.Error("the second object waited for the first one")
	}
}

// A bucket that is deleted during the request takes its objects with it.
func TestDeleteObjectsWhileTheBucketIsDeleted(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "last", []byte("bytes"))
	d.fs = &removeHookFS{FS: fs, hook: func() {
		if err := fs.Remove("bucket", true); err != nil {
			t.Fatal(err)
		}
	}}
	// The second "last" waits for the first one, and so does all behind it.
	if deleted, failed := deleteAll(t, d, "last", "last", "gone"); len(deleted) != 3 {
		t.Errorf("deleted %q, failed %q", deleted, failed)
	}
}

// slowMoveFS takes its time to move a file.
type slowMoveFS struct{ FS }

func (s slowMoveFS) Move(src, dst string) error {
	time.Sleep(20 * time.Millisecond)
	return s.FS.Move(src, dst)
}

// The keys of a request can depend on one another. The result is the same as
// if they were deleted one after another.
func TestDeleteObjectsKeepsTheOrder(t *testing.T) {
	for _, keys := range [][]string{
		{"dir/a", "dir/b", "dir/sub/c", "dir/sub/", "dir/"},
		{"dir/", "dir/a", "dir/b", "last"},
		{"empty/", "empty"},
		{"empty", "empty/"},
		{"last", "last/below"},
		{"last/below", "last"},
		{"last", "gone", "last", "dir//a", "dir/a"},
	} {
		tree := func() (*Daos, *Fake) {
			d, fs := newTest(t)
			for _, key := range []string{"dir/", "dir/a", "dir/b", "dir/sub/", "dir/sub/c", "empty/", "last"} {
				putBody(t, d, key, nil)
			}
			d.fs = slowMoveFS{fs}
			return d, fs
		}
		d, want := tree()
		var wantDeleted, wantFailed []string
		for _, key := range keys {
			if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: &key}); err != nil {
				wantFailed = append(wantFailed, key)
			} else {
				wantDeleted = append(wantDeleted, key)
			}
		}
		d, got := tree()
		deleted, failed := deleteAll(t, d, keys...)
		if !slices.Equal(deleted, wantDeleted) || !slices.Equal(failed, wantFailed) {
			t.Errorf("%q: deleted %q, failed %q, want %q and %q", keys, deleted, failed, wantDeleted, wantFailed)
		}
		for _, key := range []string{"dir", "dir/a", "dir/b", "dir/sub", "dir/sub/c", "empty", "last"} {
			_, gotErr := got.Stat("bucket/" + key)
			if _, wantErr := want.Stat("bucket/" + key); (gotErr == nil) != (wantErr == nil) {
				t.Errorf("%q: %s: %v, want %v", keys, key, gotErr, wantErr)
			}
		}
	}
}

// unlistedFS cannot list one directory.
type unlistedFS struct {
	FS
	path string
}

func (u unlistedFS) ReadDir(p string) ([]Info, error) {
	if p == u.path {
		return nil, errInvalid
	}
	return u.FS.ReadDir(p)
}

// What the restart scan cannot see may still be there. A bucket is not deleted
// with it.
func TestRestartThatCannotLookForFiles(t *testing.T) {
	for _, tt := range []struct{ bucket, unlisted string }{
		{"bucket", "bucket/" + tmpDirName},
		{"bucket", "."},
		{".hidden", ""},
	} {
		d, fs := newTest(t)
		if err := fs.Mkdir(tt.bucket); err != nil && !errors.Is(err, errExist) {
			t.Fatal(err)
		}
		if err := tryPut(d, tt.bucket, "obj", "bytes"); err != nil {
			t.Fatal(err)
		}
		d.fs = keepRetiredFS{fs}
		if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &tt.bucket, Key: backend.GetPtrFromString("obj")}); err != nil {
			t.Fatal(err)
		}
		d = NewWithFS(unlistedFS{fs, tt.unlisted})
		d.fs = fs
		if err := d.DeleteBucket(context.Background(), tt.bucket); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, tt.bucket)) {
			t.Errorf("%+v: %v", tt, err)
		}
	}
}

// A bucket without temporary files is not held, whatever the scan could see.
func TestRestartThatCannotLookKeepsEmptyBucketsDeletable(t *testing.T) {
	_, fs := newTest(t)
	d := NewWithFS(unlistedFS{fs, "."})
	d.fs = fs
	if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
		t.Error(err)
	}
}

// halfMoveFS stops the move to a name with this prefix half way: the object has
// both names then.
type halfMoveFS struct {
	FS
	fake   *Fake
	prefix string
	done   bool
}

func (h *halfMoveFS) Move(src, dst string) error {
	if h.done || !strings.HasPrefix(dst, h.prefix) {
		return h.FS.Move(src, dst)
	}
	h.done = true
	n, err := h.fake.walk(src, false)
	if err != nil {
		return err
	}
	parent, base, err := h.fake.parent(dst, false)
	if err != nil {
		return err
	}
	if old := parent.kids[base]; old != nil {
		old.deleted = true
	}
	parent.kids[base] = n
	return errInvalid
}

// If moving an object aside fails half way, removing the new name would take
// the bytes from the old one, which may be in another bucket by then.
func TestMoveAsideStopsHalfWay(t *testing.T) {
	for name, change := range map[string]func(d *Daos) error{
		"overwrite": func(d *Daos) error { return tryPut(d, "bucket", "obj", "new") },
		"delete": func(d *Daos) error {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("obj")})
			return err
		},
	} {
		d, fs := newTest(t)
		if err := fs.Mkdir("other"); err != nil {
			t.Fatal(err)
		}
		putBody(t, d, "obj", []byte("old"))
		d.fs = &halfMoveFS{FS: fs, fake: fs, prefix: "bucket/" + tmpDirName + "/retire-"}
		if err := change(d); err == nil {
			t.Errorf("%s: succeeded", name)
		}
		if body, err := tryRead(d, "bucket", "obj"); err != nil || body != "old" {
			t.Errorf("%s: then read %q, %v", name, body, err)
		}
		if err := fs.Move("bucket/obj", "other/obj"); err != nil {
			t.Fatal(err)
		}
		restarted := NewWithFS(fs)
		for _, d := range []*Daos{d, restarted} {
			wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
		}
		if err := fs.Move("bucket", "renamed"); err != nil {
			t.Fatal(err)
		}
		for _, d := range []*Daos{d, restarted} {
			if err := d.DeleteBucket(context.Background(), "renamed"); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "renamed")) {
				t.Errorf("%s: deletion of the renamed bucket: %v", name, err)
			}
		}
		if body, err := tryRead(d, "other", "obj"); err != nil || body != "old" {
			t.Errorf("%s: after the bucket deletion read %q, %v", name, body, err)
		}
	}
}

// A failed PUT must not leave a key without data, and a failed part must not
// leave a part without data.
func TestMoveIntoPlaceStopsHalfWay(t *testing.T) {
	d, fs := newTest(t)
	d.fs = &halfMoveFS{FS: fs, fake: fs, prefix: "bucket/obj"}
	if err := tryPut(d, "bucket", "obj", "new"); err == nil {
		t.Error("the PUT succeeded")
	}
	if fs.root.kids["bucket"].kids["obj"] != nil {
		t.Error("a new key is left")
	}

	putBody(t, d, "old", []byte("old"))
	d.fs = &halfMoveFS{FS: fs, fake: fs, prefix: "bucket/old"}
	if err := tryPut(d, "bucket", "old", "new"); err == nil {
		t.Error("the overwrite succeeded")
	}
	if body, err := tryRead(d, "bucket", "old"); err != nil || body != "old" {
		t.Errorf("after the overwrite read %q, %v", body, err)
	}

	d.fs = fs
	bucket, key := "bucket", "parts"
	upload := startUpload(t, d, key).UploadId
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	d.fs = &halfMoveFS{FS: fs, fake: fs, prefix: dir + "/1"}
	if _, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket: &bucket, Key: &key, UploadId: &upload, PartNumber: int32ptr(1), Body: strings.NewReader("part"),
	}); err == nil {
		t.Error("the part succeeded")
	}
	if list, err := d.ListParts(context.Background(), &s3.ListPartsInput{Bucket: &bucket, Key: &key, UploadId: &upload}); err != nil || len(list.Parts) != 0 {
		t.Errorf("parts after the error: %+v, %v", list.Parts, err)
	}
}

// Through the filesystem somebody can put a directory in the place of an
// object, right after the gateway looked at it. It goes back, with everything
// in it.
func TestDirectoryIsNotMovedAside(t *testing.T) {
	d, fs := newTest(t)
	bucket, key := "bucket", "obj"
	swap := func() {
		if err := fs.Remove("bucket/obj", true); err != nil {
			t.Fatal(err)
		}
		if err := fs.Mkdir("bucket/obj"); err != nil {
			t.Fatal(err)
		}
		if err := plantFile(fs, "bucket/obj/kept"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if _, err := fs.Stat("bucket/obj/kept"); err != nil {
			t.Errorf("%s: the file in the directory: %v", what, err)
		}
		if left := temporaryNames(t, fs); len(left) != 0 {
			t.Errorf("%s: left behind: %q", what, left)
		}
	}
	putBody(t, d, key, []byte("old"))
	d.fs = &beforeRetireFS{FS: fs, hook: swap}
	_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
	check("DELETE", err, s3err.GetAPIError(s3err.ErrNoSuchKey))

	if err := fs.Remove("bucket/obj", true); err != nil {
		t.Fatal(err)
	}
	d.fs = fs
	putBody(t, d, key, []byte("old"))
	d.fs = &beforeRetireFS{FS: fs, hook: swap}
	check("PUT", tryPut(d, bucket, key, "new"), s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory))
}

// If the name is taken again by then, the directory stays aside. Neither is
// lost, and the bucket is not deleted.
func TestDirectoryThatCannotGoBack(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("old"))
	d.fs = &retireHookFS{FS: &beforeRetireFS{FS: fs, hook: func() {
		if err := fs.Remove("bucket/obj", false); err != nil {
			t.Fatal(err)
		}
		if err := fs.Mkdir("bucket/obj"); err != nil {
			t.Fatal(err)
		}
	}}, hook: func() {
		obj, err := fs.Open("bucket/obj", openWrite|openCreate)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fs.Write(obj, []byte("third"), 0); err != nil {
			t.Fatal(err)
		}
		fs.Release(obj)
	}}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("obj")}); err == nil {
		t.Error("the DELETE succeeded")
	}
	if body, err := tryRead(d, "bucket", "obj"); err != nil || body != "third" {
		t.Errorf("read %q, %v", body, err)
	}
	if left := temporaryNames(t, fs); len(left) != 1 {
		t.Errorf("aside: %q, want the directory", left)
	}
	d.fs = fs
	deleteKey(t, d, "obj")
	wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
	wantNotEmpty(t, NewWithFS(fs).DeleteBucket(context.Background(), "bucket"))
}

// An object that somebody else removes at the same time is gone, as asked.
func TestObjectRemovedByAnother(t *testing.T) {
	d, fs := newTest(t)
	remove := func() {
		if err := fs.Remove("bucket/obj", false); err != nil {
			t.Fatal(err)
		}
	}
	putBody(t, d, "obj", []byte("old"))
	d.fs = &beforeRetireFS{FS: fs, hook: remove}
	deleteKey(t, d, "obj")
	d.fs = fs
	putBody(t, d, "obj", []byte("old"))
	d.fs = &beforeRetireFS{FS: fs, hook: remove}
	if err := tryPut(d, "bucket", "obj", "new"); err == nil || errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
		t.Errorf("PUT: %v", err)
	}
	putBody(t, d, "obj", []byte("new"))
	if body, err := tryRead(d, "bucket", "obj"); err != nil || body != "new" {
		t.Errorf("read %q, %v", body, err)
	}
	if left := temporaryNames(t, fs); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// stillLinkFS has a link at a path. Moving it does nothing and reports success,
// as libdfs does in a transaction.
type stillLinkFS struct {
	*Fake
	path string
}

func (s stillLinkFS) Kind(p string) (Info, error) {
	info, err := s.Fake.Kind(p)
	info.IsLink = p == s.path
	return info, err
}

func (s stillLinkFS) Move(src, dst string) error {
	if src == s.path {
		return nil
	}
	return s.Fake.Move(src, dst)
}

// lostPartFS fails to replace a part after the bytes of the old one are gone.
type lostPartFS struct {
	FS
	fake *Fake
	part string
}

func (l lostPartFS) Move(src, dst string) error {
	if dst != l.part {
		return l.FS.Move(src, dst)
	}
	n, err := l.fake.walk(dst, false)
	if err != nil {
		return err
	}
	n.data = nil
	return errInvalid
}

// An upload is not completed with a part that has lost its bytes.
func TestPartThatLostItsBytes(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	part := types.CompletedPart{PartNumber: int32ptr(1), ETag: backend.GetPtrFromString(uploadPart(t, d, key, upload, 1, "part"))}
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	d.fs = lostPartFS{fs, fs, dir + "/1"}
	if _, err := d.UploadPart(context.Background(), &s3.UploadPartInput{
		Bucket: &bucket, Key: &key, UploadId: &upload, PartNumber: int32ptr(1), Body: strings.NewReader("again"),
	}); err == nil {
		t.Error("the part succeeded")
	}
	d.fs = fs
	if list, err := d.ListParts(context.Background(), &s3.ListPartsInput{Bucket: &bucket, Key: &key, UploadId: &upload}); err != nil || len(list.Parts) != 0 {
		t.Errorf("listed %+v, %v", list.Parts, err)
	}
	if _, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket: &bucket, Key: &key, UploadId: &upload,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{part}},
	}); !errors.Is(err, s3err.GetInvalidPartErr(upload, 1, *part.ETag)) {
		t.Errorf("completed: %v", err)
	}
}

// keepClaimFS cannot remove the directory of a completed upload.
type keepClaimFS struct{ FS }

func (k keepClaimFS) Remove(p string, force bool) error {
	if strings.HasSuffix(p, inProgressSuffix) {
		return errInvalid
	}
	return k.FS.Remove(p, force)
}

// If its directory stays after a completion, a second one does not replace what
// was written in between.
func TestCompletedUploadThatStays(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	part := types.CompletedPart{PartNumber: int32ptr(1), ETag: backend.GetPtrFromString(uploadPart(t, d, key, upload, 1, "part"))}
	d.fs = keepClaimFS{fs}
	complete := func(d *Daos) error {
		_, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
			Bucket: &bucket, Key: &key, UploadId: &upload,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{part}},
		})
		return err
	}
	if err := complete(d); err != nil {
		t.Fatal(err)
	}
	putBody(t, d, key, []byte("later"))
	for _, d := range []*Daos{d, NewWithFS(fs)} {
		if err := complete(d); !errors.Is(err, s3err.GetNoSuchUploadErr(upload)) {
			t.Errorf("completed again: %v", err)
		}
		if list, err := d.ListParts(context.Background(), &s3.ListPartsInput{Bucket: &bucket, Key: &key, UploadId: &upload}); !errors.Is(err, s3err.GetNoSuchUploadErr(upload)) {
			t.Errorf("listed %+v, %v", list.Parts, err)
		}
	}
	if body, err := tryRead(d, bucket, key); err != nil || body != "later" {
		t.Errorf("read %q, %v", body, err)
	}
}

// An upload whose directory got its new name only half way can lack its tags
// there. It is not completed.
func TestClaimStopsHalfWay(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	part := types.CompletedPart{PartNumber: int32ptr(1), ETag: backend.GetPtrFromString(uploadPart(t, d, key, upload, 1, "part"))}
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	d.fs = &halfMoveFS{FS: fs, fake: fs, prefix: dir + "."}
	if _, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket: &bucket, Key: &key, UploadId: &upload,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{part}},
	}); err == nil || !d.coord.uploadHeld(upload) {
		t.Errorf("held %v, %v", d.coord.uploadHeld(upload), err)
	}
	if fs.root.kids[bucket].kids[key] != nil {
		t.Error("the object is there")
	}
	d.fs = fs
	putBody(t, d, "src", []byte("bytes"))
	if _, err := d.UploadPartCopy(context.Background(), &s3.UploadPartCopyInput{
		Bucket: &bucket, Key: &key, UploadId: &upload, PartNumber: int32ptr(2), CopySource: backend.GetPtrFromString("bucket/src"),
	}); err == nil {
		t.Error("a part was copied to the held upload")
	}
}

func TestDeleteOfALinkThatDoesNotMove(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "link", nil)
	d.fs = stillLinkFS{fs, "bucket/link"}
	deleteKey(t, d, "link")
	if fs.root.kids["bucket"].kids["link"] != nil {
		t.Error("the link is still there")
	}

	// A file that has taken the name since is not removed like a link.
	putBody(t, d, "link", nil)
	d.fs = linkOnceFS{stillLinkFS{fs, "bucket/link"}, new(bool)}
	deleteKey(t, d, "link")
	if fs.root.kids["bucket"].kids["link"] == nil {
		t.Error("the file is gone")
	}
}

// linkOnceFS has a file in the place of the link once that was not moved.
type linkOnceFS struct {
	stillLinkFS
	file *bool
}

func (l linkOnceFS) Kind(p string) (Info, error) {
	info, err := l.stillLinkFS.Kind(p)
	info.IsLink = info.IsLink && !*l.file
	return info, err
}

func (l linkOnceFS) Move(src, dst string) error {
	*l.file = *l.file || src == l.path
	return l.stillLinkFS.Move(src, dst)
}

// namedLinkFS has a link at path.
type namedLinkFS struct {
	FS
	path string
}

func (l namedLinkFS) Kind(p string) (Info, error) {
	info, err := kind(l.FS, p)
	info.IsLink = p == l.path
	return info, err
}

func (l namedLinkFS) Stat(p string) (Info, error) {
	info, err := l.FS.Stat(p)
	info.IsLink = p == l.path
	return info, err
}

// The way to another key can lead through a link. That key does not change
// while the link does.
func TestLinksChangeAlone(t *testing.T) {
	for name, change := range map[string]func(*Daos) error{
		"PUT": func(d *Daos) error { return tryPut(d, "bucket", "second", "new") },
		"DELETE": func(d *Daos) error {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("second")})
			return err
		},
	} {
		d, fs := newTest(t)
		putBody(t, d, "second", nil)
		done, waited := make(chan error, 1), false
		d.fs = namedLinkFS{&retireHookFS{FS: fs, hook: func() {
			go func() { done <- tryPut(d, "bucket", "first/obj", "bytes") }()
			select {
			case err := <-done:
				done <- err
			case <-time.After(100 * time.Millisecond):
				waited = true
			}
		}}, "bucket/second"}
		if err := change(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := <-done; err != nil || !waited {
			t.Errorf("%s: PUT of the other key: waited %v, %v", name, waited, err)
		}
	}
}

// afterCheckFS calls hook once, right after the gateway saw that the bucket
// exists.
type afterCheckFS struct {
	*Fake
	hook func()
}

func (a *afterCheckFS) Kind(p string) (Info, error) {
	info, err := a.Fake.Kind(p)
	if hook := a.hook; hook != nil && p == "bucket" {
		a.hook = nil
		hook()
	}
	return info, err
}

// A bucket that is deleted while something is written to it stays deleted. It
// would come back without its owner and its ACL.
func TestWritesDoNotBringABucketBack(t *testing.T) {
	ctx, bucket, key := context.Background(), "bucket", "obj"
	for name, write := range map[string]func(d *Daos) error{
		"PUT":           func(d *Daos) error { return tryPut(d, bucket, key, "bytes") },
		"PUT directory": func(d *Daos) error { return tryPut(d, bucket, "dir/", "") },
		"multipart upload": func(d *Daos) error {
			_, err := d.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: &key})
			return err
		},
	} {
		d, fs := newTest(t)
		d.fs = &afterCheckFS{Fake: fs, hook: func() {
			if err := NewWithFS(fs).DeleteBucket(ctx, bucket); err != nil {
				t.Fatal(err)
			}
		}}
		if err := write(d); err == nil || err.Error() != s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket).Error() {
			t.Errorf("%s: %v", name, err)
		} else if _, ok := err.(s3err.S3Error); !ok {
			t.Errorf("%s: %T would be sent as an internal error", name, err)
		}
		if fs.root.kids[bucket] != nil {
			t.Errorf("%s: the bucket is back", name)
		}
	}
}

// mkdirHookFS calls hook before a directory is made by its path.
type mkdirHookFS struct {
	FS
	hook func()
}

func (m mkdirHookFS) Mkdir(p string) error {
	m.hook()
	return m.FS.Mkdir(p)
}

// DeleteBucket does not take a bucket for empty while a directory object or an
// upload is made in it.
func TestBucketLockIsHeldForDirectories(t *testing.T) {
	d, fs := newTest(t)
	gate, made := d.coord.bucketLock("bucket"), 0
	d.fs = mkdirHookFS{fs, func() {
		made++
		if gate.TryLock() {
			gate.Unlock()
			t.Error("a directory is made without the lock")
		}
	}}
	if err := tryPut(d, "bucket", "dir/", ""); err != nil {
		t.Error(err)
	}
	startUpload(t, d, "obj")
	if made != 2 {
		t.Errorf("%d directories made", made)
	}
}

// beforeStagingFS calls hook once, right before a new object is staged.
type beforeStagingFS struct {
	FS
	hook func()
}

func (b *beforeStagingFS) Open(p string, flags int) (Object, error) {
	if hook := b.hook; hook != nil && strings.Contains(p, "/put-") {
		b.hook = nil
		hook()
	}
	// Open does not make directories.
	if _, err := b.FS.Stat(pathDir(p)); err != nil && pathDir(p) != "" {
		return nil, err
	}
	return b.FS.Open(p, flags)
}

func TestPutToABucketThatIsDeletedMeanwhile(t *testing.T) {
	d, fs := newTest(t)
	d.fs = &beforeStagingFS{FS: fs, hook: func() {
		if err := NewWithFS(fs).DeleteBucket(context.Background(), "bucket"); err != nil {
			t.Fatal(err)
		}
	}}
	if err := tryPut(d, "bucket", "obj", "bytes"); !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "bucket")) {
		t.Error(err)
	}
	if fs.root.kids["bucket"] != nil {
		t.Error("the bucket is back")
	}
	// If only the temporary directory is gone, the bucket is not missing.
	d, fs = newTest(t)
	d.fs = &beforeStagingFS{FS: fs, hook: func() {
		if err := fs.Remove("bucket/"+tmpDirName, false); err != nil {
			t.Fatal(err)
		}
	}}
	if err := tryPut(d, "bucket", "obj", "bytes"); err == nil || errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "bucket")) {
		t.Errorf("without the temporary directory: %v", err)
	}
}

// lookedFS closes looked once somebody has read the directory.
type lookedFS struct {
	FS
	dir    string
	looked chan struct{}
	once   sync.Once
}

func (l *lookedFS) ReadDir(p string) ([]Info, error) {
	ents, err := l.FS.ReadDir(p)
	if p == l.dir {
		l.once.Do(func() { close(l.looked) })
	}
	return ents, err
}

// Through a link, an overwrite in one bucket can move the only object of
// another one aside. That bucket is not empty in the meantime, and neither is
// the directory of the object.
func TestBucketDeletionDuringAnOverwriteFromAnotherBucket(t *testing.T) {
	for _, tt := range []struct{ obj, linked, key string }{
		{"obj", "", "alias/obj"},
		{"dir/obj", "", "alias/dir/obj"},
		{"dir/obj", "dir", "alias/obj"},
	} {
		d, fs := newTest(t)
		if err := fs.Mkdir("target"); err != nil {
			t.Fatal(err)
		}
		if err := tryPut(d, "target", tt.obj, "old"); err != nil {
			t.Fatal(err)
		}
		linked := fs.root.kids["target"]
		if tt.linked != "" {
			linked = linked.kids[tt.linked]
		}
		fs.root.kids["bucket"].kids["alias"] = linked
		dir := fs.root.kids["target"].kids["dir"]
		done, looked := make(chan error, 1), make(chan struct{})
		d.fs = &retireHookFS{FS: &lookedFS{FS: fs, dir: clean("target/" + pathDir(tt.obj)), looked: looked}, hook: func() {
			go func() { done <- d.DeleteBucket(context.Background(), "target") }()
			select {
			case <-looked:
				time.Sleep(100 * time.Millisecond) // for a deletion that does not wait
			case <-time.After(5 * time.Second):
				t.Errorf("%+v: the deletion did not look at the directory", tt)
			}
		}}
		if err := tryPut(d, "bucket", tt.key, "new"); err != nil {
			t.Errorf("%+v: the overwrite: %v", tt, err)
		}
		if err := <-done; !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "target")) {
			t.Errorf("%+v: the bucket deletion: %v", tt, err)
		}
		if body, err := tryRead(d, "target", tt.obj); err != nil || body != "new" {
			t.Errorf("%+v: read %q, %v", tt, body, err)
		}
		if fs.root.kids["target"].kids["dir"] != dir {
			t.Errorf("%+v: the directory was removed", tt)
		}
	}
}

// listed returns the keys, the sizes and the ETags of a listing.
func listed(d *Daos, prefix string) (objs []string, err error) {
	out, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket: backend.GetPtrFromString("bucket"), Prefix: &prefix, MaxKeys: int32ptr(100),
	})
	for _, obj := range out.Contents {
		objs = append(objs, fmt.Sprintln(*obj.Key, *obj.Size, *obj.ETag))
	}
	return objs, err
}

// An object that is being replaced has no name for a moment. A listing of its
// directory shows it all the same, by whatever path it is replaced.
func TestListingDuringAnOverwrite(t *testing.T) {
	for _, tt := range []struct {
		write, prefix string
		waits         bool
	}{
		{"dir/obj", "", true},
		{"dir/obj", "dir/", true},
		{"alias/obj", "dir/", true},
		{"other/obj", "dir/", false},
	} {
		d, fs := newTest(t)
		for _, key := range []string{"dir/a", "dir/obj", "other/obj"} {
			putBody(t, d, key, []byte("old"))
		}
		linkDirectory(fs, "alias", "dir")
		limit := 200 * time.Millisecond
		if !tt.waits {
			limit = 10 * time.Second
		}
		var got []string
		waited, err := duringOverwrite(t, d, tt.write, limit, func() (err error) {
			got, err = listed(d, tt.prefix)
			return err
		})
		if err != nil || waited != tt.waits {
			t.Errorf("%+v: waited %v, %v", tt, waited, err)
		}
		want, err := listed(d, tt.prefix)
		if err != nil || len(want) < 2 || !slices.Equal(got, want) {
			t.Errorf("%+v: listed %q, want %q, %v", tt, got, want, err)
		}
	}
}

// libdfs finds the attributes of an object by its name. If it is replaced after
// the listing looked at its size, the ETag is that of another object.
func TestListingShowsOneVersion(t *testing.T) {
	for _, prefix := range []string{"obj", "latest"} {
		d, fs := newTest(t)
		putBody(t, d, "obj", []byte("old"))
		putBody(t, d, "latest", nil)
		d.fs = &attrHookFS{FS: listedLinkFS{fs, "latest", "bucket/obj"}, hook: func() { putBody(t, d, "obj", []byte("longer")) }}
		got, err := listed(d, prefix)
		if err != nil {
			t.Fatal(err)
		}
		if want, err := listed(d, prefix); err != nil || len(want) != 1 || !slices.Equal(got, want) {
			t.Errorf("listed %q, want %q, %v", got, want, err)
		}
	}
}

// listedLinkFS has a link to an object in a directory.
type listedLinkFS struct {
	FS
	name, target string
}

func (l listedLinkFS) ReadDirObj(obj Object) ([]Info, error) {
	ents, err := l.FS.ReadDirObj(obj)
	for i := range ents {
		if ents[i].Name == l.name {
			ents[i].IsLink, ents[i].IsDir = true, false
		}
	}
	return ents, err
}

func (l listedLinkFS) Stat(p string) (Info, error) {
	info, err := l.FS.Stat(p)
	if p == "bucket/"+l.name {
		info.IsLink, info.IsDir = true, false
	}
	return info, err
}

// A link to a directory is an object if the directory is, with a slash at the
// end of its key.
func TestListingOfALinkedDirectory(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "data/", nil)
	putBody(t, d, "data/obj", []byte("bytes"))
	linkDirectory(fs, "alias", "data")
	d.fs = listedLinkFS{fs, "alias", "bucket/data"}
	for prefix, want := range map[string][]string{"alias/": {"alias/", "alias/obj"}, "alias": nil} {
		objs, err := listed(d, prefix)
		var keys []string
		for _, obj := range objs {
			keys = append(keys, strings.Fields(obj)[0])
		}
		if err != nil || !slices.Equal(keys, want) {
			t.Errorf("prefix %s: listed %q, want %q, %v", prefix, keys, want, err)
		}
	}

	// Not if the directory is no object, or if a file has the name by now.
	putBody(t, d, "plain/obj", []byte("bytes"))
	putBody(t, d, "file", []byte("bytes"))
	linkDirectory(fs, "alias", "plain")
	for _, target := range []string{"bucket/plain", "bucket/file"} {
		d.fs = listedLinkFS{fs, "alias", target}
		if objs, err := listed(d, "alias/"); err != nil || len(objs) != 1 || !strings.HasPrefix(objs[0], "alias/obj ") {
			t.Errorf("%s: listed %q, %v", target, objs, err)
		}
	}
}

func (l listedLinkFS) OpenRel(parent Object, name string, flags int) (Object, error) {
	if name == l.name {
		return l.Open(l.target, flags)
	}
	return l.FS.OpenRel(parent, name, flags)
}

// A link shows the object that it leads to, also while that is replaced.
func TestListingOfALinkDuringAnOverwrite(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "data/obj", []byte("old"))
	putBody(t, d, "latest", nil)
	d.fs = listedLinkFS{fs, "latest", "bucket/data/obj"}
	var got []string
	waited, err := duringOverwrite(t, d, "data/obj", 200*time.Millisecond, func() (err error) {
		got, err = listed(d, "latest")
		return err
	})
	if want, werr := listed(d, "latest"); !waited || err != nil || werr != nil || len(want) != 1 || !slices.Equal(got, want) {
		t.Errorf("waited %v, listed %q, want %q, %v, %v", waited, got, want, err, werr)
	}
}

// Listings do not leave anything behind.
func TestListingsAreForgotten(t *testing.T) {
	d, _ := newTest(t)
	putBody(t, d, "dir/obj", []byte("old"))
	putBody(t, d, "dir/obj", []byte("new"))
	if _, err := listed(d, ""); err != nil {
		t.Fatal(err)
	}
	if len(d.coord.watches) != 0 || len(d.coord.freed) != 0 {
		t.Errorf("%d listings, %d names", len(d.coord.watches), len(d.coord.freed))
	}
}

// While its only object is replaced a directory is empty, and can be removed
// through the filesystem.
func TestDirectoryRemovedDuringAnOverwrite(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "dir/obj", []byte("old"))
	d.fs = &retireHookFS{FS: fs, hook: func() {
		if err := fs.Remove("bucket/dir", false); err != nil {
			t.Error(err)
		}
	}}
	putBody(t, d, "dir/obj", []byte("new"))
	if body, err := tryRead(d, "bucket", "dir/obj"); err != nil || body != "new" {
		t.Errorf("read %q, %v", body, err)
	}
}

// halfBackFS stops the move of an upload directory back to its own name half
// way.
type halfBackFS struct{ *halfMoveFS }

func (h halfBackFS) Move(src, dst string) error {
	if dst != h.prefix {
		return h.FS.Move(src, dst)
	}
	return h.halfMoveFS.Move(src, dst)
}

// An upload that was refused and got its own name back only half way can lack
// its tags there. It is not completed, also after a restart, but aborted.
func TestUploadThatCameBackHalfWay(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	etag := uploadPart(t, d, key, upload, 1, "part")
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	complete := func(d *Daos, etag string) error {
		_, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
			Bucket: &bucket, Key: &key, UploadId: &upload,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{PartNumber: int32ptr(1), ETag: &etag}}},
		})
		return err
	}
	d.fs = halfBackFS{&halfMoveFS{FS: fs, fake: fs, prefix: dir}}
	if err := complete(d, emptyMD5); err == nil {
		t.Error("completed with another part")
	}
	d.fs = fs
	for name, d := range map[string]*Daos{"before": d, "after": NewWithFS(fs)} {
		if err := complete(d, etag); err == nil {
			t.Errorf("completed %s the restart", name)
		}
	}
	if fs.root.kids[bucket].kids[key] != nil {
		t.Error("the object is there")
	}
	d = NewWithFS(fs)
	// Another upload of the same key is not held up by it.
	first := upload
	upload = startUpload(t, d, key).UploadId
	if err := complete(d, uploadPart(t, d, key, upload, 1, "other")); err != nil {
		t.Errorf("the other upload: %v", err)
	}
	upload = first
	if err := d.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{Bucket: &bucket, Key: &key, UploadId: &upload}); err != nil {
		t.Errorf("abort: %v", err)
	}
	if err := complete(d, etag); !errors.Is(err, s3err.GetNoSuchUploadErr(upload)) {
		t.Errorf("completed after the abort: %v", err)
	}
}

// If an object is deleted after a listing looked at its size, the ETag is gone,
// or it is that of the next object with the name.
func TestListingDuringADelete(t *testing.T) {
	bucket, key, dir := "bucket", "dir/obj", "dir/"
	list := func(d *Daos) (objs []string) {
		t.Helper()
		out, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{Bucket: &bucket, StartAfter: &dir})
		if err != nil {
			t.Fatal(err)
		}
		for _, obj := range out.Contents {
			objs = append(objs, fmt.Sprint(*obj.Key, *obj.Size, *obj.ETag))
		}
		return objs
	}
	for _, again := range []bool{false, true} {
		d, fs := newTest(t)
		putBody(t, d, key, []byte("old"))
		d.fs = &attrHookFS{FS: fs, hook: func() {
			if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key}); err != nil {
				t.Error(err)
			}
			if again {
				if err := tryPut(d, bucket, key, "longer"); err != nil {
					t.Error(err)
				}
			}
		}}
		if got, want := list(d), list(d); !slices.Equal(got, want) || again != (len(want) == 1) {
			t.Errorf("written again %v: listed %q, want %q", again, got, want)
		}
		if len(d.coord.freed) != 0 {
			t.Errorf("%d names", len(d.coord.freed))
		}
	}
}

// closedDirFS cannot open one directory.
type closedDirFS struct {
	FS
	path string
	err  error
}

func (c closedDirFS) Open(p string, flags int) (Object, error) {
	if p == c.path {
		return nil, c.err
	}
	return c.FS.Open(p, flags)
}

// A DELETE that cannot be announced does not happen. It is not needed if the
// directory is gone.
func TestDeleteInADirectoryThatCannotBeOpened(t *testing.T) {
	bucket, key := "bucket", "dir/obj"
	for _, err := range []error{errInvalid, errNotExist} {
		d, fs := newTest(t)
		putBody(t, d, key, []byte("bytes"))
		d.fs = closedDirFS{fs, "bucket/dir", err}
		_, got := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
		if (got == nil) != errors.Is(err, errNotExist) {
			t.Errorf("%v: the DELETE returned %v", err, got)
		}
		d.fs = fs
		if body, err := tryRead(d, bucket, key); err != nil || body != "bytes" {
			t.Errorf("read %q, %v", body, err)
		}
	}
}

// bareMoveFS moves an object as dfs_move does: the new name is there before the
// attributes are. hook runs in between.
type bareMoveFS struct {
	*Fake
	dst  string
	hook func()
}

func (b *bareMoveFS) Move(src, dst string) error {
	if dst != b.dst {
		return b.Fake.Move(src, dst)
	}
	n, err := b.walk(src, false)
	if err != nil {
		return err
	}
	raw := n.xattr[attrPacked]
	if err := errors.Join(b.RemoveXattrRaw(src, attrPacked), b.Fake.Move(src, dst)); err != nil {
		return err
	}
	b.hook()
	return b.SetXattrRaw(dst, attrPacked, raw)
}

// An object is not listed without its ETag, also when it is new.
func TestListingDuringTheFirstPut(t *testing.T) {
	d, fs := newTest(t)
	var got []string
	done := make(chan error, 1)
	d.fs = &bareMoveFS{fs, "bucket/dir/obj", func() {
		go func() {
			var err error
			got, err = listed(d, "dir/")
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
		case <-time.After(200 * time.Millisecond):
		}
	}}
	putBody(t, d, "dir/obj", []byte("bytes"))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if want, err := listed(d, "dir/"); err != nil || len(want) != 1 || !slices.Equal(got, want) {
		t.Errorf("listed %q, want %q, %v", got, want, err)
	}
}

// A PUT with a name that is too long makes no directories for it, also for a
// directory object. What else is wrong with the key is reported as before.
func TestPutWithALongName(t *testing.T) {
	name := strings.Repeat("a", maxComponent+1)
	long := s3err.GetKeyTooLongErr(int64(maxComponent+1), int64(maxComponent))
	noParent, noKey := s3err.GetAPIError(s3err.ErrObjectParentIsFile), s3err.GetAPIError(s3err.ErrNoSuchKey)
	d, fs := newTest(t)
	putBody(t, d, "file", []byte("bytes"))
	for key, want := range map[string]error{
		"new/" + name:            long,
		"new/" + name + "/":      long,
		"new/" + name + "/child": long,
		"file/" + name:           noParent,
		"file/" + name + "/":     noParent,
	} {
		if err := tryPut(d, "bucket", key, ""); !errors.Is(err, want) {
			t.Errorf("%.8s: the PUT returned %v, want %v", key, err, want)
		}
	}
	_, err := d.CopyObject(context.Background(), s3response.CopyObjectInput{
		Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("new/" + name),
		CopySource: backend.GetPtrFromString("bucket/file"), IfMatch: backend.GetPtrFromString("x"),
	})
	if !errors.Is(err, noKey) {
		t.Errorf("the copy returned %v, want %v", err, noKey)
	}
	if fs.root.kids["bucket"].kids["new"] != nil {
		t.Error("a directory is left")
	}
}

// lateDirFS has a directory only after somebody looked for a name in it.
type lateDirFS struct {
	FS
	name string
	hook func()
}

func (l *lateDirFS) Stat(p string) (Info, error) {
	info, err := l.FS.Stat(p)
	if hook := l.hook; hook != nil && p == l.name {
		l.hook = nil
		hook()
	}
	return info, err
}

// A listing cannot look for a name that is too long, so it is not announced.
func TestLongNameIsNotAnnounced(t *testing.T) {
	d, fs := newTest(t)
	key := "new/" + strings.Repeat("a", maxComponent+1)
	var listing *watch
	d.fs = &lateDirFS{fs, "bucket/" + key, func() {
		if err := fs.Mkdir("bucket/new"); err != nil {
			t.Fatal(err)
		}
		dir, err := fs.Open("bucket/new", openRead)
		if err != nil {
			t.Fatal(err)
		}
		listing = d.coord.watch(fs.ID(dir))
	}}
	if err := tryPut(d, "bucket", key, "bytes"); err == nil {
		t.Error("the PUT succeeded")
	}
	if names := listing.stop(); len(names) != 0 {
		t.Errorf("announced %d names", len(names))
	}
}

// While its only object is replaced, a directory is not deleted, also if the
// object was reached through a link to the directory.
func TestDeleteOfADirectoryDuringAnOverwrite(t *testing.T) {
	bucket, dir := "bucket", "data/"
	for _, key := range []string{"data/obj", "alias/obj"} {
		d, fs := newTest(t)
		putBody(t, d, "data/obj", []byte("old"))
		linkDirectory(fs, "alias", "data")
		waited, err := duringOverwrite(t, d, key, 200*time.Millisecond, func() error {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &dir})
			return err
		})
		if !waited || !errors.Is(err, s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)) {
			t.Errorf("%s: waited %v, the DELETE returned %v", key, waited, err)
		}
		if body, err := tryRead(d, bucket, "data/obj"); err != nil || body != "new" {
			t.Errorf("%s: read %q, %v", key, body, err)
		}
	}
}

// The way to an object can lead through any link, so a link to a directory is
// not deleted while an object is replaced.
func TestDeleteOfALinkDuringAnOverwrite(t *testing.T) {
	bucket, link := "bucket", "link/"
	d, fs := newTest(t)
	putBody(t, d, "dir/obj", []byte("old"))
	putBody(t, d, "empty/", nil)
	linkDirectory(fs, "link", "empty")
	done, waited := make(chan error, 1), false
	d.fs = namedLinkFS{&retireHookFS{FS: fs, hook: func() {
		go func() {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &link})
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
		case <-time.After(200 * time.Millisecond):
			waited = true
		}
	}}, "bucket/link"}
	putBody(t, d, "dir/obj", []byte("new"))
	if err := <-done; err != nil || !waited {
		t.Errorf("waited %v, the DELETE returned %v", waited, err)
	}
	if fs.root.kids[bucket].kids["link"] != nil {
		t.Error("the link is still there")
	}
}
