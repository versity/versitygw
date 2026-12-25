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
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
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

// The record of an operation explains the file it moved aside. Both go when
// the last reader closes.
func TestLastReaderRemovesTheRecord(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *Daos){
		"overwrite": func(t *testing.T, d *Daos) { putBody(t, d, "obj", []byte("new")) },
		"delete":    func(t *testing.T, d *Daos) { deleteKey(t, d, "obj") },
	} {
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			putBody(t, d, "obj", []byte("old"))
			bodySurvives(t, d, "obj", "old", func() {
				change(t, d)
				wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
				if left := temporaryNames(t, fs); len(left) != 2 {
					t.Fatalf("with a reader: %q, want the retired file and its record", left)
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

// failRootFS fails one open of the container root once it is armed. Making the
// parent directories of a key begins with one.
type failRootFS struct {
	FS
	armed bool
}

func (f *failRootFS) Open(p string, flags int) (Object, error) {
	if p == "" && f.armed {
		f.armed = false
		return nil, errInvalid
	}
	return f.FS.Open(p, flags)
}

// failOverwrite lets an overwrite of obj fail after the old object was moved
// aside, on top of fs.
func failOverwrite(t *testing.T, d *Daos, fs FS) {
	t.Helper()
	root := &failRootFS{FS: fs}
	d.fs = &retireHookFS{FS: root, hook: func() { root.armed = true }}
	if _, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
		Body:   strings.NewReader("lost"),
	}); err == nil {
		t.Fatal("the overwrite did not fail")
	}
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
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			d.fs = hideRetiredFS{fs}
			putBody(t, d, "obj", []byte("old"))
			bodySurvives(t, d, "obj", "old", func() { change(t, d) })
			if left := temporaryNames(t, fs); len(left) != 2 {
				t.Fatalf("left %q, want the retired file and its record", left)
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
			if !errors.Is(err, s3err.GetAPIError(s3err.ErrInvalidRequest)) {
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

// slowOpenFS calls hook once, between finding an object and returning it.
type slowOpenFS struct {
	FS
	hook func()
}

func (s *slowOpenFS) StatObj(obj Object) (Info, error) {
	info, err := s.FS.StatObj(obj)
	if hook := s.hook; hook != nil && !info.IsDir {
		s.hook = nil
		hook()
	}
	return info, err
}

// A reader counts from the moment it found the object. retire waits for the
// opens that are under way, in whatever bucket.
func TestOpensAreUnderTheLock(t *testing.T) {
	d, fs := newTest(t)
	putBody(t, d, "obj", []byte("bytes"))
	d.fs = &slowOpenFS{FS: fs, hook: func() {
		if d.coord.opens.TryLock() {
			d.coord.opens.Unlock()
			t.Error("an open does not hold the lock")
		}
	}}
	bodySurvives(t, d, "obj", "bytes", func() {})
}

// awaitWriter returns once somebody waits for the lock that the opens share. It
// is called with an open under way.
func awaitWriter(t *testing.T, d *Daos) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); d.coord.opens.TryRLock(); time.Sleep(time.Millisecond) {
		d.coord.opens.RUnlock()
		if time.Now().After(end) {
			t.Error("nobody waits for the open")
			return
		}
	}
}

// A GET through a link can be about to count as a reader when the object and
// then its bucket are deleted.
func TestBucketDeletionDuringAnOpen(t *testing.T) {
	d, fs := newTest(t)
	if err := fs.Mkdir("linked"); err != nil {
		t.Fatal(err)
	}
	putBody(t, d, "obj", []byte("bytes"))
	fs.root.kids["linked"].kids["latest"] = fs.root.kids["bucket"].kids["obj"]
	deleted := make(chan error, 1)
	d.fs = &slowOpenFS{FS: fs, hook: func() {
		// The DELETE cannot identify the file and leaves it.
		d.fs = hideRetiredFS{fs}
		deleteKey(t, d, "obj")
		d.fs = fs
		go func() { deleted <- d.DeleteBucket(context.Background(), "bucket") }()
		awaitWriter(t, d)
	}}
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("linked"),
		Key:    backend.GetPtrFromString("latest"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	wantNotEmpty(t, <-deleted)
	if body, err := io.ReadAll(out.Body); err != nil || string(body) != "bytes" {
		t.Fatalf("open body = %q, %v", body, err)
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

// A GET through a link to another bucket does not wait for a DELETE there. It
// still gets the bytes of the object it found.
func TestDeleteDuringAnOpenThroughAnotherBucket(t *testing.T) {
	d, fs := newTest(t)
	if err := fs.Mkdir("linked"); err != nil {
		t.Fatal(err)
	}
	putBody(t, d, "dir/obj", []byte("bytes"))
	fs.root.kids["linked"].kids["dir"] = fs.root.kids["bucket"].kids["dir"]
	deleted := make(chan error, 1)
	d.fs = &slowOpenFS{FS: fs, hook: func() {
		go func() {
			_, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket: backend.GetPtrFromString("bucket"),
				Key:    backend.GetPtrFromString("dir/obj"),
			})
			deleted <- err
		}()
		awaitWriter(t, d)
	}}
	out, err := d.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: backend.GetPtrFromString("linked"),
		Key:    backend.GetPtrFromString("dir/obj"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(out.Body); err != nil || string(body) != "bytes" {
		t.Fatalf("open body = %q, %v", body, err)
	}
	out.Body.Close()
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
