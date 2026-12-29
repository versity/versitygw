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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func ownerCtx(owner string) context.Context {
	//lint:ignore SA1029 the gateway sets the account under this string
	return context.WithValue(context.Background(), "bucket-owner", auth.Account{Access: owner})
}

func TestCreateBucketStoresAclAndRejectsAnExistingDirectory(t *testing.T) {
	fs := NewFake()
	d := NewWithFS(fs)
	acl, err := json.Marshal(auth.ACL{Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := ownerCtx("alice")
	input := &s3.CreateBucketInput{
		Bucket:          backend.GetPtrFromString("photos"),
		ObjectOwnership: types.ObjectOwnershipBucketOwnerEnforced,
	}
	if err := d.CreateBucket(ctx, input, acl); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: backend.GetPtrFromString("photos")})
	if err != nil || string(got) != string(acl) {
		t.Fatalf("acl %q err %v", got, err)
	}
	own, err := d.GetBucketOwnershipControls(ctx, "photos")
	if err != nil || own != types.ObjectOwnershipBucketOwnerEnforced {
		t.Fatalf("ownership %q err %v", own, err)
	}
	if err := d.CreateBucket(ctx, input, acl); !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketAlreadyOwnedByYou, "photos")) {
		t.Fatalf("second create = %v", err)
	}
	if err := fs.Mkdir("imported"); err != nil {
		t.Fatal(err)
	}
	err = d.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: backend.GetPtrFromString("imported")}, acl)
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketAlreadyExists, "imported")) {
		t.Fatalf("imported = %v", err)
	}
	raw, err := d.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: backend.GetPtrFromString("imported")})
	if err != nil || len(raw) != 0 {
		t.Fatalf("imported acl %q err %v", raw, err)
	}
}

func TestCreateFailureRemovesTheDirectory(t *testing.T) {
	d, fs := newTest(t)
	err := d.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket: backend.GetPtrFromString("wide"),
	}, bytes.Repeat([]byte("a"), maxXattrLen+1))
	if err == nil {
		t.Fatal("create succeeded")
	}
	var long s3err.KeyTooLongError
	if errors.As(err, &long) {
		t.Fatalf("xattr length reported as key too long: %v", err)
	}
	if _, statErr := fs.Stat("wide"); !errors.Is(statErr, errNotExist) {
		t.Fatalf("wide stat = %v", statErr)
	}
}

func TestDeleteBucketLeavesTheContainer(t *testing.T) {
	d, fs := newTest(t)
	if err := fs.Mkdir("other"); err != nil {
		t.Fatal(err)
	}
	put(t, d, "keep", "x", "", nil)
	err := d.DeleteBucket(context.Background(), "bucket")
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("delete = %v", err)
	}
	if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("keep"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat("other"); err != nil {
		t.Fatalf("other = %v", err)
	}
}

func TestDeleteBucketKeepsObjectPublishedDuringRemoval(t *testing.T) {
	d, fs := newTest(t)
	fs.PlantBeforeRemove("bucket/late")
	err := d.DeleteBucket(context.Background(), "bucket")
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "bucket")) {
		t.Fatalf("delete = %v", err)
	}
	if _, err := fs.Stat("bucket/late"); err != nil {
		t.Fatalf("published object = %v", err)
	}
}

func TestListSkipsReservedNamesAndMissingAcl(t *testing.T) {
	fs := NewFake()
	d := NewWithFS(fs)
	acl, err := json.Marshal(auth.ACL{Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := ownerCtx("alice")
	if err := d.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: backend.GetPtrFromString("photos")}, acl); err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir("imported"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(lockDirName); err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(versDirName); err != nil {
		t.Fatal(err)
	}
	admin, err := d.ListBuckets(ctx, s3response.ListBucketsInput{IsAdmin: true, Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(admin.Buckets.Bucket) != 2 || admin.Buckets.Bucket[0].Name != "imported" || admin.Buckets.Bucket[1].Name != "photos" {
		t.Fatalf("admin = %+v", admin.Buckets.Bucket)
	}
	mine, err := d.ListBuckets(ctx, s3response.ListBucketsInput{Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(mine.Buckets.Bucket) != 1 || mine.Buckets.Bucket[0].Name != "photos" {
		t.Fatalf("mine = %+v", mine.Buckets.Bucket)
	}
	if _, err := d.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: backend.GetPtrFromString("imported")}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: backend.GetPtrFromString(lockDirName)}); !errors.Is(err, s3err.GetBucketErr(s3err.ErrInvalidBucketName, lockDirName)) {
		t.Fatalf("lock head = %v", err)
	}
}

func TestBucketMetadataRoundTrip(t *testing.T) {
	d, _ := newTest(t)
	ctx := context.Background()
	policy := []byte(`{"Version":"2012-10-17"}`)
	if err := d.PutBucketPolicy(ctx, "bucket", policy); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetBucketPolicy(ctx, "bucket")
	if err != nil || string(got) != string(policy) {
		t.Fatalf("policy %q err %v", got, err)
	}
	if err := d.DeleteBucketPolicy(ctx, "bucket"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetBucketPolicy(ctx, "bucket"); !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucketPolicy)) {
		t.Fatalf("missing policy = %v", err)
	}
	site := []byte("<WebsiteConfiguration></WebsiteConfiguration>")
	if err := d.PutBucketWebsite(ctx, "bucket", site); err != nil {
		t.Fatal(err)
	}
	decoded, err := d.GetBucketWebsite(ctx, "bucket")
	if err != nil || string(decoded) != string(site) {
		t.Fatalf("website %q err %v", decoded, err)
	}
	if err := d.PutBucketTagging(ctx, "bucket", map[string]string{"env": "lab"}); err != nil {
		t.Fatal(err)
	}
	tags, err := d.GetBucketTagging(ctx, "bucket")
	if err != nil || tags["env"] != "lab" {
		t.Fatalf("tags %+v err %v", tags, err)
	}
}

func TestObjectTagsAndRedirect(t *testing.T) {
	d, _ := newTest(t)
	redirect := "https://example.test/next"
	_, err := d.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:                  backend.GetPtrFromString("bucket"),
		Key:                     backend.GetPtrFromString("obj"),
		Body:                    bytes.NewReader([]byte("hello")),
		Tagging:                 backend.GetPtrFromString("color=blue"),
		WebsiteRedirectLocation: &redirect,
		ChecksumAlgorithm:       types.ChecksumAlgorithmCrc32,
	})
	if err != nil {
		t.Fatal(err)
	}
	tags, err := d.GetObjectTagging(context.Background(), "bucket", "obj", "")
	if err != nil || tags["color"] != "blue" {
		t.Fatalf("tags %+v err %v", tags, err)
	}
	if _, err := d.GetObjectTagging(context.Background(), "bucket", "obj", "v1"); !errors.Is(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, "v1")) {
		t.Fatalf("version = %v", err)
	}
	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil || awsString(head.WebsiteRedirectLocation) != redirect {
		t.Fatalf("redirect %q err %v", awsString(head.WebsiteRedirectLocation), err)
	}
	attrs, err := d.GetObjectAttributes(context.Background(), &s3.GetObjectAttributesInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("obj"),
	})
	if err != nil || awsString(attrs.ETag) == "" || attrs.ObjectSize == nil || *attrs.ObjectSize != 5 || attrs.Checksum == nil || attrs.Checksum.ChecksumCRC32 == nil {
		t.Fatalf("attrs %+v err %v", attrs, err)
	}
}

func TestChangeOwnerAndAdminList(t *testing.T) {
	fs := NewFake()
	d := NewWithFS(fs)
	acl, err := json.Marshal(auth.ACL{Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CreateBucket(ownerCtx("alice"), &s3.CreateBucketInput{Bucket: backend.GetPtrFromString("photos")}, acl); err != nil {
		t.Fatal(err)
	}
	if err := d.ChangeBucketOwner(context.Background(), "photos", "bob"); err != nil {
		t.Fatal(err)
	}
	owners, err := d.ListBucketsAndOwners(context.Background())
	if err != nil || len(owners) != 1 || owners[0].Name != "photos" || owners[0].Owner != "bob" {
		t.Fatalf("owners %+v err %v", owners, err)
	}
}

func TestMultipartCreateCopiesTagging(t *testing.T) {
	d, _ := newTest(t)
	tagging := "color=blue"
	redirect := "https://example.test/next"
	created, err := d.CreateMultipartUpload(context.Background(), s3response.CreateMultipartUploadInput{
		Bucket:                  backend.GetPtrFromString("bucket"),
		Key:                     backend.GetPtrFromString("photos/a.jpg"),
		Tagging:                 &tagging,
		WebsiteRedirectLocation: &redirect,
	})
	if err != nil {
		t.Fatal(err)
	}
	etag := uploadPart(t, d, "photos/a.jpg", created.UploadId, 1, "hello")
	if _, _, err := d.CompleteMultipartUpload(context.Background(), &s3.CompleteMultipartUploadInput{
		Bucket:   backend.GetPtrFromString("bucket"),
		Key:      backend.GetPtrFromString("photos/a.jpg"),
		UploadId: &created.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: int32ptr(1), ETag: &etag},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tags, err := d.GetObjectTagging(context.Background(), "bucket", "photos/a.jpg", "")
	if err != nil || tags["color"] != "blue" {
		t.Fatalf("tags %+v err %v", tags, err)
	}
	head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: backend.GetPtrFromString("bucket"),
		Key:    backend.GetPtrFromString("photos/a.jpg"),
	})
	if err != nil || awsString(head.WebsiteRedirectLocation) != redirect {
		t.Fatalf("redirect %q err %v", awsString(head.WebsiteRedirectLocation), err)
	}
}

// aclHookFS calls hook once, after the ACL of a bucket was read.
type aclHookFS struct {
	FS
	hook func()
}

func (a *aclHookFS) GetXattr(obj Object, name string) ([]byte, error) {
	raw, err := a.FS.GetXattr(obj, name)
	if hook := a.hook; hook != nil && name == attrACL {
		a.hook = nil
		hook()
	}
	return raw, err
}

// The owner and the date of a listed bucket belong together, also if somebody
// else makes a bucket of the same name meanwhile.
func TestListBucketsWhileABucketIsReplaced(t *testing.T) {
	name := "photos"
	fs := NewFake()
	d := NewWithFS(fs)
	create := func(owner string, mtime int64) error {
		acl, err := json.Marshal(auth.ACL{Owner: owner})
		if err != nil {
			return err
		}
		if err := d.CreateBucket(ownerCtx(owner), &s3.CreateBucketInput{Bucket: &name}, acl); err != nil {
			return err
		}
		fs.mu.Lock()
		defer fs.mu.Unlock()
		fs.root.kids[name].mtime = mtime
		return nil
	}
	if err := create("alice", 1000); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	d.fs = &aclHookFS{FS: fs, hook: func() {
		go func() {
			err := d.DeleteBucket(context.Background(), name)
			if err == nil {
				err = create("bob", 2000)
			}
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
		case <-time.After(200 * time.Millisecond):
		}
	}}
	out, err := d.ListBuckets(context.Background(), s3response.ListBucketsInput{Owner: "alice"})
	if got := out.Buckets.Bucket; err != nil || len(got) != 1 || got[0].CreationDate.Unix() != 1000 {
		t.Errorf("listed %+v, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	for owner, want := range map[string]int{"alice": 0, "bob": 1} {
		out, err := d.ListBuckets(context.Background(), s3response.ListBucketsInput{Owner: owner})
		if got := out.Buckets.Bucket; err != nil || len(got) != want {
			t.Errorf("%s: listed %+v, %v", owner, got, err)
		}
	}
}

// failOwnershipFS calls hook when the ownership of a bucket is stored, and then
// fails, once.
type failOwnershipFS struct {
	FS
	hook func()
}

func (f *failOwnershipFS) SetXattr(obj Object, name string, value []byte) error {
	if hook := f.hook; hook != nil && name == attrOwnership {
		f.hook = nil
		hook()
		return errInvalid
	}
	return f.FS.SetXattr(obj, name, value)
}

// The cleanup after a failed CreateBucket leaves alone what others put into the
// bucket, or into the next one of the same name. A listing does not show the
// bucket before the cleanup.
func TestFailedCreateBucket(t *testing.T) {
	ctx, name := context.Background(), "photos"
	create := func(d *Daos) error {
		return d.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &name}, []byte("acl"))
	}
	for _, tt := range []struct {
		title, want string
		others      func(d *Daos, fs *Fake) error
	}{
		{"an object", "bytes", func(d *Daos, _ *Fake) error { return tryPut(d, name, "obj", "bytes") }},
		{"the next bucket", "bytes", func(d *Daos, _ *Fake) error {
			_ = d.DeleteBucket(ctx, name) // it can be gone by then
			return errors.Join(create(d), tryPut(d, name, "obj", "bytes"))
		}},
		{"an overwrite through a link", "new", func(d *Daos, fs *Fake) error {
			fs.mu.Lock()
			fs.root.kids["other"].kids["link"] = fs.root.kids[name]
			fs.mu.Unlock()
			return errors.Join(tryPut(d, "other", "link/obj", "old"), tryPut(d, "other", "link/obj", "new"))
		}},
		{"a listing", "", func(d *Daos, _ *Fake) error {
			out, err := d.ListBuckets(ctx, s3response.ListBucketsInput{IsAdmin: true})
			if got := out.Buckets.Bucket; err == nil && (len(got) != 1 || got[0].Name != "other") {
				err = fmt.Errorf("listed %+v", got)
			}
			return err
		}},
	} {
		fs := NewFake()
		if err := fs.Mkdir("other"); err != nil {
			t.Fatal(err)
		}
		d, done := NewWithFS(fs), make(chan error, 1)
		// The old object is still aside when CreateBucket goes on.
		slow := &retireHookFS{FS: fs, hook: func() { time.Sleep(400 * time.Millisecond) }}
		d.fs = &failOwnershipFS{FS: slow, hook: func() {
			go func() { done <- tt.others(d, fs) }()
			select {
			case err := <-done:
				done <- err
			case <-time.After(200 * time.Millisecond):
			}
		}}
		if err := create(d); !errors.Is(err, errInvalid) {
			t.Errorf("%s: CreateBucket returned %v", tt.title, err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", tt.title, err)
		}
		if tt.want == "" {
			continue
		}
		if body, err := tryRead(d, name, "obj"); err != nil || body != tt.want {
			t.Errorf("%s: read %q, %v", tt.title, body, err)
		}
	}
}

func TestListVisibleBuckets(t *testing.T) {
	d := NewWithFS(NewFake())
	for name, owner := range map[string]string{"first": "alice", "hidden": "bob", "shared": "bob", "unseen": "bob"} {
		acl, err := json.Marshal(auth.ACL{Owner: owner})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CreateBucket(ownerCtx(owner), &s3.CreateBucketInput{Bucket: &name}, acl); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		max   int32
		names []string
		token string
	}{
		{1, []string{"first"}, "first"},
		{2, []string{"first", "shared"}, ""}, // nothing else is visible
	} {
		got, err := d.ListBuckets(context.Background(), s3response.ListBucketsInput{
			Owner:      "alice",
			MaxBuckets: tt.max,
			IsVisible: func(_ context.Context, bucket string, _ []byte) (bool, error) {
				return bucket == "shared", nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, b := range got.Buckets.Bucket {
			names = append(names, b.Name)
		}
		if !slices.Equal(names, tt.names) || got.ContinuationToken != tt.token {
			t.Errorf("page of %d: %q, token %q", tt.max, names, got.ContinuationToken)
		}
	}
}

// An object is not listed with the owner that its bucket had before.
func TestListObjectsWhileTheOwnerChanges(t *testing.T) {
	for name, change := range map[string]func(d *Daos, acl []byte) error{
		"another bucket": func(d *Daos, acl []byte) error {
			if err := d.DeleteBucket(context.Background(), "bucket"); err != nil {
				return err
			}
			return d.CreateBucket(ownerCtx("bob"), &s3.CreateBucketInput{Bucket: backend.GetPtrFromString("bucket")}, acl)
		},
		"another owner": func(d *Daos, _ []byte) error {
			return d.ChangeBucketOwner(context.Background(), "bucket", "bob")
		},
	} {
		t.Run(name, func(t *testing.T) {
			alice, err := json.Marshal(auth.ACL{Owner: "alice"})
			if err != nil {
				t.Fatal(err)
			}
			bob, err := json.Marshal(auth.ACL{Owner: "bob"})
			if err != nil {
				t.Fatal(err)
			}
			d := NewWithFS(NewFake())
			if err := d.CreateBucket(ownerCtx("alice"), &s3.CreateBucketInput{Bucket: backend.GetPtrFromString("bucket")}, alice); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			hook := &aclHookFS{FS: d.fs, hook: func() {
				go func() {
					err := change(d, bob)
					if err == nil {
						err = tryPut(d, "bucket", "obj", "x")
					}
					done <- err
				}()
				select {
				case err := <-done:
					done <- err
				case <-time.After(200 * time.Millisecond):
				}
			}}
			d.fs = hook
			got, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{Bucket: backend.GetPtrFromString("bucket")})
			if err != nil || len(got.Contents) != 0 {
				t.Errorf("listed %+v, %v", got.Contents, err)
			}
			if hook.hook != nil {
				t.Fatal("the owner was not looked up")
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
}

// The directories of deleted keys do not keep a bucket. Anything else does, and
// then they stay.
func TestDeleteBucketWithEmptyDirectories(t *testing.T) {
	for name, add := range map[string]func(t *testing.T, d *Daos, fs *Fake){
		"nothing else":     func(*testing.T, *Daos, *Fake) {},
		"object":           func(t *testing.T, d *Daos, _ *Fake) { put(t, d, "x/y/obj", "x", "", nil) },
		"directory object": func(t *testing.T, d *Daos, _ *Fake) { put(t, d, "a/", "", "", nil) },
		"upload":           func(t *testing.T, d *Daos, _ *Fake) { startUpload(t, d, "obj") },
		"deleted object that is read": func(t *testing.T, d *Daos, _ *Fake) {
			put(t, d, "obj", "x", "", nil)
			out, err := d.GetObject(context.Background(), &s3.GetObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("obj")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { out.Body.Close() })
			if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: backend.GetPtrFromString("obj")}); err != nil {
				t.Fatal(err)
			}
		},
		"other file": func(t *testing.T, _ *Daos, fs *Fake) {
			if _, err := fs.Open("bucket/a/file", openCreate|openWrite); err != nil {
				t.Fatal(err)
			}
		},
		"other temporary file": func(t *testing.T, _ *Daos, fs *Fake) {
			if _, err := fs.Open("bucket/"+tmpDirName+"/file", openCreate|openWrite); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, fs := newTest(t)
			put(t, d, "a/b/c", "x", "", nil)
			if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket: backend.GetPtrFromString("bucket"),
				Key:    backend.GetPtrFromString("a/b/c"),
			}); err != nil {
				t.Fatal(err)
			}
			add(t, d, fs)
			err := d.DeleteBucket(context.Background(), "bucket")
			if name == "nothing else" {
				if _, serr := fs.Stat("bucket"); err != nil || !errors.Is(serr, errNotExist) {
					t.Errorf("deletion = %v, then stat = %v", err, serr)
				}
				return
			}
			wantNotEmpty(t, err)
			if _, err := fs.Stat("bucket/a/b"); err != nil {
				t.Errorf("the empty directory: %v", err)
			}
		})
	}
}

// afterSearchFS calls hook once the directories of a bucket have been looked at.
type afterSearchFS struct {
	FS
	hook func()
}

func (a *afterSearchFS) ReadDir(p string) ([]Info, error) {
	if hook := a.hook; hook != nil && strings.HasSuffix(p, "/"+mpDirName) {
		a.hook = nil
		hook()
	}
	return a.FS.ReadDir(p)
}

// A directory can become an object, a file or a link right before it is removed.
func TestDeleteBucketKeepsWhatReplacesADirectory(t *testing.T) {
	for name, replace := range map[string]func(d *Daos, fs *Fake) error{
		"object through a link":                  func(d *Daos, _ *Fake) error { return tryPut(d, "bucket", "alias/dir/", "") },
		"object through a link to the directory": func(d *Daos, _ *Fake) error { return tryPut(d, "bucket", "short/", "") },
		"file of another client": func(_ *Daos, fs *Fake) error {
			if err := fs.Remove("target/dir", false); err != nil {
				return err
			}
			_, err := fs.Open("target/dir", openCreate|openWrite)
			return err
		},
		"link to another empty directory": func(d *Daos, fs *Fake) error {
			if err := fs.Remove("target/dir", false); err != nil {
				return err
			}
			if _, err := fs.Open("target/dir", openCreate|openWrite); err != nil {
				return err
			}
			d.fs = &linkFS{FS: fs, link: "target/dir", target: "bucket/empty"}
			return fs.Mkdir("bucket/empty")
		},
	} {
		d, fs := newTest(t)
		for _, dir := range []string{"target", "target/dir"} {
			if err := fs.Mkdir(dir); err != nil {
				t.Fatal(err)
			}
		}
		target := fs.root.kids["target"]
		fs.root.kids["bucket"].kids["alias"] = target
		fs.root.kids["bucket"].kids["short"] = target.kids["dir"]
		hook := &afterSearchFS{FS: fs, hook: func() {
			if err := replace(d, fs); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}}
		d.fs = hook
		err := d.DeleteBucket(context.Background(), "target")
		if !errors.Is(err, s3err.GetBucketErr(s3err.ErrBucketNotEmpty, "target")) || hook.hook != nil {
			t.Errorf("%s: deletion = %v", name, err)
		}
		if _, err := fs.Stat("target/dir"); err != nil {
			t.Errorf("%s: it is gone: %v", name, err)
		}
	}
}

// linkedTemporaryFS lists the temporary directory of the bucket as a link, after
// the first look if late is set.
type linkedTemporaryFS struct {
	FS
	late bool
}

func (l *linkedTemporaryFS) ReadDir(p string) ([]Info, error) {
	ents, err := l.FS.ReadDir(p)
	if p != "bucket" {
		return ents, err
	}
	for i := range ents {
		if ents[i].Name == tmpDirName && !l.late {
			ents[i].IsLink, ents[i].IsDir = true, false
		}
	}
	l.late = false
	return ents, err
}

// If somebody has put a link in the place of the temporary directory, what it
// leads to is not cleared.
func TestDeleteBucketWithALinkedTemporaryDirectory(t *testing.T) {
	for _, late := range []bool{false, true} {
		d, fs := newTest(t)
		for _, dir := range []string{"bucket/empty", "other"} {
			if err := fs.Mkdir(dir); err != nil {
				t.Fatal(err)
			}
		}
		if err := tryPut(d, "other", "data/put-report", "x"); err != nil {
			t.Fatal(err)
		}
		fs.root.kids["bucket"].kids[tmpDirName] = fs.root.kids["other"].kids["data"]
		d.fs = &linkedTemporaryFS{FS: fs, late: late}
		wantNotEmpty(t, d.DeleteBucket(context.Background(), "bucket"))
		if body, err := tryRead(d, "other", "data/put-report"); err != nil || body != "x" {
			t.Errorf("late %v: read %q, %v", late, body, err)
		}
		if _, err := fs.Stat("bucket/empty"); err != nil && !late {
			t.Errorf("the empty directory: %v", err)
		}
	}
}
