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
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func TestListSkipsTempAndImplicitDirectories(t *testing.T) {
	d, fs := newTest(t)
	put(t, d, "sample.jpg", "s", "", nil)
	put(t, d, "photos/2006/a.jpg", "a", "", nil)
	put(t, d, "folder/", "", "", nil)
	hide(t, fs, "bucket/.sgwtmp/secret")

	got, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{
		Bucket:    backend.GetPtrFromString("bucket"),
		Delimiter: backend.GetPtrFromString("/"),
		MaxKeys:   int32ptr(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(objectKeys(got.Contents), []string{"sample.jpg"}) {
		t.Fatalf("contents = %v", objectKeys(got.Contents))
	}
	if !slices.Equal(prefixKeys(got.CommonPrefixes), []string{"folder/", "photos/"}) {
		t.Fatalf("prefixes = %v", prefixKeys(got.CommonPrefixes))
	}

	flat, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{
		Bucket:  backend.GetPtrFromString("bucket"),
		MaxKeys: int32ptr(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(objectKeys(flat.Contents), []string{"folder/", "photos/2006/a.jpg", "sample.jpg"}) {
		t.Fatalf("flat = %v", objectKeys(flat.Contents))
	}
}

func TestListObjectsV2Pages(t *testing.T) {
	d, _ := newTest(t)
	put(t, d, "a", "a", "", nil)
	put(t, d, "b", "b", "", nil)
	put(t, d, "c", "c", "", nil)
	one := int32(1)
	first, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket:  backend.GetPtrFromString("bucket"),
		MaxKeys: &one,
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.IsTruncated == nil || !*first.IsTruncated || awsString(first.NextContinuationToken) == "" {
		t.Fatalf("first truncated %v token %q", first.IsTruncated, awsString(first.NextContinuationToken))
	}
	if !slices.Equal(objectKeys(first.Contents), []string{"a"}) {
		t.Fatalf("first = %v", objectKeys(first.Contents))
	}
	second, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket:            backend.GetPtrFromString("bucket"),
		MaxKeys:           &one,
		ContinuationToken: first.NextContinuationToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(objectKeys(second.Contents), []string{"b"}) {
		t.Fatalf("second = %v", objectKeys(second.Contents))
	}
}

func TestListMissingBucket(t *testing.T) {
	d, _ := newTest(t)
	_, err := d.ListObjects(context.Background(), &s3.ListObjectsInput{
		Bucket: backend.GetPtrFromString("missing"),
	})
	if !errors.Is(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, "missing")) {
		t.Fatalf("list = %v", err)
	}
}

func hide(t *testing.T, fs *Fake, p string) {
	t.Helper()
	if err := fs.Mkdir("bucket/.sgwtmp"); err != nil && !errors.Is(err, errExist) {
		t.Fatal(err)
	}
	obj, err := fs.Open(p, openWrite|openCreate)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Release(obj)
	if _, err := fs.Write(obj, []byte("secret"), 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetXattr(obj, attrETag, []byte("\"secret\"")); err != nil {
		t.Fatal(err)
	}
}

func objectKeys(objs []s3response.Object) []string {
	out := make([]string, len(objs))
	for i, obj := range objs {
		out[i] = awsString(obj.Key)
	}
	return out
}

func prefixKeys(prefixes []types.CommonPrefix) []string {
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = awsString(p.Prefix)
	}
	slices.Sort(out)
	return out
}

func int32ptr(v int32) *int32 { return &v }

func TestListReadsEachObjectOnce(t *testing.T) {
	d, fs := newTest(t)
	for i := 0; i < 20; i++ {
		put(t, d, fmt.Sprintf("obj-%02d", i), "x", "", nil)
	}
	statsBefore := fs.StatCalls()
	res, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket: backend.GetPtrFromString("bucket"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 20 {
		t.Fatalf("contents = %d", len(res.Contents))
	}
	if got := fs.StatCalls() - statsBefore; got > 20 {
		t.Fatalf("StatObj calls = %d, want at most 20", got)
	}
	if got := fs.XattrGets("meta.v1"); got != 20 {
		t.Fatalf("packed reads = %d, want 20", got)
	}
	for _, name := range []string{"etag", "content-type", "metadata"} {
		if got := fs.XattrGets(name); got != 0 {
			t.Fatalf("legacy %q probes = %d, want 0", name, got)
		}
	}
}

func TestListLegacyEntryProbesOnlyETag(t *testing.T) {
	d, fs := newTest(t)
	// An early version of the backend kept the attributes in separate xattrs.
	put(t, d, "legacy", "x", "", nil)
	if err := fs.SetXattrRaw("bucket/legacy", "etag", []byte(`"abc"`)); err != nil {
		t.Fatal(err)
	}
	if err := fs.RemoveXattrRaw("bucket/legacy", "meta.v1"); err != nil {
		t.Fatal(err)
	}
	res, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket: backend.GetPtrFromString("bucket"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 1 || awsString(res.Contents[0].ETag) != `"abc"` {
		t.Fatalf("contents = %+v", res.Contents)
	}
	// Only the ETag is read.
	if got := fs.XattrGets("etag"); got != 1 {
		t.Fatalf("legacy etag probes = %d, want 1", got)
	}
	for _, name := range []string{"content-type", "metadata", "content-encoding"} {
		if got := fs.XattrGets(name); got != 0 {
			t.Fatalf("legacy %q probes = %d, want 0", name, got)
		}
	}
}

// goneDirFS lists a directory that is removed before anybody looks at it.
type goneDirFS struct {
	FS
	path string
}

func (g goneDirFS) Stat(p string) (Info, error) {
	if p == g.path {
		return Info{}, errNotExist
	}
	return g.FS.Stat(p)
}

// A directory is read without times. The listings that show one look it up, and
// leave out what is gone by then.
func TestListingsReportTimes(t *testing.T) {
	bucket, key := "bucket", "parts"
	d, fs := newTest(t)
	upload := startUpload(t, d, key).UploadId
	dir, err := d.uploadDir(bucket, key, upload)
	if err != nil {
		t.Fatal(err)
	}
	node, err := fs.walk(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	fs.root.kids[bucket].mtime, node.mtime = 1000, 2000
	buckets, err := d.ListBuckets(context.Background(), s3response.ListBucketsInput{IsAdmin: true})
	if got := buckets.Buckets.Bucket; err != nil || len(got) != 1 || got[0].CreationDate.Unix() != 1000 {
		t.Errorf("buckets %+v, %v", got, err)
	}
	uploads, err := d.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{Bucket: &bucket})
	if got := uploads.Uploads; err != nil || len(got) != 1 || got[0].Initiated.Unix() != 2000 {
		t.Errorf("uploads %+v, %v", got, err)
	}

	d.fs = goneDirFS{fs, bucket}
	buckets, err = d.ListBuckets(context.Background(), s3response.ListBucketsInput{IsAdmin: true})
	if got := buckets.Buckets.Bucket; err != nil || len(got) != 0 {
		t.Errorf("buckets after the deletion %+v, %v", got, err)
	}
	d.fs = goneDirFS{fs, dir}
	uploads, err = d.ListMultipartUploads(context.Background(), &s3.ListMultipartUploadsInput{Bucket: &bucket})
	if got := uploads.Uploads; err != nil || len(got) != 0 {
		t.Errorf("uploads after the abort %+v, %v", got, err)
	}
}

// openCountFS counts how often each entry of a directory is opened, and how many
// at the same time.
type openCountFS struct {
	FS
	mu        sync.Mutex
	opens     map[string]int
	now, most int
}

func (c *openCountFS) OpenRel(parent Object, name string, flags int) (Object, error) {
	c.mu.Lock()
	c.opens[name]++
	c.now++
	c.most = max(c.most, c.now)
	c.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	c.mu.Lock()
	c.now--
	c.mu.Unlock()
	return c.FS.OpenRel(parent, name, flags)
}

// A listing reads objects at the same time. Unless common prefixes or a
// directory come first, it reads each one once, and none that it does not show.
func TestListingReadsAhead(t *testing.T) {
	d, fs := newTest(t)
	var all []string
	for i := range 100 {
		all = append(all, fmt.Sprintf("many/%02d", i))
	}
	mixed := []string{"mixed/a", "mixed/b", "mixed/c/c", "mixed/c/y", "mixed/d", "mixed/e"}
	cut := []string{"cut/a", "cut/b", "cut/c-1", "cut/c-2", "cut/e"}
	for i, key := range slices.Concat(all, mixed, cut) {
		put(t, d, key, strings.Repeat("x", i), "", nil)
	}
	for _, tt := range []struct {
		prefix, after string
		max           int32
		want          []string
	}{
		{"many/", "", 1000, all},
		{"many/", "many/49", 1000, all[50:]},
		{"many/", "", 70, all[:70]},
		{"many/", "", 5, all[:5]},
		{"many/", "", 1, all[:1]},
		{"many/3", "", 1000, all[30:40]},
		{"many/33", "", 1000, all[33:34]},
		{"mixed/", "", 1000, mixed},
		{"cut/", "", 1000, []string{"cut/a", "cut/b", "cut/e"}},
	} {
		count := &openCountFS{FS: fs, opens: map[string]int{}}
		d.fs = count
		out, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
			Bucket: backend.GetPtrFromString("bucket"), Prefix: &tt.prefix, StartAfter: &tt.after, MaxKeys: &tt.max,
			Delimiter: backend.GetPtrFromString("-"),
		})
		d.fs = fs
		if err != nil || !slices.Equal(objectKeys(out.Contents), tt.want) {
			t.Fatalf("%+v: listed %v, %v", tt, objectKeys(out.Contents), err)
		}
		if count.most > 16 || (count.most > 1) != (len(tt.want) > 1) {
			t.Errorf("prefix %s, max %d: read %d at the same time", tt.prefix, tt.max, count.most)
		}
		for _, obj := range out.Contents {
			head, err := d.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: backend.GetPtrFromString("bucket"), Key: obj.Key})
			if err != nil || *head.ContentLength != *obj.Size || *head.ETag != *obj.ETag {
				t.Errorf("%s is listed with size %d and ETag %s, %v", *obj.Key, *obj.Size, *obj.ETag, err)
			}
			count.opens[path.Base(*obj.Key)]--
		}
		// The directories are looked at, but are no objects.
		for _, dir := range []string{"many", "mixed", "c", "cut"} {
			if count.opens[dir] > 0 {
				count.opens[dir]--
			}
		}
		for name, n := range count.opens {
			if n != 0 {
				t.Errorf("prefix %s, max %d: read %s %d times more than it is listed", tt.prefix, tt.max, name, n)
			}
		}
	}

	// It can lead anywhere, so a link is only followed when it is its turn.
	count := &openCountFS{FS: listedLinkFS{fs, "02", "bucket/many/01"}, opens: map[string]int{}}
	d.fs = count
	out, err := d.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket: backend.GetPtrFromString("bucket"), Prefix: backend.GetPtrFromString("many/0"), MaxKeys: int32ptr(3),
	})
	if err != nil || !slices.Equal(objectKeys(out.Contents), all[:3]) || count.most != 2 {
		t.Errorf("listed %v, %d at the same time, want two and then the link, %v", objectKeys(out.Contents), count.most, err)
	}
}

// afterListFS calls hook once, after the directory with a name in it was read.
type afterListFS struct {
	FS
	name string
	hook func()
}

func (a *afterListFS) ReadDirObj(obj Object) ([]Info, error) {
	ents, err := a.FS.ReadDirObj(obj)
	if hook := a.hook; hook != nil && slices.ContainsFunc(ents, func(e Info) bool { return e.Name == a.name }) {
		a.hook = nil
		hook()
	}
	return ents, err
}

// A listing goes on if a directory is gone and a file has its name.
func TestListingWhenAFileReplacesADirectory(t *testing.T) {
	bucket := "bucket"
	for _, tt := range []struct{ prefix, read string }{{"dir/sub/x", "x"}, {"dir/", "x"}, {"", "x"}, {"", "sub"}, {"", "dir"}} {
		for _, file := range []string{"dir", "dir/sub"} {
			d, fs := newTest(t)
			putBody(t, d, "dir/sub/x", []byte("bytes"))
			putBody(t, d, "other", []byte("bytes"))
			list := &afterListFS{fs, tt.read, func() {
				for _, key := range []string{"dir/sub/x", "dir/sub/", "dir/"} {
					if strings.HasPrefix(key, file+"/") {
						if _, err := d.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key}); err != nil {
							t.Error(err)
						}
					}
				}
				putBody(t, d, file, []byte("a file"))
			}}
			d.fs = list
			objs, err := listed(d, tt.prefix)
			has := func(key string) bool {
				return slices.ContainsFunc(objs, func(obj string) bool { return strings.HasPrefix(obj, key+" ") })
			}
			if err != nil || list.hook != nil || has("dir/sub/x") || has("other") != (tt.prefix == "") {
				t.Errorf("prefix %q, %s is a file once %s was read: listed %q, %v", tt.prefix, file, tt.read, objs, err)
			}
		}
	}
}
