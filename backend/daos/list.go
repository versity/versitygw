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
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3response"
	"golang.org/x/sync/errgroup"
)

func (d *Daos) ListObjects(ctx context.Context, input *s3.ListObjectsInput) (s3response.ListObjectsResult, error) {
	bucket := awsString(input.Bucket)
	prefix := awsString(input.Prefix)
	marker := awsString(input.Marker)
	delim := awsString(input.Delimiter)
	max := maxKeys(input.MaxKeys)
	results, err := d.walk(ctx, bucket, prefix, delim, marker, max, true)
	if err != nil {
		return s3response.ListObjectsResult{}, err
	}
	return s3response.ListObjectsResult{
		CommonPrefixes: results.CommonPrefixes,
		Contents:       results.Objects,
		Delimiter:      backend.GetPtrFromString(delim),
		Marker:         backend.GetPtrFromString(marker),
		NextMarker:     backend.GetPtrFromString(results.NextMarker),
		Prefix:         backend.GetPtrFromString(prefix),
		IsTruncated:    &results.Truncated,
		MaxKeys:        &max,
		Name:           backend.GetPtrFromString(bucket),
	}, nil
}

func (d *Daos) ListObjectsV2(ctx context.Context, input *s3.ListObjectsV2Input) (s3response.ListObjectsV2Result, error) {
	bucket := awsString(input.Bucket)
	prefix := awsString(input.Prefix)
	delim := awsString(input.Delimiter)
	marker := listMarker(input.ContinuationToken, input.StartAfter)
	max := maxKeys(input.MaxKeys)
	fetchOwner := input.FetchOwner != nil && *input.FetchOwner
	results, err := d.walk(ctx, bucket, prefix, delim, marker, max, fetchOwner)
	if err != nil {
		return s3response.ListObjectsV2Result{}, err
	}
	count := int32(len(results.Objects) + len(results.CommonPrefixes))
	return s3response.ListObjectsV2Result{
		CommonPrefixes:        results.CommonPrefixes,
		Contents:              results.Objects,
		IsTruncated:           &results.Truncated,
		MaxKeys:               &max,
		Name:                  backend.GetPtrFromString(bucket),
		KeyCount:              &count,
		Delimiter:             backend.GetPtrFromString(delim),
		ContinuationToken:     backend.GetPtrFromString(marker),
		NextContinuationToken: backend.GetPtrFromString(results.NextMarker),
		Prefix:                backend.GetPtrFromString(prefix),
		StartAfter:            backend.GetPtrFromString(awsString(input.StartAfter)),
	}, nil
}

func (d *Daos) walk(ctx context.Context, bucket, prefix, delim, marker string, max int32, fetchOwner bool) (backend.WalkResults, error) {
	if err := d.bucketExists(bucket); err != nil {
		return backend.WalkResults{}, err
	}
	var owner *types.Owner
	if fetchOwner {
		// DeleteBucket and ChangeBucketOwner wait, so that the bucket still has
		// this owner when its objects are listed.
		gate := d.coord.bucketLock(bucket)
		gate.RLock()
		defer gate.RUnlock()
		raw, err := d.xattr(bucket, attrACL)
		if err != nil && !errors.Is(err, errNotExist) {
			return backend.WalkResults{}, mapFS(err)
		}
		acl, err := auth.ParseACL(raw)
		if err != nil {
			return backend.WalkResults{}, err
		}
		owner = &types.Owner{ID: &acl.Owner}
	}
	getObj := d.fileToObj(bucket, prefix, delim, max, owner)
	results, err := backend.Walk(ctx, bucketFS{dfs: d.fs, coord: d.coord, bucket: bucket}, prefix, delim, marker, max, getObj.get, backend.SkipDirs{Root: []string{tmpDirName}})
	getObj.Release()
	if err != nil {
		return backend.WalkResults{}, err
	}
	return results, nil
}

func (d *Daos) fileToObj(bucket, prefix, delim string, max int32, owner *types.Owner) *objResolver {
	return &objResolver{
		d:      d,
		bucket: bucket,
		prefix: prefix,
		delim:  delim,
		left:   int(max),
		owner:  owner,
	}
}

// objResolver converts walked entries to objects, holding the parent
// directory handle open while the walk visits that directory.
type objResolver struct {
	d          *Daos
	bucket     string
	prefix     string
	delim      string
	left       int // how many objects the page can still take
	owner      *types.Owner
	cachedPath string
	cachedOpen Object
	watch      *watch             // of the cached parent
	read       map[string]summary // of the cached parent, by name
}

type summary struct {
	etag string
	info Info
	err  error
}

// listAhead is how many objects a listing reads before the walk asks for them,
// listWorkers how many of them at the same time.
const (
	listAhead   = 64
	listWorkers = 16
)

// summary returns what a listing shows of an entry. If it was not read yet, the
// files after it are read with it, as far as they are objects of this page. The
// walk can still turn to a directory first, or end the page sooner because of
// common prefixes. Then some of them were read for nothing.
func (r *objResolver) summary(parent Object, dir, name string, entry fs.DirEntry) summary {
	if sum, ok := r.read[name]; ok {
		return sum
	}
	names := []string{name}
	if e, ok := entry.(listEntry); ok && !e.IsDir() {
		for _, next := range e.next {
			rest, match := strings.CutPrefix(dir+next.Name(), r.prefix)
			if len(names) >= min(listAhead, r.left) || !next.Type().IsRegular() || !match || r.delim != "" && strings.Contains(rest, r.delim) {
				break
			}
			names = append(names, next.Name())
		}
	}
	sums := make([]summary, len(names))
	var workers errgroup.Group
	workers.SetLimit(listWorkers)
	for i, name := range names {
		workers.Go(func() error {
			sums[i].etag, sums[i].info, sums[i].err = r.d.relSummary(parent, name)
			return nil
		})
	}
	workers.Wait()
	r.read = make(map[string]summary, len(names))
	for i, name := range names {
		r.read[name] = sums[i]
	}
	return sums[0]
}

func (r *objResolver) parent(objDir string) (Object, error) {
	parentPath := objectPath(r.bucket, objDir)
	if parentPath == r.cachedPath {
		return r.cachedOpen, nil
	}
	r.Release()
	parent, err := r.d.fs.Open(parentPath, openRead)
	if err != nil {
		return nil, err
	}
	r.cachedPath = parentPath
	r.cachedOpen = parent
	r.watch = r.d.coord.watch(r.d.fs.ID(parent))
	return parent, nil
}

// Release drops the held parent handle. The walk calls it once it is done.
func (r *objResolver) Release() {
	if r.cachedOpen != nil {
		r.d.fs.Release(r.cachedOpen)
		r.cachedOpen = nil
		r.cachedPath = ""
		r.read = nil
		r.watch.stop()
	}
}

func (r *objResolver) get(objPath string, entry fs.DirEntry) (s3response.Object, error) {
	d := r.d
	lookup := strings.TrimSuffix(objPath, "/")
	dir, base := path.Split(lookup)
	parent, err := r.parent(path.Clean(dir))
	if err != nil {
		if errors.Is(err, errNotExist) || errors.Is(err, errNotDir) {
			return s3response.Object{}, backend.ErrSkipObj
		}
		return s3response.Object{}, mapFS(err)
	}
	sum := r.summary(parent, dir, base, entry)
	etag, info, rerr := sum.etag, sum.info, sum.err
	if entry.Type()&fs.ModeSymlink != 0 {
		// The object has a name of its own, and an overwrite may have
		// announced that one. See if the link still leads to it. For a
		// moment while it is replaced, it can show without its ETag, or
		// with that of the other version.
		obj, now, err := relLookupStat(d.fs, parent, base, openRead)
		if err == nil {
			d.fs.Release(obj)
		}
		if err != nil || rerr != nil || now.ID != info.ID {
			unlock := d.coord.ns.shareAll()
			etag, info, rerr = d.relSummary(parent, base)
			unlock()
		}
	} else if r.watch.saw(base) {
		unlock := d.coord.ns.share(base)
		etag, info, rerr = d.relSummary(parent, base)
		unlock()
	}
	if rerr != nil {
		if errors.Is(rerr, errNotExist) || errors.Is(rerr, errNotDir) {
			// The entry vanished between enumeration and lookup, or
			// its directory did, and a file has that name by now.
			return s3response.Object{}, backend.ErrSkipObj
		}
		return s3response.Object{}, rerr
	}
	// A link to a directory has a slash at the end if the walker asks for the
	// directory object. The link itself is no object, and neither is a
	// directory without an etag.
	isDir := entry.IsDir() || strings.HasSuffix(objPath, "/")
	if info.IsDir != isDir || isDir && etag == "" {
		return s3response.Object{}, backend.ErrSkipObj
	}
	key := objPath
	size := info.Size
	if isDir {
		size = 0
		if !strings.HasSuffix(key, "/") {
			key += "/"
		}
	}
	mod := time.Unix(info.Mtime, 0).UTC()
	out := s3response.Object{
		ETag:         &etag,
		Key:          &key,
		LastModified: &mod,
		Size:         &size,
		StorageClass: types.ObjectStorageClassStandard,
		Owner:        r.owner,
	}
	r.left--
	return out, nil
}

// relSummary opens one entry relative to its parent and reads the packed
// attributes, taking the stat from the same lookup. A directory without an
// etag is not an object.
func (d *Daos) relSummary(parent Object, name string) (string, Info, error) {
	obj, info, err := relLookupStat(d.fs, parent, name, openRead)
	if err != nil {
		return "", Info{}, mapFS(err)
	}
	defer d.fs.Release(obj)
	m, err := d.loadAttrs(obj)
	if err != nil {
		return "", Info{}, err
	}
	// libdfs reports a nonzero size on a directory (the size of its
	// internal entry struct); an S3 directory object is always empty.
	if info.IsDir {
		info.Size = 0
	}
	return m[attrETag], info, nil
}

func maxKeys(v *int32) int32 {
	if v == nil {
		return 1000
	}
	return *v
}

func listMarker(token, startAfter *string) string {
	marker := awsString(token)
	if after := awsString(startAfter); after > marker {
		return after
	}
	return marker
}
