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
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
	"golang.org/x/sync/errgroup"
)

const (
	tmpDirName      = ".sgwtmp"
	attrETag        = "etag"
	attrContentType = "content-type"
	attrMetadata    = "metadata"
	attrEncoding    = "content-encoding"
	attrLanguage    = "content-language"
	attrDisposition = "content-disposition"
	attrCacheCtl    = "cache-control"
	attrExpires     = "expires"
	attrPacked      = "meta.v1"
	emptyMD5        = "\"d41d8cd98f00b204e9800998ecf8427e\""
)

// Daos keeps buckets and objects in a DFS container.
type Daos struct {
	backend.BackendUnsupported
	fs    FS
	coord *coord
	// For new buckets. Without a value libdfs uses its default.
	oclass    string
	chunkSize int64
}

var _ backend.Backend = &Daos{}

// NewWithFS returns a backend for an open container.
func NewWithFS(fs FS) *Daos {
	c := newCoord()
	c.findLeftovers(fs)
	return &Daos{fs: fs, coord: c}
}

// SetBucketDefaults configures the object class and chunk size applied to
// bucket directories created after this call. Empty values change nothing.
func (d *Daos) SetBucketDefaults(oclass string, chunkSize int64) {
	d.oclass = oclass
	d.chunkSize = chunkSize
}

func (d *Daos) String() string {
	return "DAOS Gateway"
}

func (d *Daos) Shutdown() {
	if d.fs == nil {
		return
	}
	_ = d.fs.Close()
}

func (d *Daos) NormalizeObjectKey(bucket, object string) string {
	fullPath := filepath.Join(bucket, object)
	key, err := filepath.Rel(filepath.Clean(bucket), fullPath)
	if err != nil {
		return filepath.ToSlash(fullPath)
	}
	if key == "." {
		return ""
	}
	return filepath.ToSlash(key)
}

func (d *Daos) GetBucketAcl(_ context.Context, input *s3.GetBucketAclInput) ([]byte, error) {
	raw, err := d.getBucketBytes(awsString(input.Bucket), attrACL)
	if errors.Is(err, errNotExist) {
		return []byte{}, nil
	}
	return raw, err
}

func (d *Daos) GetBucketPolicy(_ context.Context, bucket string) ([]byte, error) {
	raw, err := d.getBucketBytes(bucket, attrPolicy)
	if errors.Is(err, errNotExist) {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchBucketPolicy)
	}
	return raw, err
}

func (d *Daos) GetObjectLockConfiguration(_ context.Context, bucket string) ([]byte, error) {
	if err := d.bucketExists(bucket); err != nil {
		return nil, err
	}
	return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
}

func (d *Daos) PutObject(_ context.Context, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	if backend.HasSSEC(po.SSECustomerAlgorithm, po.SSECustomerKey, po.SSECustomerKeyMD5) {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if po.IfMatch != nil || po.IfNoneMatch != nil ||
		po.ObjectLockMode != "" || po.ObjectLockLegalHoldStatus != "" ||
		(po.ObjectLockRetainUntilDate != nil && !po.ObjectLockRetainUntilDate.IsZero()) {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	bucket := awsString(po.Bucket)
	key := awsString(po.Key)
	if key == "" {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := reservedKey(key); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if err := d.bucketExists(bucket); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if strings.HasSuffix(key, "/") {
		if err := emptyBody(po.Body); err != nil {
			return s3response.PutObjectOutput{}, err
		}
		return d.putDirectory(bucket, key, po)
	}
	return d.putFile(bucket, key, po.Body, po)
}

// emptyBody returns an error if the body has data, which a directory object
// cannot have, or if it cannot be read.
func emptyBody(r io.Reader) error {
	if r == nil {
		return nil
	}
	var probe [1]byte
	for {
		n, err := r.Read(probe[:])
		if n > 0 {
			return s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (d *Daos) GetObject(_ context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	if backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if awsString(input.VersionId) != "" {
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, awsString(input.VersionId))
	}
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	if err := validBucketName(bucket); err != nil {
		return nil, err
	}
	info, obj, lease, unlock, err := d.openLive(bucket, key, openRead)
	if err != nil {
		return nil, err
	}
	defer unlock()
	release := func() {
		lease.release(d.fs)
		d.fs.Release(obj)
	}
	etag, meta, headers, err := d.attrs(obj)
	if err != nil {
		release()
		return nil, err
	}
	mod := time.Unix(info.Mtime, 0).UTC()
	if err := backend.EvaluatePreconditions(etag, mod, backend.PreConditions{
		IfMatch:       input.IfMatch,
		IfNoneMatch:   input.IfNoneMatch,
		IfModSince:    input.IfModifiedSince,
		IfUnmodeSince: input.IfUnmodifiedSince,
	}); err != nil {
		release()
		return nil, err
	}
	start, length, ranged, err := objectRange(input.Range, info.Size)
	if err != nil {
		release()
		return nil, err
	}
	var body io.ReadCloser
	if info.IsDir {
		// The object is released below, after its checksums are read.
		body = io.NopCloser(bytes.NewReader(nil))
	} else {
		body = &dfsBodyReader{fs: d.fs, obj: obj, lease: lease, rem: length, off: start}
	}
	// The stored checksums cover the whole object, so they go only with a
	// response that carries all of it, and only when the client asks.
	var ch s3response.Checksum
	if input.ChecksumMode == types.ChecksumModeEnabled && length == info.Size {
		if ch, err = d.loadChecksums(obj); err != nil {
			if info.IsDir {
				release()
			} else {
				body.Close()
			}
			return nil, err
		}
	}
	if info.IsDir {
		release()
	}
	n64 := length
	out := &s3.GetObjectOutput{
		Body:                    body,
		ContentLength:           &n64,
		ETag:                    &etag,
		ContentType:             backend.GetPtrFromString(headers.ctype),
		ContentEncoding:         backend.GetPtrFromString(headers.encoding),
		ContentLanguage:         backend.GetPtrFromString(headers.language),
		ContentDisposition:      backend.GetPtrFromString(headers.disposition),
		CacheControl:            backend.GetPtrFromString(headers.cache),
		ExpiresString:           backend.GetPtrFromString(headers.expires),
		LastModified:            &mod,
		Metadata:                meta,
		WebsiteRedirectLocation: backend.GetPtrFromString(headers.redirect),
	}
	if ranged {
		cr := fmt.Sprintf("bytes %d-%d/%d", start, start+length-1, info.Size)
		out.ContentRange = &cr
	}
	fillGetChecksum(out, ch)
	return out, nil
}

// dfsBodyReader is the body of a response. Close releases the object and its
// lease. If the object ends early, the error is io.ErrUnexpectedEOF.
type dfsBodyReader struct {
	fs    FS
	obj   Object
	lease *readerLease
	off   int64
	rem   int64
	err   error
}

func (r *dfsBodyReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.rem {
		p = p[:r.rem]
	}
	n, err := r.fs.Read(r.obj, p, r.off)
	if n > 0 {
		r.off += int64(n)
		r.rem -= int64(n)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
		return n, err
	}
	if n == 0 && r.rem > 0 {
		r.err = io.ErrUnexpectedEOF
		return 0, r.err
	}
	if r.rem == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (r *dfsBodyReader) Close() error {
	r.lease.release(r.fs)
	return r.fs.Release(r.obj)
}

const (
	minTransferBuf = 256 * 1024
	maxTransferBuf = 4 * 1024 * 1024
)

// transferSize is how much of an object is read or written at a time: a chunk,
// within limits.
func transferSize(fs FS, obj Object) (int64, error) {
	size, err := fs.ChunkSize(obj)
	if err != nil {
		return 0, mapFS(err)
	}
	return min(max(size, minTransferBuf), maxTransferBuf), nil
}

// WriteTo copies the rest of the body with large reads. Without it the HTTP
// layer would choose their size.
func (r *dfsBodyReader) WriteTo(w io.Writer) (int64, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.rem <= 0 {
		return 0, nil
	}
	size := int64(minTransferBuf)
	if r.rem > size {
		if n, err := transferSize(r.fs, r.obj); err == nil {
			size = n
		}
	}
	buf := getTransferBuf(min(size, r.rem))
	defer putTransferBuf(buf)
	var written int64
	for r.rem > 0 {
		n, err := r.Read(buf)
		if n > 0 {
			m, werr := w.Write(buf[:n])
			written += int64(m)
			if werr != nil {
				r.err = werr
				return written, werr
			}
			if m != n {
				r.err = io.ErrShortWrite
				return written, r.err
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && r.rem == 0 {
				return written, nil
			}
			return written, err
		}
	}
	return written, nil
}

func (d *Daos) HeadObject(_ context.Context, input *s3.HeadObjectInput) (*s3.HeadObjectOutput, error) {
	if awsString(input.VersionId) != "" {
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, awsString(input.VersionId))
	}
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	if err := d.bucketExists(bucket); err != nil {
		return nil, err
	}
	info, obj, lease, unlock, err := d.openLive(bucket, key, openRead)
	if err != nil {
		return nil, err
	}
	defer unlock()
	defer func() {
		lease.release(d.fs)
		d.fs.Release(obj)
	}()
	etag, meta, headers, err := d.attrs(obj)
	if err != nil {
		return nil, err
	}
	mod := time.Unix(info.Mtime, 0).UTC()
	if err := backend.EvaluatePreconditions(etag, mod, backend.PreConditions{
		IfMatch:       input.IfMatch,
		IfNoneMatch:   input.IfNoneMatch,
		IfModSince:    input.IfModifiedSince,
		IfUnmodeSince: input.IfUnmodifiedSince,
	}); err != nil {
		return nil, err
	}
	out := &s3.HeadObjectOutput{
		ContentLength:           &info.Size,
		ETag:                    &etag,
		ContentType:             backend.GetPtrFromString(headers.ctype),
		ContentEncoding:         backend.GetPtrFromString(headers.encoding),
		ContentLanguage:         backend.GetPtrFromString(headers.language),
		ContentDisposition:      backend.GetPtrFromString(headers.disposition),
		CacheControl:            backend.GetPtrFromString(headers.cache),
		ExpiresString:           backend.GetPtrFromString(headers.expires),
		LastModified:            &mod,
		Metadata:                meta,
		WebsiteRedirectLocation: backend.GetPtrFromString(headers.redirect),
	}
	if input.ChecksumMode == types.ChecksumModeEnabled {
		ch, err := d.loadChecksums(obj)
		if err != nil {
			return nil, err
		}
		fillHeadChecksum(out, ch)
	}
	return out, nil
}

// checkDestPreconditions evaluates the destination conditions of a copy
// against the object currently at the destination key, if any.
func (d *Daos) checkDestPreconditions(bucket, key string, ifMatch, ifNoneMatch *string) error {
	if ifMatch == nil && ifNoneMatch == nil {
		return nil
	}
	_, err := d.fs.Stat(objectPath(bucket, key))
	if errors.Is(err, errNotExist) {
		return backend.EvaluateObjectPutPreconditions("", ifMatch, ifNoneMatch, false)
	}
	if err != nil {
		return mapKeyErr(err)
	}
	obj, err := d.fs.Open(objectPath(bucket, key), openRead)
	if err != nil {
		return mapKeyErr(err)
	}
	defer d.fs.Release(obj)
	etag, _, _, err := d.attrs(obj)
	if err != nil {
		return err
	}
	return backend.EvaluateObjectPutPreconditions(etag, ifMatch, ifNoneMatch, true)
}

func (d *Daos) DeleteObject(_ context.Context, input *s3.DeleteObjectInput) (*s3.DeleteObjectOutput, error) {
	if err := d.bucketExists(awsString(input.Bucket)); err != nil {
		return nil, err
	}
	if err := d.deleteObject(input); err != nil {
		return nil, err
	}
	return &s3.DeleteObjectOutput{}, nil
}

// deleteObject is DeleteObject in a bucket that was there. If it is gone since,
// so is the object.
func (d *Daos) deleteObject(input *s3.DeleteObjectInput) error {
	if input.IfMatch != nil || input.IfMatchLastModifiedTime != nil || input.IfMatchSize != nil {
		return s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if awsString(input.VersionId) != "" {
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, awsString(input.VersionId))
	}
	bucket, key := awsString(input.Bucket), awsString(input.Key)
	if key == "" {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if strings.HasSuffix(key, "/") {
		return d.deleteDirectory(bucket, key)
	}
	return d.deleteFile(bucket, key)
}

// deleteDirectory removes a directory if it is empty. The locks keep it from
// one that only looks empty, because the object in it is being replaced.
func (d *Daos) deleteDirectory(bucket, key string) error {
	p := objectPath(bucket, key)
	unlock, info, err := d.lockDest(key, false, func() (Info, error) { return kind(d.fs, clean(p)) })
	defer unlock()
	if err == nil && info.IsDir {
		lock := d.coord.dirLock(info.ID)
		lock.Lock()
		defer lock.Unlock()
	}
	// With the slash at the end of the path, Stat does not find a file.
	// Remove would. If somebody puts one there through dfuse right now, it
	// is lost, as it is with an rmdir through dfuse. libdfs has no call that
	// only removes a directory.
	if err == nil {
		_, err = d.fs.Stat(p)
	}
	if err == nil {
		err = d.fs.Remove(p, false)
	}
	if err != nil && !errors.Is(err, errNotExist) {
		return mapKeyErr(err)
	}
	return nil
}

// deleteWorkers is how many keys of one DeleteObjects request are deleted at
// the same time.
const deleteWorkers = 16

func (d *Daos) DeleteObjects(_ context.Context, input *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
	if err := d.bucketExists(awsString(input.Bucket)); err != nil {
		return s3response.DeleteResult{}, err
	}
	objects := input.Delete.Objects
	paths := make([]string, len(objects))
	for i, obj := range objects {
		paths[i] = clean(awsString(obj.Key)) + "/"
	}
	errs := make([]error, len(objects))
	for start, end := 0, 0; start < len(objects); start = end {
		// A key waits for the ones before it if one of them is in a
		// directory of the other.
		for end = start + 1; end < len(objects); end++ {
			if slices.ContainsFunc(paths[start:end], func(p string) bool {
				return strings.HasPrefix(p, paths[end]) || strings.HasPrefix(paths[end], p)
			}) {
				break
			}
		}
		var workers errgroup.Group
		workers.SetLimit(deleteWorkers)
		for i, obj := range objects[start:end] {
			workers.Go(func() error {
				errs[start+i] = d.deleteObject(&s3.DeleteObjectInput{
					Bucket:                  input.Bucket,
					Key:                     obj.Key,
					VersionId:               obj.VersionId,
					IfMatch:                 obj.ETag,
					IfMatchLastModifiedTime: obj.LastModifiedTime,
					IfMatchSize:             obj.Size,
				})
				return nil
			})
		}
		_ = workers.Wait()
	}

	var result s3response.DeleteResult
	for i, obj := range objects {
		if errs[i] != nil {
			result.Error = append(result.Error, s3err.ObjectDeleteError(obj.Key, obj.VersionId, errs[i]))
			continue
		}
		result.Deleted = append(result.Deleted, types.DeletedObject{Key: obj.Key, VersionId: obj.VersionId})
	}
	return result, nil
}

// putFile writes an object that is a file.
func (d *Daos) putFile(bucket, key string, body io.Reader, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	return d.putFileConds(bucket, key, body, po, nil, nil)
}

// putFileConds is putFile with the conditions of a copy on the object that it
// replaces. It writes the data to a temporary file first, see publish.
func (d *Daos) putFileConds(bucket, key string, body io.Reader, po s3response.PutObjectInput, ifMatch, ifNoneMatch *string) (s3response.PutObjectOutput, error) {
	opID := newOpID()
	tmp := objectPath(bucket, tmpDirName+"/put-"+opID)
	if err := d.mkdirParents(tmp); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	obj, err := d.fs.Open(tmp, openWrite|openCreate|openExcl)
	if err != nil {
		return s3response.PutObjectOutput{}, d.inBucket(bucket, err)
	}
	moved := false
	defer func() {
		d.fs.Release(obj)
		if !moved {
			d.fs.Remove(tmp, false)
		}
	}()
	sink, err := newChecksumSink(po)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if body == nil {
		body = bytes.NewReader(nil)
	}
	etag, err := d.writeBody(obj, io.TeeReader(body, sink), nil)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if err := d.storeAttrs(obj, etag, po, false); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if err := d.storeTagHeaderFresh(obj, po.Tagging, true); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	out := s3response.PutObjectOutput{ETag: etag}
	if ch, ok, err := sink.checksum(po); err != nil {
		return s3response.PutObjectOutput{}, err
	} else if ok {
		if err := d.storeChecksums(obj, ch); err != nil {
			return s3response.PutObjectOutput{}, err
		}
		fillPutChecksum(&out, ch)
	}
	if err := d.publish(bucket, key, tmp, ifMatch, ifNoneMatch, recKindPut, opID); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	moved = true
	return out, nil
}

func (d *Daos) putDirectory(bucket, key string, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	sink, err := newChecksumSink(po)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	ch, ok, err := sink.checksum(po)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	defer d.coord.ns.lock(key, false)()
	p := objectPath(bucket, key)
	if err := d.mkdirParents(p); err != nil {
		return s3response.PutObjectOutput{}, mapKeyErr(err)
	}
	if err := d.fs.Mkdir(p); err != nil && !errors.Is(err, errExist) {
		return s3response.PutObjectOutput{}, mapKeyErr(err)
	}
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return s3response.PutObjectOutput{}, mapKeyErr(err)
	}
	defer d.fs.Release(obj)
	if err := d.storeAttrs(obj, emptyMD5, po, true); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if err := d.storeTagHeader(obj, po.Tagging); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	out := s3response.PutObjectOutput{ETag: emptyMD5}
	if ok {
		if err := d.storeChecksums(obj, ch); err != nil {
			return s3response.PutObjectOutput{}, err
		}
		fillPutChecksum(&out, ch)
	}
	return out, nil
}

func (d *Daos) storeAttrs(obj Object, etag string, po s3response.PutObjectInput, dir bool) error {
	packed := attrMap{attrETag: etag}
	if dir {
		packed[attrContentType] = backend.DirContentType
	} else if awsString(po.ContentType) != "" {
		packed[attrContentType] = awsString(po.ContentType)
	}
	for _, pair := range []struct{ name, val string }{
		{attrEncoding, awsString(po.ContentEncoding)},
		{attrLanguage, awsString(po.ContentLanguage)},
		{attrDisposition, awsString(po.ContentDisposition)},
		{attrCacheCtl, awsString(po.CacheControl)},
		{attrExpires, awsString(po.Expires)},
		{attrRedirect, awsString(po.WebsiteRedirectLocation)},
	} {
		if dir || pair.val != "" {
			packed[pair.name] = pair.val
		}
	}
	if dir || len(po.Metadata) > 0 {
		meta := po.Metadata
		if meta == nil {
			meta = map[string]string{}
		}
		raw, err := json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("marshal metadata: %w", err)
		}
		packed[attrMetadata] = string(raw)
	}
	raw, err := marshalAttrs(packed)
	if err != nil {
		return err
	}
	return mapFS(d.fs.SetXattr(obj, attrPacked, raw))
}

// attrMap has the attributes of an object by name. They are stored in one xattr.
type attrMap map[string]string

func marshalAttrs(m attrMap) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte(1)
	if len(m) > 255 {
		return nil, fmt.Errorf("too many attributes")
	}
	buf.WriteByte(byte(len(m)))
	for _, name := range slices.Sorted(maps.Keys(m)) {
		val := m[name]
		if len(name) > 0xFFFF || len(val) > 0xFFFFFFFF {
			return nil, fmt.Errorf("attribute too large")
		}
		var hdr [6]byte
		binary.BigEndian.PutUint16(hdr[:2], uint16(len(name)))
		binary.BigEndian.PutUint32(hdr[2:], uint32(len(val)))
		buf.Write(hdr[:])
		buf.WriteString(name)
		buf.WriteString(val)
	}
	return buf.Bytes(), nil
}

func unmarshalAttrs(raw []byte) (attrMap, error) {
	m := attrMap{}
	if len(raw) < 2 {
		return nil, fmt.Errorf("short packed attributes")
	}
	if raw[0] != 1 {
		return nil, fmt.Errorf("unknown packed attributes version %d", raw[0])
	}
	count := int(raw[1])
	pos := 2
	for i := 0; i < count; i++ {
		if pos+6 > len(raw) {
			return nil, fmt.Errorf("truncated packed attributes")
		}
		nameLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		valLen := int(binary.BigEndian.Uint32(raw[pos+2 : pos+6]))
		pos += 6
		if pos+nameLen+valLen > len(raw) {
			return nil, fmt.Errorf("truncated packed attributes")
		}
		m[string(raw[pos:pos+nameLen])] = string(raw[pos+nameLen : pos+nameLen+valLen])
		pos += nameLen + valLen
	}
	return m, nil
}

type objHeaders struct {
	ctype, encoding, language, disposition, cache, expires, redirect string
}

// putInput returns the attributes of an object as the input of a PUT.
func (h objHeaders) putInput(meta map[string]string) s3response.PutObjectInput {
	return s3response.PutObjectInput{
		ContentType:             backend.GetPtrFromString(h.ctype),
		ContentEncoding:         backend.GetPtrFromString(h.encoding),
		ContentLanguage:         backend.GetPtrFromString(h.language),
		ContentDisposition:      backend.GetPtrFromString(h.disposition),
		CacheControl:            backend.GetPtrFromString(h.cache),
		Expires:                 backend.GetPtrFromString(h.expires),
		WebsiteRedirectLocation: backend.GetPtrFromString(h.redirect),
		Metadata:                meta,
	}
}

func (d *Daos) attrs(obj Object) (string, map[string]string, objHeaders, error) {
	var headers objHeaders
	m, err := d.loadAttrs(obj)
	if err != nil {
		return "", nil, headers, err
	}
	var meta map[string]string
	if raw, ok := m[attrMetadata]; ok && len(raw) > 0 {
		if err := json.Unmarshal([]byte(raw), &meta); err != nil {
			return "", nil, headers, fmt.Errorf("parse metadata: %w", err)
		}
	}
	headers.ctype = m[attrContentType]
	headers.encoding = m[attrEncoding]
	headers.language = m[attrLanguage]
	headers.disposition = m[attrDisposition]
	headers.cache = m[attrCacheCtl]
	headers.expires = m[attrExpires]
	headers.redirect = m[attrRedirect]
	return m[attrETag], meta, headers, nil
}

// loadAttrs reads the attributes of an object. An early version of the backend
// kept them in separate xattrs.
func (d *Daos) loadAttrs(obj Object) (attrMap, error) {
	raw, err := d.fs.GetXattr(obj, attrPacked)
	if err == nil {
		return unmarshalAttrs(raw)
	}
	if !errors.Is(err, errNotExist) {
		return nil, mapFS(err)
	}
	m := attrMap{}
	for _, name := range attrNames {
		b, gerr := d.fs.GetXattr(obj, name)
		if gerr != nil && !errors.Is(gerr, errNotExist) {
			return nil, mapFS(gerr)
		}
		if len(b) > 0 {
			m[name] = string(b)
		}
	}
	return m, nil
}

var attrNames = []string{
	attrETag,
	attrContentType,
	attrEncoding,
	attrLanguage,
	attrDisposition,
	attrCacheCtl,
	attrExpires,
	attrRedirect,
	attrMetadata,
}

// openLive opens the object of a key and counts a reader of it. The caller
// releases the lease and the object once the data is read.
//
// The gateway does not replace or remove the object until unlock is called.
// What a request looks up by name has to come before: libdfs finds the
// attributes of an open object by its name, and not by the handle.
func (d *Daos) openLive(bucket, key string, flags int) (info Info, obj Object, lease *readerLease, unlock func(), err error) {
	// The gateway keeps its own files there. Further down in the bucket the
	// name is like any other.
	if dir, _, _ := strings.Cut(clean(key), "/"); strings.EqualFold(dir, tmpDirName) {
		return Info{}, nil, nil, nil, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}
	p := objectPath(bucket, key)
	unlock = d.coord.ns.share(key)
	info, obj, lease, err = d.openLease(p, flags|openNoFollow)
	if err == nil && info.IsLink {
		// The object it leads to has a name of its own.
		d.fs.Release(obj)
		unlock()
		unlock = d.coord.ns.shareAll()
		info, obj, lease, err = d.openLease(p, flags)
	}
	if err != nil {
		unlock()
		return Info{}, nil, nil, nil, d.mapOpenErr(err, bucket)
	}
	wantDir := strings.HasSuffix(key, "/")
	if wantDir != info.IsDir {
		unlock()
		lease.release(d.fs)
		d.fs.Release(obj)
		return Info{}, nil, nil, nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	// libdfs reports a nonzero size on a directory (the size of its
	// internal entry struct); an S3 directory object is always empty.
	if info.IsDir {
		info.Size = 0
	}
	return info, obj, lease, unlock, nil
}

// openLease opens p and counts a reader if it is an object.
func (d *Daos) openLease(p string, flags int) (Info, Object, *readerLease, error) {
	obj, info, err := lookupStat(d.fs, p, flags)
	if err != nil || info.IsDir || info.IsLink {
		return info, obj, nil, err
	}
	return info, obj, d.coord.acquire(info.ID), nil
}

// mapOpenErr maps an error in opening an object. The key can be missing because
// its bucket is.
func (d *Daos) mapOpenErr(err error, bucket string) error {
	if !errors.Is(err, errNotExist) && !errors.Is(err, errNotDir) {
		return mapKeyErr(err)
	}
	if berr := validBucketName(bucket); berr != nil {
		return berr
	}
	binfo, serr := d.fs.Stat(bucket)
	if serr != nil || !binfo.IsDir {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	return mapKeyErr(err)
}

func (d *Daos) bucketExists(bucket string) error {
	if err := validBucketName(bucket); err != nil {
		return err
	}
	info, err := kind(d.fs, bucket)
	if errors.Is(err, errNotExist) || (err == nil && !info.IsDir) {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if err != nil {
		return mapFS(err)
	}
	return nil
}

// fsLookupStat is an FS that returns the stat of an object from the lookup that
// opens it.
type fsLookupStat interface {
	OpenStat(path string, flags int) (Object, Info, error)
	OpenRelStat(parent Object, name string, flags int) (Object, Info, error)
}

// lookupStat opens path and returns its stat.
func lookupStat(fs FS, path string, flags int) (Object, Info, error) {
	if ls, ok := fs.(fsLookupStat); ok {
		return ls.OpenStat(path, flags)
	}
	obj, err := fs.Open(path, flags)
	if err != nil {
		return nil, Info{}, err
	}
	info, serr := fs.StatObj(obj)
	if serr != nil {
		fs.Release(obj)
		return nil, Info{}, serr
	}
	return obj, info, nil
}

// fsKind is an FS that looks an object up without its size and times, which take
// DFS more round trips.
type fsKind interface {
	Kind(path string) (Info, error)
}

// kind returns the type and the identity of what is at path, also if it is a
// link.
func kind(fs FS, path string) (Info, error) {
	if k, ok := fs.(fsKind); ok {
		return k.Kind(path)
	}
	obj, info, err := lookupStat(fs, path, openRead|openNoFollow)
	if err != nil {
		return Info{}, err
	}
	fs.Release(obj)
	return info, nil
}

// relLookupStat is lookupStat for a name in an open directory.
func relLookupStat(fs FS, parent Object, name string, flags int) (Object, Info, error) {
	if ls, ok := fs.(fsLookupStat); ok {
		return ls.OpenRelStat(parent, name, flags)
	}
	obj, err := fs.OpenRel(parent, name, flags)
	if err != nil {
		return nil, Info{}, err
	}
	info, serr := fs.StatObj(obj)
	if serr != nil {
		fs.Release(obj)
		return nil, Info{}, serr
	}
	return obj, info, nil
}

func (d *Daos) mkdirParents(p string) error {
	_, err := d.makeParents(p)
	return err
}

// makeParents returns what identifies the directory of p.
func (d *Daos) makeParents(p string) (any, error) {
	dir := pathDir(p)
	if dir == "" || dir == "." {
		return nil, nil
	}
	var open []Object
	defer func() {
		for _, obj := range open {
			d.fs.Release(obj)
		}
	}()
	// dfs_mkdir fails in a directory that is open for reading only.
	cur, err := d.fs.Open("", openWrite)
	if err != nil {
		return nil, mapFS(err)
	}
	open = append(open, cur)
	// DFS refuses a name that is too long, but only once its directory is
	// there. Do not make one for it.
	long, tooLong := firstLongComponent(p)
	for i, part := range strings.Split(clean(dir), "/") {
		if part == "" {
			continue
		}
		next, isDir, oerr := openRelDir(d.fs, cur, part, openWrite)
		if errors.Is(oerr, errNotExist) && i == 0 {
			// Only CreateBucket makes a bucket. This one was deleted
			// since the request looked for it.
			return nil, s3err.GetBucketErr(s3err.ErrNoSuchBucket, part)
		}
		if errors.Is(oerr, errNotExist) {
			if tooLong {
				return nil, long
			}
			if mkerr := d.fs.MkdirRel(cur, part); mkerr != nil && !errors.Is(mkerr, errExist) {
				return nil, mapFS(mkerr)
			}
			next, isDir, oerr = openRelDir(d.fs, cur, part, openWrite)
		}
		if oerr != nil {
			return nil, mapFS(oerr)
		}
		open = append(open, next)
		if !isDir {
			return nil, errNotDir
		}
		cur = next
	}
	if tooLong {
		return nil, long
	}
	return d.fs.ID(cur), nil
}

// fsOpenRelDir is an FS that opens a name in a directory and tells whether that
// is a directory, too, in one call to DFS.
type fsOpenRelDir interface {
	OpenRelDir(parent Object, name string, flags int) (Object, bool, error)
}

// openRelDir opens name in parent and reports whether it is a directory.
func openRelDir(fs FS, parent Object, name string, flags int) (Object, bool, error) {
	if sd, ok := fs.(fsOpenRelDir); ok {
		return sd.OpenRelDir(parent, name, flags)
	}
	obj, err := fs.OpenRel(parent, name, flags)
	if err != nil {
		return nil, false, err
	}
	info, serr := fs.StatObj(obj)
	if serr != nil {
		fs.Release(obj)
		return nil, false, serr
	}
	return obj, info.IsDir, nil
}

// inBucket maps the error of a call in a directory that mkdirParents has just
// made. If that is gone, the bucket may have been deleted.
func (d *Daos) inBucket(bucket string, err error) error {
	if errors.Is(err, errNotExist) {
		if gone := d.bucketExists(bucket); gone != nil {
			return gone
		}
	}
	return mapFS(err)
}

func mapKeyErr(err error) error {
	if _, ok := err.(s3err.S3Error); ok {
		return err
	}
	if errors.Is(err, errNotExist) {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, errNotEmpty) {
		return s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)
	}
	var long componentTooLong
	if errors.As(err, &long) {
		return s3err.GetKeyTooLongErr(long.size, long.max)
	}
	if errors.Is(err, errFileOverDir) {
		return s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}
	if errors.Is(err, errNotDir) {
		return s3err.GetAPIError(s3err.ErrObjectParentIsFile)
	}
	return mapFS(err)
}

func mapFS(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("dfs: %w", err)
}

// sectionReaderAt reads an open object for an io.SectionReader.
type sectionReaderAt struct {
	fs  FS
	obj Object
}

func (s *sectionReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return readFull(s.fs, s.obj, p, off)
}

func readFull(fs FS, obj Object, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := fs.Read(obj, buf[total:], off+int64(total))
		if n > 0 {
			total += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) && total == len(buf) {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, io.ErrUnexpectedEOF
		}
	}
	return total, nil
}

func writeFull(fs FS, obj Object, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := fs.Write(obj, buf[total:], off+int64(total))
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func objectPath(bucket, key string) string {
	return bucket + "/" + strings.TrimPrefix(key, "/")
}

func reservedKey(key string) error {
	for _, part := range strings.Split(clean(key), "/") {
		// Case variants must be rejected too: the shared walker skips
		// the temporary root directory case-insensitively, so an
		// accepted variant would land in a directory listings hide.
		if strings.EqualFold(part, tmpDirName) {
			return s3err.GetAPIError(s3err.ErrInvalidRequest)
		}
	}
	return nil
}

func pathDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		return ""
	}
	return p[:i]
}

func awsString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func objectRange(spec *string, size int64) (int64, int64, bool, error) {
	if spec == nil || *spec == "" {
		return 0, size, false, nil
	}
	if size == 0 {
		return 0, 0, false, s3err.GetAPIError(s3err.ErrInvalidRange)
	}
	raw := strings.TrimPrefix(*spec, "bytes=")
	startText, endText, ok := strings.Cut(raw, "-")
	if !ok {
		return 0, 0, false, s3err.GetAPIError(s3err.ErrInvalidRange)
	}
	var start, end int64
	if startText == "" {
		n, err := parseInt(endText)
		if err != nil || n <= 0 {
			return 0, 0, false, s3err.GetAPIError(s3err.ErrInvalidRange)
		}
		if n > size {
			n = size
		}
		return size - n, n, true, nil
	}
	var err error
	start, err = parseInt(startText)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false, s3err.GetAPIError(s3err.ErrInvalidRange)
	}
	end = size - 1
	if endText != "" {
		end, err = parseInt(endText)
		if err != nil || end < start {
			return 0, 0, false, s3err.GetAPIError(s3err.ErrInvalidRange)
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end - start + 1, true, nil
}

func parseInt(s string) (int64, error) {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad int")
		}
		n = n*10 + int64(c-'0')
	}
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	return n, nil
}
