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
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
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
	emptyMD5        = "\"d41d8cd98f00b204e9800998ecf8427e\""
)

// Daos keeps buckets and objects in a DFS container.
type Daos struct {
	backend.BackendUnsupported
	fs FS
}

var _ backend.Backend = &Daos{}

// NewWithFS returns a backend for an open container.
func NewWithFS(fs FS) *Daos {
	return &Daos{fs: fs}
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
	body, err := readBody(po.Body)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if strings.HasSuffix(key, "/") {
		if len(body) != 0 {
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
		}
		return d.putDirectory(bucket, key, po)
	}
	return d.putFile(bucket, key, body, po)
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
	if err := d.bucketExists(bucket); err != nil {
		return nil, err
	}
	info, obj, err := d.openLive(bucket, key, openRead)
	if err != nil {
		return nil, err
	}
	defer d.fs.Release(obj)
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
	start, length, ranged, err := objectRange(input.Range, info.Size)
	if err != nil {
		return nil, err
	}
	buf := []byte{}
	if !info.IsDir && length > 0 {
		buf = make([]byte, length)
		n, err := readFull(d.fs, obj, buf, start)
		if err != nil {
			return nil, err
		}
		buf = buf[:n]
	}
	n64 := int64(len(buf))
	out := &s3.GetObjectOutput{
		Body:                    io.NopCloser(bytes.NewReader(buf)),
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
		cr := fmt.Sprintf("bytes %d-%d/%d", start, start+int64(len(buf))-1, info.Size)
		out.ContentRange = &cr
	}
	if ch, err := d.loadChecksums(obj); err != nil {
		return nil, err
	} else {
		fillGetChecksum(out, ch)
	}
	return out, nil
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
	info, obj, err := d.openLive(bucket, key, openRead)
	if err != nil {
		return nil, err
	}
	defer d.fs.Release(obj)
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
	if ch, err := d.loadChecksums(obj); err != nil {
		return nil, err
	} else {
		fillHeadChecksum(out, ch)
	}
	return out, nil
}

func (d *Daos) DeleteObject(_ context.Context, input *s3.DeleteObjectInput) (*s3.DeleteObjectOutput, error) {
	if input.IfMatch != nil || input.IfMatchLastModifiedTime != nil || input.IfMatchSize != nil {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if awsString(input.VersionId) != "" {
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, awsString(input.VersionId))
	}
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	if key == "" {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := d.bucketExists(bucket); err != nil {
		return nil, err
	}
	info, err := d.fs.Stat(objectPath(bucket, key))
	if errors.Is(err, errNotExist) {
		return &s3.DeleteObjectOutput{}, nil
	}
	if err != nil {
		return nil, d.mapKeyErr(err, key)
	}
	if strings.HasSuffix(key, "/") != info.IsDir {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := d.fs.Remove(objectPath(bucket, key), false); err != nil {
		if errors.Is(err, errNotExist) {
			return &s3.DeleteObjectOutput{}, nil
		}
		return nil, d.mapKeyErr(err, key)
	}
	d.pruneEmptyParents(bucket, key)
	return &s3.DeleteObjectOutput{}, nil
}

func (d *Daos) DeleteObjects(ctx context.Context, input *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
	if err := d.bucketExists(awsString(input.Bucket)); err != nil {
		return s3response.DeleteResult{}, err
	}
	var result s3response.DeleteResult
	for _, obj := range input.Delete.Objects {
		_, err := d.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:                  input.Bucket,
			Key:                     obj.Key,
			VersionId:               obj.VersionId,
			IfMatch:                 obj.ETag,
			IfMatchLastModifiedTime: obj.LastModifiedTime,
			IfMatchSize:             obj.Size,
		})
		if err != nil {
			result.Error = append(result.Error, s3err.ObjectDeleteError(obj.Key, obj.VersionId, err))
			continue
		}
		result.Deleted = append(result.Deleted, types.DeletedObject{Key: obj.Key, VersionId: obj.VersionId})
	}
	return result, nil
}

func (d *Daos) putFile(bucket, key string, body []byte, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	sum := md5.Sum(body)
	etag := "\"" + hex.EncodeToString(sum[:]) + "\""
	tmp := objectPath(bucket, tmpDirName+"/put-"+uuid.NewString())
	if err := d.mkdirParents(tmp); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	obj, err := d.fs.Open(tmp, openWrite|openCreate|openExcl)
	if err != nil {
		return s3response.PutObjectOutput{}, mapFS(err)
	}
	moved := false
	defer func() {
		d.fs.Release(obj)
		if !moved {
			d.fs.Remove(tmp, false)
		}
	}()
	if len(body) > 0 {
		if _, err := writeFull(d.fs, obj, body, 0); err != nil {
			return s3response.PutObjectOutput{}, mapFS(err)
		}
	}
	if err := d.storeAttrs(obj, etag, po, false); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	if err := d.storeTagHeader(obj, po.Tagging); err != nil {
		return s3response.PutObjectOutput{}, err
	}
	out := s3response.PutObjectOutput{ETag: etag}
	if ch, ok, err := checksumForPut(po, body); err != nil {
		return s3response.PutObjectOutput{}, err
	} else if ok {
		if err := d.storeChecksums(obj, ch); err != nil {
			return s3response.PutObjectOutput{}, err
		}
		fillPutChecksum(&out, ch)
	}
	dst := objectPath(bucket, key)
	if err := d.mkdirParents(dst); err != nil {
		return s3response.PutObjectOutput{}, d.mapKeyErr(err, key)
	}
	if err := d.fs.Move(tmp, dst); err != nil {
		return s3response.PutObjectOutput{}, d.mapKeyErr(err, key)
	}
	moved = true
	return out, nil
}

func (d *Daos) putDirectory(bucket, key string, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	ch, ok, err := checksumForPut(po, nil)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	p := objectPath(bucket, key)
	if err := d.mkdirParents(p); err != nil {
		return s3response.PutObjectOutput{}, d.mapKeyErr(err, key)
	}
	if err := d.fs.Mkdir(p); err != nil && !errors.Is(err, errExist) {
		return s3response.PutObjectOutput{}, d.mapKeyErr(err, key)
	}
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return s3response.PutObjectOutput{}, d.mapKeyErr(err, key)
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
	pairs := [][2]string{{attrETag, etag}}
	if dir {
		pairs = append(pairs, [2]string{attrContentType, backend.DirContentType})
	} else if awsString(po.ContentType) != "" {
		pairs = append(pairs, [2]string{attrContentType, awsString(po.ContentType)})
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
			pairs = append(pairs, [2]string{pair.name, pair.val})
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
		if err := d.fs.SetXattr(obj, attrMetadata, raw); err != nil {
			return mapFS(err)
		}
	}
	for _, pair := range pairs {
		if err := d.fs.SetXattr(obj, pair[0], []byte(pair[1])); err != nil {
			return mapFS(err)
		}
	}
	return nil
}

type objHeaders struct {
	ctype, encoding, language, disposition, cache, expires, redirect string
}

func (d *Daos) attrs(obj Object) (string, map[string]string, objHeaders, error) {
	var headers objHeaders
	etagb, err := d.fs.GetXattr(obj, attrETag)
	if err != nil && !errors.Is(err, errNotExist) {
		return "", nil, headers, mapFS(err)
	}
	headers.ctype, err = d.attrString(obj, attrContentType)
	if err != nil {
		return "", nil, headers, err
	}
	headers.encoding, err = d.attrString(obj, attrEncoding)
	if err != nil {
		return "", nil, headers, err
	}
	headers.language, err = d.attrString(obj, attrLanguage)
	if err != nil {
		return "", nil, headers, err
	}
	headers.disposition, err = d.attrString(obj, attrDisposition)
	if err != nil {
		return "", nil, headers, err
	}
	headers.cache, err = d.attrString(obj, attrCacheCtl)
	if err != nil {
		return "", nil, headers, err
	}
	headers.expires, err = d.attrString(obj, attrExpires)
	if err != nil {
		return "", nil, headers, err
	}
	headers.redirect, err = d.attrString(obj, attrRedirect)
	if err != nil {
		return "", nil, headers, err
	}
	var meta map[string]string
	raw, err := d.fs.GetXattr(obj, attrMetadata)
	if err != nil && !errors.Is(err, errNotExist) {
		return "", nil, headers, mapFS(err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return "", nil, headers, fmt.Errorf("parse metadata: %w", err)
		}
	}
	return string(etagb), meta, headers, nil
}

func (d *Daos) attrString(obj Object, name string) (string, error) {
	b, err := d.fs.GetXattr(obj, name)
	if errors.Is(err, errNotExist) {
		return "", nil
	}
	if err != nil {
		return "", mapFS(err)
	}
	return string(b), nil
}

func (d *Daos) openLive(bucket, key string, flags int) (Info, Object, error) {
	p := objectPath(bucket, key)
	obj, err := d.fs.Open(p, flags)
	if err != nil {
		return Info{}, nil, d.mapKeyErr(err, key)
	}
	info, err := d.fs.StatObj(obj)
	if err != nil {
		d.fs.Release(obj)
		return Info{}, nil, mapFS(err)
	}
	wantDir := strings.HasSuffix(key, "/")
	if wantDir != info.IsDir {
		d.fs.Release(obj)
		return Info{}, nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	return info, obj, nil
}

func (d *Daos) bucketExists(bucket string) error {
	if err := validBucketName(bucket); err != nil {
		return err
	}
	info, err := d.fs.Stat(bucket)
	if errors.Is(err, errNotExist) || (err == nil && !info.IsDir) {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if err != nil {
		return mapFS(err)
	}
	return nil
}

func (d *Daos) mkdirParents(p string) error {
	dir := pathDir(p)
	if dir == "" || dir == "." {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(dir, "/") {
		if part == "" {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		err := d.fs.Mkdir(cur)
		if err == nil || errors.Is(err, errExist) {
			continue
		}
		return mapFS(err)
	}
	return nil
}

func (d *Daos) mapKeyErr(err error, key string) error {
	if errors.Is(err, errNotExist) {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, errNotEmpty) {
		return s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)
	}
	if errors.Is(err, errNameLong) {
		return s3err.GetKeyTooLongErr(int64(len(key)), 1024)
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
		if part == tmpDirName {
			return s3err.GetAPIError(s3err.ErrInvalidRequest)
		}
	}
	return nil
}

func (d *Daos) pruneEmptyParents(bucket, key string) {
	parent := pathDir(strings.Trim(clean(key), "/"))
	for parent != "" && parent != "." {
		p := objectPath(bucket, parent)
		info, err := d.fs.Stat(p)
		if err != nil || !info.IsDir {
			return
		}
		obj, err := d.fs.Open(p, openRead)
		if err != nil {
			return
		}
		etag, err := d.fs.GetXattr(obj, attrETag)
		_ = d.fs.Release(obj)
		if err == nil && len(etag) > 0 {
			return
		}
		if err != nil && !errors.Is(err, errNotExist) {
			return
		}
		ents, err := d.fs.ReadDir(p)
		if err != nil || len(ents) != 0 {
			return
		}
		if err := d.fs.Remove(p, false); err != nil {
			return
		}
		parent = pathDir(parent)
	}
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

func readBody(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	return io.ReadAll(r)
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
