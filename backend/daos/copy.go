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
	"io"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func (d *Daos) CopyObject(_ context.Context, input s3response.CopyObjectInput) (s3response.CopyObjectOutput, error) {
	var out s3response.CopyObjectOutput
	if backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5,
		input.CopySourceSSECustomerAlgorithm, input.CopySourceSSECustomerKey, input.CopySourceSSECustomerKeyMD5) {
		return out, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if unsupportedCopy(input) {
		return out, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if input.Key == nil {
		return out, s3err.GetAPIError(s3err.ErrInvalidCopyDest)
	}
	if input.CopySource == nil {
		return out, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, "")
	}
	srcBucket, srcKey, versionID, err := backend.ParseCopySource(*input.CopySource)
	if err != nil {
		return out, err
	}
	if versionID != "" {
		return out, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionID)
	}
	dstBucket := awsString(input.Bucket)
	dstKey := awsString(input.Key)
	if err := reservedKey(dstKey); err != nil {
		return out, err
	}
	if err := d.bucketExists(srcBucket); err != nil {
		return out, err
	}
	if err := d.bucketExists(dstBucket); err != nil {
		return out, err
	}
	info, obj, srcLease, unlockSrc, err := d.openLive(srcBucket, srcKey, openRead)
	if err != nil {
		return out, err
	}
	defer func() {
		srcLease.release(d.fs)
		d.fs.Release(obj)
	}()
	srcETag, meta, headers, err := d.attrs(obj)
	tagging, tagErr := d.copyTagging(input, obj)
	unlockSrc()
	if err != nil {
		return out, err
	}
	if err := backend.EvaluateCopySourcePreconditions(srcETag, time.Unix(info.Mtime, 0).UTC(), backend.PreConditions{
		IfMatch:       input.CopySourceIfMatch,
		IfNoneMatch:   input.CopySourceIfNoneMatch,
		IfModSince:    input.CopySourceIfModifiedSince,
		IfUnmodeSince: input.CopySourceIfUnmodifiedSince,
	}); err != nil {
		return out, err
	}
	if objectPath(srcBucket, srcKey) == objectPath(dstBucket, dstKey) &&
		input.MetadataDirective != types.MetadataDirectiveReplace {
		return out, s3err.GetAPIError(s3err.ErrInvalidCopyDest)
	}
	if tagErr != nil {
		return out, tagErr
	}
	po := putInputFromCopy(input, meta, headers)
	po.Tagging = tagging
	var putOut s3response.PutObjectOutput
	if strings.HasSuffix(dstKey, "/") {
		// As in the POSIX backend, the source can be a directory or an
		// empty object.
		if !info.IsDir && info.Size > 0 {
			return out, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
		}
		if input.IfMatch != nil || input.IfNoneMatch != nil {
			return out, s3err.GetAPIError(s3err.ErrNotImplemented)
		}
		putOut, err = d.putDirectory(dstBucket, dstKey, po)
	} else {
		if info.IsDir || info.Size <= 0 {
			putOut, err = d.putFileConds(dstBucket, dstKey, bytes.NewReader(nil), po, input.IfMatch, input.IfNoneMatch)
		} else {
			src := &dfsBodyReader{fs: d.fs, obj: obj, lease: srcLease, rem: info.Size, off: 0}
			putOut, err = d.putFileConds(dstBucket, dstKey, src, po, input.IfMatch, input.IfNoneMatch)
		}
	}
	if err != nil {
		return out, err
	}
	unlock := d.coord.ns.share(dstKey)
	dst, dstInfo, err := lookupStat(d.fs, objectPath(dstBucket, dstKey), openRead)
	unlock()
	switch {
	case err == nil:
		d.fs.Release(dst)
	case errors.Is(err, errNotExist) || errors.Is(err, errNotDir):
		// The copy was made, and somebody removed it since.
		dstInfo.Mtime = time.Now().Unix()
	default:
		return out, mapFS(err)
	}
	etag := putOut.ETag
	written := time.Unix(dstInfo.Mtime, 0).UTC()
	res := s3response.CopyObjectResult{
		ETag:         &etag,
		LastModified: &written,
	}
	fillCopyResultChecksum(&res, putOut)
	return s3response.CopyObjectOutput{
		CopyObjectResult: &res,
	}, nil
}

func (d *Daos) UploadPartCopy(_ context.Context, input *s3.UploadPartCopyInput) (s3response.CopyPartResult, error) {
	var out s3response.CopyPartResult
	if input == nil {
		return out, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}
	if backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5,
		input.CopySourceSSECustomerAlgorithm, input.CopySourceSSECustomerKey, input.CopySourceSSECustomerKeyMD5) {
		return out, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	uploadID := awsString(input.UploadId)
	if err := d.bucketExists(bucket); err != nil {
		return out, err
	}
	if strings.HasSuffix(key, "/") {
		return out, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
	}
	if err := d.ValidateUploadID(uploadID); err != nil {
		return out, err
	}
	if input.PartNumber == nil || *input.PartNumber < 1 || *input.PartNumber > maxPartNumber {
		return out, s3err.GetAPIError(s3err.ErrInvalidPartNumberRange)
	}
	if input.CopySource == nil {
		return out, s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, "")
	}
	srcBucket, srcKey, versionID, err := backend.ParseCopySource(*input.CopySource)
	if err != nil {
		return out, err
	}
	if versionID != "" {
		return out, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionID)
	}
	// See UploadPart.
	unlock := d.coord.uploads.lockShared(uploadID)
	defer unlock()
	if d.coord.uploadHeld(uploadID) {
		return out, d.coord.holdUpload(bucket, key, uploadID, nil)
	}
	uploadDir, err := d.uploadDirReady(bucket, key, uploadID)
	if err != nil {
		return out, err
	}
	if err := d.bucketExists(srcBucket); err != nil {
		return out, err
	}
	info, obj, srcLease, unlockSrc, err := d.openLive(srcBucket, srcKey, openRead)
	if err != nil {
		return out, err
	}
	defer func() {
		srcLease.release(d.fs)
		d.fs.Release(obj)
	}()
	srcETag, _, _, err := d.attrs(obj)
	unlockSrc()
	if err != nil {
		return out, err
	}
	start, length, err := backend.ParseCopySourceRange(info.Size, awsString(input.CopySourceRange))
	if err != nil {
		return out, err
	}
	// The length of a range without an end is one too many.
	length = min(length, info.Size-start)
	if err := backend.EvaluateCopySourcePreconditions(srcETag, time.Unix(info.Mtime, 0).UTC(), backend.PreConditions{
		IfMatch:       input.CopySourceIfMatch,
		IfNoneMatch:   input.CopySourceIfNoneMatch,
		IfModSince:    input.CopySourceIfModifiedSince,
		IfUnmodeSince: input.CopySourceIfUnmodifiedSince,
	}); err != nil {
		return out, err
	}
	stored, err := d.loadChecksumsAt(uploadDir)
	if err != nil {
		return out, err
	}
	var reader io.Reader
	if info.IsDir || length == 0 {
		reader = bytes.NewReader(nil)
	} else {
		reader = io.NewSectionReader(&sectionReaderAt{fs: d.fs, obj: obj}, start, length)
	}
	nlen := length
	var hashed partHash
	hashed.body = reader
	if stored.Type != "" {
		sum, err := hashReader(stored.Algorithm, reader, "")
		if err != nil {
			return out, err
		}
		hashed.sum = sum
		hashed.userAlg = utils.HashType(strings.ToLower(string(stored.Algorithm)))
		hashed.expose = true
		if _, err := reader.(io.Seeker).Seek(0, io.SeekStart); err != nil {
			return out, err
		}
	}
	etag, err := d.writePart(uploadDir, *input.PartNumber, reader, &nlen, stored, hashed)
	if err != nil {
		return out, err
	}
	partPath := path.Join(uploadDir, strconv.FormatInt(int64(*input.PartNumber), 10))
	partInfo, err := d.fs.Stat(partPath)
	if err != nil {
		return out, mapFS(err)
	}
	res := s3response.CopyPartResult{
		ETag:         &etag,
		LastModified: time.Unix(partInfo.Mtime, 0).UTC(),
	}
	if hashed.expose {
		setCopyPartChecksum(&res, hashed.userAlg, hashed.userSum())
	}
	return res, nil
}

func putInputFromCopy(input s3response.CopyObjectInput, meta map[string]string, headers objHeaders) s3response.PutObjectInput {
	if input.MetadataDirective == types.MetadataDirectiveReplace {
		return s3response.PutObjectInput{
			ContentType:             input.ContentType,
			ContentEncoding:         input.ContentEncoding,
			ContentLanguage:         input.ContentLanguage,
			ContentDisposition:      input.ContentDisposition,
			CacheControl:            input.CacheControl,
			Expires:                 input.Expires,
			Metadata:                input.Metadata,
			WebsiteRedirectLocation: input.WebsiteRedirectLocation,
			ChecksumAlgorithm:       input.ChecksumAlgorithm,
		}
	}
	po := headers.putInput(meta)
	po.ChecksumAlgorithm = input.ChecksumAlgorithm
	return po
}

func (d *Daos) copyTagging(input s3response.CopyObjectInput, src Object) (*string, error) {
	if input.TaggingDirective == types.TaggingDirectiveReplace {
		return input.Tagging, nil
	}
	raw, err := d.fs.GetXattr(src, attrTags)
	if errors.Is(err, errNotExist) || err == nil && len(raw) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, mapFS(err)
	}
	var tags map[string]string
	if err := json.Unmarshal(raw, &tags); err != nil {
		return nil, fmt.Errorf("parse source tags: %w", err)
	}
	if len(tags) == 0 {
		return nil, nil
	}
	parts := make([]string, 0, len(tags))
	for key, value := range tags {
		parts = append(parts, url.QueryEscape(key)+"="+url.QueryEscape(value))
	}
	sort.Strings(parts)
	encoded := strings.Join(parts, "&")
	return &encoded, nil
}

func unsupportedCopy(in s3response.CopyObjectInput) bool {
	if in.ObjectLockMode != "" || in.ObjectLockLegalHoldStatus != "" || lockDateSet(in.ObjectLockRetainUntilDate) {
		return true
	}
	// Destination write conditions do not belong here. They are evaluated
	// if the destination is a file.
	if in.ACL != "" || in.ServerSideEncryption != "" || (in.StorageClass != "" && in.StorageClass != types.StorageClassStandard) {
		return true
	}
	if in.BucketKeyEnabled != nil && *in.BucketKeyEnabled {
		return true
	}
	return anyString(in.GrantFullControl, in.GrantRead, in.GrantReadACP, in.GrantWriteACP, in.SSEKMSKeyId, in.SSEKMSEncryptionContext)
}
