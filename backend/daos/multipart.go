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
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const (
	mpDirName        = tmpDirName + "/multipart"
	attrObjName      = "objname"
	inProgressSuffix = ".inprogress"
	maxPartNumber    = 10000
)

func (d *Daos) CreateMultipartUpload(_ context.Context, input s3response.CreateMultipartUploadInput) (s3response.InitiateMultipartUploadResult, error) {
	var out s3response.InitiateMultipartUploadResult
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	if err := d.bucketExists(bucket); err != nil {
		return out, err
	}
	if key == "" {
		return out, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := reservedKey(key); err != nil {
		return out, err
	}
	if strings.HasSuffix(key, "/") {
		return out, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
	}
	if unsupportedCreate(input) {
		return out, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	uploadID := uuid.NewString()
	uploadDir := path.Join(mpHashDir(bucket, key), uploadID)
	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	// An upload is open as long as it has a record, see
	// CompleteMultipartUpload.
	if err := d.writeRecord(recordForUpload(bucket, key, uploadID)); err != nil {
		return out, err
	}
	if err := d.mkdirParents(uploadDir); err != nil {
		d.removeRecord(bucket, uploadID)
		return out, err
	}
	if err := d.fs.Mkdir(uploadDir); err != nil {
		d.removeRecord(bucket, uploadID)
		return out, d.inBucket(bucket, err)
	}
	if err := d.setXattr(path.Dir(uploadDir), attrObjName, []byte(key)); err != nil {
		_ = d.fs.Remove(uploadDir, true)
		d.removeRecord(bucket, uploadID)
		return out, err
	}
	obj, err := d.fs.Open(uploadDir, openRead)
	if err != nil {
		_ = d.fs.Remove(uploadDir, true)
		d.removeRecord(bucket, uploadID)
		return out, mapFS(err)
	}
	err = d.storeAttrs(obj, "", putInputFromCreate(input), false)
	if err == nil {
		err = d.storeTagHeaderFresh(obj, input.Tagging, true)
	}
	if err == nil && input.ChecksumAlgorithm != "" {
		err = d.storeChecksums(obj, s3response.Checksum{
			Algorithm: input.ChecksumAlgorithm,
			Type:      input.ChecksumType,
		})
	}
	d.fs.Release(obj)
	if err != nil {
		_ = d.fs.Remove(uploadDir, true)
		d.removeRecord(bucket, uploadID)
		return out, err
	}
	return s3response.InitiateMultipartUploadResult{
		Bucket:   bucket,
		Key:      key,
		UploadId: uploadID,
	}, nil
}

func (d *Daos) UploadPart(_ context.Context, input *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	uploadID := awsString(input.UploadId)
	if err := d.bucketExists(bucket); err != nil {
		return nil, err
	}
	if strings.HasSuffix(key, "/") {
		return nil, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
	}
	if err := d.ValidateUploadID(uploadID); err != nil {
		return nil, err
	}
	if input.PartNumber == nil || *input.PartNumber < 1 || *input.PartNumber > maxPartNumber {
		return nil, s3err.GetAPIError(s3err.ErrInvalidPartNumberRange)
	}
	if backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	// The directory of the upload keeps its name until the part is written.
	unlock := d.coord.uploads.lockShared(uploadID)
	defer unlock()
	if d.coord.uploadHeld(uploadID) {
		return nil, d.coord.holdUpload(bucket, key, uploadID, nil)
	}
	uploadDir, err := d.uploadDirReady(bucket, key, uploadID)
	if err != nil {
		return nil, err
	}
	stored, err := d.loadChecksumsAt(uploadDir)
	if err != nil {
		return nil, err
	}
	hashed, err := d.wrapPartBody(input, stored)
	if err != nil {
		return nil, err
	}
	etag, err := d.writePart(uploadDir, *input.PartNumber, hashed.body, input.ContentLength, stored, hashed)
	if err != nil {
		return nil, err
	}
	res := &s3.UploadPartOutput{ETag: &etag}
	if hashed.expose {
		setPartChecksum(res, hashed.userAlg, hashed.userSum())
	}
	return res, nil
}

func (d *Daos) uploadDirReady(bucket, key, uploadID string) (string, error) {
	uploadDir := path.Join(mpHashDir(bucket, key), uploadID)
	if _, err := d.fs.Stat(uploadDir); err != nil {
		return "", uploadErr(uploadID, err)
	}
	return uploadDir, nil
}

// uploadErr maps an error in looking for an upload.
func uploadErr(uploadID string, err error) error {
	if errors.Is(err, errNotExist) {
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	return mapFS(err)
}

func (d *Daos) writePart(uploadDir string, partNumber int32, body io.Reader, length *int64, stored s3response.Checksum, hashed partHash) (string, error) {
	tmp := path.Join(uploadDir, ".part-"+uuid.NewString())
	obj, err := d.fs.Open(tmp, openWrite|openCreate|openExcl)
	if err != nil {
		return "", mapFS(err)
	}
	moved := false
	defer func() {
		d.fs.Release(obj)
		if !moved {
			_ = d.fs.Remove(tmp, false)
		}
	}()
	crc64Sum := hashed.crc64Sum
	if !hashed.hasCRC64() {
		body, crc64Sum, err = partCRCReader(body)
		if err != nil {
			return "", err
		}
	}
	etag, err := d.writeBody(obj, body, length)
	if err != nil {
		return "", err
	}
	if err := d.storePartSums(obj, stored, hashed); err != nil {
		return "", err
	}
	if err := d.fs.SetXattr(obj, attrPartCRC64, []byte(crc64Sum())); err != nil {
		return "", mapFS(err)
	}
	if err := d.fs.SetXattr(obj, attrETag, []byte(etag)); err != nil {
		return "", mapFS(err)
	}
	partPath := path.Join(uploadDir, strconv.FormatInt(int64(partNumber), 10))
	unlock := d.coord.parts.lock(partLock(path.Base(uploadDir), int(partNumber)), false)
	err = d.moveIn(tmp, partPath)
	unlock()
	if err != nil {
		return "", mapFS(err)
	}
	moved = true
	return etag, nil
}

// lostBytes tells a part that cannot be used any more. dfs_move takes the bytes
// of what it replaces first, and if it fails then, the old part is empty.
func lostBytes(etag string, info Info) bool {
	return info.Size == 0 && !backend.AreEtagsSame(etag, emptyMD5)
}

// partLock is the name in coord.parts under which a part is replaced and
// looked at.
func partLock(uploadID string, partNumber int) string {
	return uploadID + "." + strconv.Itoa(partNumber)
}

func (d *Daos) CompleteMultipartUpload(_ context.Context, input *s3.CompleteMultipartUploadInput) (out s3response.CompleteMultipartUploadResult, _ string, err error) {
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	uploadID := awsString(input.UploadId)
	if err := d.bucketExists(bucket); err != nil {
		return out, "", err
	}
	if key == "" || strings.HasSuffix(key, "/") {
		return out, "", s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := reservedKey(key); err != nil {
		return out, "", err
	}
	if err := d.ValidateUploadID(uploadID); err != nil {
		return out, "", err
	}
	if unsupportedComplete(input) {
		return out, "", s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	if input.MultipartUpload == nil || len(input.MultipartUpload.Parts) == 0 {
		return out, "", s3err.GetAPIError(s3err.ErrMalformedXML)
	}
	parts := input.MultipartUpload.Parts
	etag, err := backend.ComputeMultipartETagFromPartETags(uploadID, parts)
	if err != nil {
		return out, "", err
	}
	if err := partOrder(parts); err != nil {
		return out, "", err
	}
	unlock := d.coord.uploads.lock(uploadID)
	defer unlock()
	if d.coord.uploadHeld(uploadID) {
		return out, "", d.coord.holdUpload(bucket, key, uploadID, nil)
	}
	hashDir := mpHashDir(bucket, key)
	uploadDir := path.Join(hashDir, uploadID)
	claim := path.Join(hashDir, uploadID+"."+strings.Trim(etag, `"`)+inProgressSuffix)
	var ch s3response.Checksum
	if _, err := d.fs.Stat(uploadDir); err == nil {
		other, err := d.claimOf(hashDir, uploadID)
		if err != nil {
			return out, "", mapFS(err)
		}
		if other != "" {
			// A move between the two names stopped half way, maybe before
			// a restart. The tags and the metadata can be missing here.
			return out, "", d.coord.holdUpload(bucket, key, uploadID, []string{other, uploadDir})
		}
		if err := d.fs.Move(uploadDir, claim); err != nil {
			if _, statErr := d.fs.Stat(claim); !errors.Is(statErr, errNotExist) {
				// It failed half way. Both names lead to the parts,
				// but the claim can lack the tags and the metadata.
				return out, "", d.coord.holdUpload(bucket, key, uploadID, []string{claim, uploadDir})
			}
			return out, "", uploadErr(uploadID, err)
		}
	} else if !errors.Is(err, errNotExist) {
		return out, "", mapFS(err)
	} else if _, err := d.fs.Stat(claim); err != nil {
		return out, "", uploadErr(uploadID, err)
	} else if _, err := d.fs.Stat(recordPath(bucket, uploadID)); err != nil {
		// Without its record the upload is complete, and only its
		// directory could not be removed. Completing it again would
		// replace what has been written since.
		return out, "", uploadErr(uploadID, err)
	}
	// Parts are written under the name of the upload only. So they do not
	// change any more under the name of the claim. If the completion fails,
	// the upload gets its name back, or is held if that fails as well.
	published := false
	defer func() {
		if published {
			return
		}
		if rerr := d.fs.Move(claim, uploadDir); rerr != nil {
			err = d.coord.holdUpload(bucket, key, uploadID, []string{claim, uploadDir})
		}
	}()
	if err := d.verifyParts(claim, uploadID, parts, input.MpuObjectSize); err != nil {
		return out, "", err
	}
	if ch, err = d.objectChecksumFromParts(claim, input, parts); err != nil {
		return out, "", err
	}
	opID := newOpID()
	tmp := objectPath(bucket, tmpDirName+"/put-"+opID)
	if err := d.mkdirParents(tmp); err != nil {
		return out, "", err
	}
	obj, err := d.fs.Open(tmp, openWrite|openCreate|openExcl)
	if err != nil {
		return out, "", d.inBucket(bucket, err)
	}
	defer func() {
		d.fs.Release(obj)
		if !published {
			_ = d.fs.Remove(tmp, false)
		}
	}()
	if err := d.copyParts(obj, claim, parts); err != nil {
		return out, "", err
	}
	po, err := d.loadUserAttrs(claim)
	if err != nil {
		return out, "", err
	}
	if err := d.storeAttrs(obj, etag, po, false); err != nil {
		return out, "", err
	}
	if err := d.copyAttr(claim, obj, attrTags); err != nil {
		return out, "", err
	}
	if err := d.storeChecksums(obj, ch); err != nil {
		return out, "", err
	}
	if _, err := d.fs.Stat(claim); err != nil {
		return out, "", uploadErr(uploadID, err)
	}
	if err := d.publish(bucket, key, tmp, nil, nil, recKindMPUPublish, opID); err != nil {
		return out, "", err
	}
	published = true
	_ = d.fs.Remove(claim, true)
	d.removeRecord(bucket, uploadID)
	result := s3response.CompleteMultipartUploadResult{
		Bucket: &bucket,
		Key:    &key,
		ETag:   &etag,
	}
	fillCompleteChecksum(&result, ch)
	return result, "", nil
}

func (d *Daos) AbortMultipartUpload(_ context.Context, input *s3.AbortMultipartUploadInput) error {
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	uploadID := awsString(input.UploadId)
	if err := d.bucketExists(bucket); err != nil {
		return err
	}
	if err := d.ValidateUploadID(uploadID); err != nil {
		return err
	}
	unlock := d.coord.uploads.lock(uploadID)
	defer unlock()
	if d.coord.uploadHeld(uploadID) {
		return d.coord.holdUpload(bucket, key, uploadID, nil)
	}
	hashDir := mpHashDir(bucket, key)
	removed := false
	if err := d.fs.Remove(path.Join(hashDir, uploadID), true); err == nil {
		removed = true
	} else if !errors.Is(err, errNotExist) {
		return mapFS(err)
	}
	ents, err := d.fs.ReadDir(hashDir)
	if errors.Is(err, errNotExist) {
		if removed {
			return nil
		}
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	if err != nil {
		return mapFS(err)
	}
	prefix := uploadID + "."
	for _, ent := range ents {
		if ent.IsDir && strings.HasPrefix(ent.Name, prefix) && strings.HasSuffix(ent.Name, inProgressSuffix) {
			if err := d.fs.Remove(path.Join(hashDir, ent.Name), true); err != nil && !errors.Is(err, errNotExist) {
				return mapFS(err)
			}
			removed = true
		}
	}
	if !removed {
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	d.removeRecord(bucket, uploadID)
	return nil
}

func (d *Daos) ListParts(_ context.Context, input *s3.ListPartsInput) (s3response.ListPartsResult, error) {
	var out s3response.ListPartsResult
	bucket := awsString(input.Bucket)
	key := awsString(input.Key)
	uploadID := awsString(input.UploadId)
	if err := d.bucketExists(bucket); err != nil {
		return out, err
	}
	if err := d.ValidateUploadID(uploadID); err != nil {
		return out, err
	}
	// The directory of the upload keeps its name until its parts are listed.
	unlock := d.coord.uploads.lockShared(uploadID)
	defer unlock()
	dir, err := d.uploadDir(bucket, key, uploadID)
	if err != nil {
		return out, err
	}
	marker := 0
	if awsString(input.PartNumberMarker) != "" {
		marker, err = strconv.Atoi(*input.PartNumberMarker)
		if err != nil {
			return out, s3err.GetInvalidArgMaxLimiter("part-number-marker", *input.PartNumberMarker)
		}
	}
	maxParts := 1000
	if input.MaxParts != nil {
		maxParts = int(*input.MaxParts)
	}
	ents, err := d.fs.ReadDir(dir)
	if err != nil {
		return out, mapFS(err)
	}
	var parts []s3response.Part
	for _, ent := range ents {
		if ent.IsDir {
			continue
		}
		pn, err := strconv.Atoi(ent.Name)
		if err != nil || pn <= marker {
			continue
		}
		unlock := d.coord.parts.share(partLock(uploadID, pn))
		etag, info, err := d.partSummary(path.Join(dir, ent.Name))
		var ch s3response.Checksum
		if err == nil {
			ch, err = d.loadChecksumsAt(path.Join(dir, ent.Name))
		}
		unlock()
		if errors.Is(err, errNotExist) {
			continue
		}
		if err != nil {
			return out, mapFS(err)
		}
		if lostBytes(etag, info) {
			continue
		}
		part := s3response.Part{
			PartNumber:   pn,
			ETag:         etag,
			Size:         info.Size,
			LastModified: time.Unix(info.Mtime, 0).UTC(),
		}
		fillPartChecksum(&part, ch)
		parts = append(parts, part)
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].PartNumber < parts[j].PartNumber })
	truncated := false
	if maxParts == 0 {
		parts = nil
		truncated = true
	} else if len(parts) > maxParts {
		parts = parts[:maxParts]
		truncated = true
	}
	next := 0
	if len(parts) > 0 {
		next = parts[len(parts)-1].PartNumber
	}
	uploadCh, err := d.loadChecksumsAt(dir)
	if err != nil {
		return out, err
	}
	return s3response.ListPartsResult{
		Bucket:               bucket,
		Key:                  key,
		UploadID:             uploadID,
		ChecksumAlgorithm:    uploadCh.Algorithm,
		ChecksumType:         uploadCh.Type,
		PartNumberMarker:     marker,
		NextPartNumberMarker: next,
		MaxParts:             maxParts,
		IsTruncated:          truncated,
		Parts:                parts,
		StorageClass:         types.StorageClassStandard,
	}, nil
}

func (d *Daos) ListMultipartUploads(_ context.Context, input *s3.ListMultipartUploadsInput) (s3response.ListMultipartUploadsResult, error) {
	var out s3response.ListMultipartUploadsResult
	bucket := awsString(input.Bucket)
	if err := d.bucketExists(bucket); err != nil {
		return out, err
	}
	prefix := awsString(input.Prefix)
	delimiter := awsString(input.Delimiter)
	keyMarker := awsString(input.KeyMarker)
	uploadMarker := awsString(input.UploadIdMarker)
	maxUploads := 1000
	if input.MaxUploads != nil {
		maxUploads = int(*input.MaxUploads)
	}
	ents, err := d.fs.ReadDir(objectPath(bucket, mpDirName))
	if err != nil && !errors.Is(err, errNotExist) {
		return out, mapFS(err)
	}
	var uploads []s3response.Upload
	for _, ent := range ents {
		if !ent.IsDir {
			continue
		}
		hashDir := objectPath(bucket, mpDirName+"/"+ent.Name)
		nameb, err := d.xattr(hashDir, attrObjName)
		if errors.Is(err, errNotExist) {
			continue
		}
		if err != nil {
			return out, mapFS(err)
		}
		objectName := string(nameb)
		if prefix != "" && !strings.HasPrefix(objectName, prefix) {
			continue
		}
		if keyMarker != "" && uploadMarker == "" && objectName <= keyMarker {
			continue
		}
		if keyMarker != "" && uploadMarker != "" && objectName < keyMarker {
			continue
		}
		kids, err := d.fs.ReadDir(hashDir)
		if err != nil && !errors.Is(err, errNotExist) {
			return out, mapFS(err)
		}
		for _, kid := range kids {
			if !kid.IsDir || strings.HasSuffix(kid.Name, inProgressSuffix) {
				continue
			}
			info, err := d.fs.Stat(path.Join(hashDir, kid.Name))
			if errors.Is(err, errNotExist) {
				continue
			}
			if err != nil {
				return out, mapFS(err)
			}
			uploads = append(uploads, s3response.Upload{
				Key:          objectName,
				UploadID:     kid.Name,
				StorageClass: types.StorageClassStandard,
				Initiated:    time.Unix(info.Mtime, 0).UTC(),
			})
		}
	}
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key != uploads[j].Key {
			return uploads[i].Key < uploads[j].Key
		}
		if !uploads[i].Initiated.Equal(uploads[j].Initiated) {
			return uploads[i].Initiated.Before(uploads[j].Initiated)
		}
		return uploads[i].UploadID < uploads[j].UploadID
	})
	page, err := backend.ListMultipartUploads(uploads, prefix, delimiter, keyMarker, uploadMarker, maxUploads)
	if err != nil {
		return out, err
	}
	return s3response.ListMultipartUploadsResult{
		Bucket:             bucket,
		Prefix:             prefix,
		Delimiter:          delimiter,
		KeyMarker:          keyMarker,
		UploadIDMarker:     uploadMarker,
		NextKeyMarker:      page.NextKeyMarker,
		NextUploadIDMarker: page.NextUploadIDMarker,
		MaxUploads:         maxUploads,
		IsTruncated:        page.IsTruncated,
		Uploads:            page.Uploads,
		CommonPrefixes:     page.CommonPrefixes,
	}, nil
}

func (d *Daos) copyParts(dst Object, dir string, parts []types.CompletedPart) error {
	var destOff int64
	size, err := transferSize(d.fs, dst)
	if err != nil {
		return err
	}
	buf := make([]byte, size)
	for _, part := range parts {
		pp := path.Join(dir, strconv.FormatInt(int64(*part.PartNumber), 10))
		info, err := d.fs.Stat(pp)
		if err != nil {
			return mapFS(err)
		}
		src, err := d.fs.Open(pp, openRead)
		if err != nil {
			return mapFS(err)
		}
		var srcOff int64
		for srcOff < info.Size {
			end := srcOff + int64(len(buf))
			if end > info.Size {
				end = info.Size
			}
			n, err := readFull(d.fs, src, buf[:end-srcOff], srcOff)
			if n > 0 {
				if _, werr := writeFull(d.fs, dst, buf[:n], destOff); werr != nil {
					d.fs.Release(src)
					return mapFS(werr)
				}
				srcOff += int64(n)
				destOff += int64(n)
			}
			if err != nil {
				d.fs.Release(src)
				return mapFS(err)
			}
		}
		d.fs.Release(src)
	}
	return nil
}

// verifyParts checks the listed parts against the stored ones. objectSize, if
// set, is the size the client expects the parts to add up to.
func (d *Daos) verifyParts(dir, uploadID string, parts []types.CompletedPart, objectSize *int64) error {
	var total int64
	for i, part := range parts {
		pp := path.Join(dir, strconv.FormatInt(int64(*part.PartNumber), 10))
		got, err := d.xattr(pp, attrETag)
		if errors.Is(err, errNotExist) {
			return s3err.GetInvalidPartErr(uploadID, *part.PartNumber, awsString(part.ETag))
		}
		if err != nil {
			return mapFS(err)
		}
		if !backend.AreEtagsSame(string(got), awsString(part.ETag)) {
			return s3err.GetInvalidPartErr(uploadID, *part.PartNumber, awsString(part.ETag))
		}
		info, err := d.fs.Stat(pp)
		if err != nil {
			return mapFS(err)
		}
		if lostBytes(string(got), info) {
			return s3err.GetInvalidPartErr(uploadID, *part.PartNumber, awsString(part.ETag))
		}
		last := i == len(parts)-1
		if !last && info.Size < backend.MinPartSize {
			return s3err.GetEntityTooSmallErr(info.Size, backend.MinPartSize)
		}
		total += info.Size
	}
	if objectSize != nil && total != *objectSize {
		return s3err.GetIncorrectMpObjectSizeErr(total, *objectSize)
	}
	return nil
}

func (d *Daos) uploadDir(bucket, key, uploadID string) (string, error) {
	hashDir := mpHashDir(bucket, key)
	dir := path.Join(hashDir, uploadID)
	if _, err := d.fs.Stat(dir); err == nil {
		return dir, nil
	} else if !errors.Is(err, errNotExist) {
		return "", mapFS(err)
	}
	claim, err := d.claimOf(hashDir, uploadID)
	if err == nil && claim == "" {
		err = errNotExist
	}
	if err == nil {
		// See CompleteMultipartUpload.
		_, err = d.fs.Stat(recordPath(bucket, uploadID))
	}
	if err != nil {
		return "", uploadErr(uploadID, err)
	}
	return claim, nil
}

// claimOf returns the directory of an upload under the name that a completion
// gives it, or nothing.
func (d *Daos) claimOf(hashDir, uploadID string) (string, error) {
	ents, err := d.fs.ReadDir(hashDir)
	if err != nil {
		return "", err
	}
	for _, ent := range ents {
		if ent.IsDir && strings.HasPrefix(ent.Name, uploadID+".") && strings.HasSuffix(ent.Name, inProgressSuffix) {
			return path.Join(hashDir, ent.Name), nil
		}
	}
	return "", nil
}

// transferBufPool keeps the buffers of writeBody and WriteTo for other requests.
var transferBufPool = sync.Pool{
	New: func() any { return new([]byte) },
}

// getTransferBuf returns a buffer of n bytes. It allocates one if the pool gives
// it a smaller one.
func getTransferBuf(n int64) []byte {
	if b := *transferBufPool.Get().(*[]byte); int64(cap(b)) >= n {
		return b[:n]
	}
	return make([]byte, n)
}

func putTransferBuf(b []byte) {
	transferBufPool.Put(&b)
}

// writeBody writes all of r to obj and returns the ETag. If length is set, r has
// to have that many bytes.
func (d *Daos) writeBody(obj Object, r io.Reader, length *int64) (string, error) {
	if r == nil {
		return emptyMD5, nil
	}
	size, err := transferSize(d.fs, obj)
	if err != nil {
		return "", err
	}
	h := md5.New()
	buf := getTransferBuf(size)
	defer putTransferBuf(buf)
	filled := 0
	var off int64
	var emptyReads int
	want := int64(-1)
	if length != nil {
		want = *length
	}
	flush := func(end int) error {
		if end == 0 {
			return nil
		}
		if _, werr := h.Write(buf[:end]); werr != nil {
			return werr
		}
		if _, werr := writeFull(d.fs, obj, buf[:end], off); werr != nil {
			return mapFS(werr)
		}
		off += int64(end)
		return nil
	}
	for {
		chunk := buf[filled:]
		if want >= 0 && off+int64(filled) < want && int64(len(chunk)) > want-off-int64(filled) {
			chunk = chunk[:want-off-int64(filled)]
		}
		n, err := r.Read(chunk)
		if n > 0 {
			filled += n
			if want >= 0 && off+int64(filled) > want {
				return "", s3err.GetAPIError(s3err.ErrInvalidRequest)
			}
			if filled == len(buf) {
				if ferr := flush(filled); ferr != nil {
					return "", ferr
				}
				filled = 0
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			emptyReads++
			if emptyReads > 8 {
				return "", io.ErrNoProgress
			}
			continue
		}
		emptyReads = 0
	}
	if ferr := flush(filled); ferr != nil {
		return "", ferr
	}
	if want >= 0 && off != want {
		return "", io.ErrUnexpectedEOF
	}
	return backend.GenerateEtag(h), nil
}

func (d *Daos) loadUserAttrs(p string) (s3response.PutObjectInput, error) {
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return s3response.PutObjectInput{}, mapFS(err)
	}
	defer d.fs.Release(obj)
	_, meta, headers, err := d.attrs(obj)
	return headers.putInput(meta), err
}

// partSummary returns the etag and the stat of a stored part.
func (d *Daos) partSummary(p string) (string, Info, error) {
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return "", Info{}, err
	}
	defer d.fs.Release(obj)
	etag, err := d.fs.GetXattr(obj, attrETag)
	if err != nil {
		return "", Info{}, err
	}
	info, err := d.fs.StatObj(obj)
	return string(etag), info, err
}

func (d *Daos) setXattr(p, name string, value []byte) error {
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return mapFS(err)
	}
	defer d.fs.Release(obj)
	return mapFS(d.fs.SetXattr(obj, name, value))
}

func (d *Daos) xattr(p, name string) ([]byte, error) {
	obj, err := d.fs.Open(p, openRead)
	if err != nil {
		return nil, err
	}
	defer d.fs.Release(obj)
	return d.fs.GetXattr(obj, name)
}

func mpHashDir(bucket, key string) string {
	sum := sha256.Sum256([]byte(key))
	return objectPath(bucket, mpDirName+"/"+hex.EncodeToString(sum[:]))
}

// ValidateUploadID returns NoSuchUpload for an id that no upload can have.
func (d *Daos) ValidateUploadID(uploadID string) error {
	return backend.ValidateUUIDUploadID(uploadID)
}

func partOrder(parts []types.CompletedPart) error {
	var prev int32
	for i, part := range parts {
		if part.PartNumber == nil || *part.PartNumber < 1 || *part.PartNumber > maxPartNumber {
			return s3err.GetAPIError(s3err.ErrInvalidPartNumberRange)
		}
		if i > 0 && *part.PartNumber <= prev {
			return s3err.GetAPIError(s3err.ErrInvalidPartOrder)
		}
		prev = *part.PartNumber
	}
	return nil
}

func unsupportedCreate(in s3response.CreateMultipartUploadInput) bool {
	if backend.HasSSEC(in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return true
	}
	if in.ObjectLockMode != "" || in.ObjectLockLegalHoldStatus != "" || lockDateSet(in.ObjectLockRetainUntilDate) {
		return true
	}
	if in.ACL != "" || in.ServerSideEncryption != "" || (in.StorageClass != "" && in.StorageClass != types.StorageClassStandard) {
		return true
	}
	if in.BucketKeyEnabled != nil && *in.BucketKeyEnabled {
		return true
	}
	return anyString(in.GrantFullControl, in.GrantRead, in.GrantReadACP, in.GrantWriteACP, in.SSEKMSKeyId, in.SSEKMSEncryptionContext)
}

func lockDateSet(t *time.Time) bool {
	return t != nil && !t.IsZero()
}

func unsupportedComplete(in *s3.CompleteMultipartUploadInput) bool {
	if backend.HasSSEC(in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return true
	}
	return anyString(in.IfMatch, in.IfNoneMatch)
}

func putInputFromCreate(in s3response.CreateMultipartUploadInput) s3response.PutObjectInput {
	return s3response.PutObjectInput{
		ContentType:             in.ContentType,
		ContentEncoding:         in.ContentEncoding,
		ContentDisposition:      in.ContentDisposition,
		ContentLanguage:         in.ContentLanguage,
		CacheControl:            in.CacheControl,
		Expires:                 in.Expires,
		WebsiteRedirectLocation: in.WebsiteRedirectLocation,
		Metadata:                in.Metadata,
	}
}

func anyString(vals ...*string) bool {
	for _, v := range vals {
		if v != nil && *v != "" {
			return true
		}
	}
	return false
}
