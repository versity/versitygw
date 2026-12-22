// Copyright 2026 Versity Software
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

package posix

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/internal/sse"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

var errNoKeyFile = errors.New("encrypted data, and no encryption key file is configured")

// objectEncryption is the attribute of an encrypted object, part or upload.
// It tells what is needed without the data. The data is read with what its
// own file has, so it stays readable if the attribute is lost.
type objectEncryption struct {
	sse.Envelope
	// Size is the size of the object
	Size int64 `json:"size"`
	// FileSize is the size of the file that holds it
	FileSize int64 `json:"fileSize"`
}

// envelope returns nil for a plain object, which has no attribute.
func (enc *objectEncryption) envelope() *sse.Envelope {
	if enc == nil {
		return nil
	}
	return &enc.Envelope
}

// encryptionRequest is how a request wants a new object to be encrypted.
type encryptionRequest struct {
	algorithm types.ServerSideEncryption
	// customerKey is the base64 encoded SSE-C key
	customerKey *string
	kmsKeyID    *string
	// kmsContext is the base64 encoded JSON of the KMS encryption context
	kmsContext *string
	bucketKey  *bool
}

// newDataKey returns a data key for a new object, or nil if the object is
// stored as it is. If the request doesn't choose, the bucket does.
func (p *Posix) newDataKey(bucket, object string, req encryptionRequest) (*sse.DataKey, error) {
	if p.sseKeys == nil {
		if req.algorithm != "" || req.customerKey != nil {
			return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
		}
		return nil, nil
	}

	rule, err := p.bucketEncryptionRule(bucket)
	if err != nil {
		return nil, err
	}
	if req.customerKey != nil {
		if rule.BlocksSSEC() {
			return nil, s3err.GetAPIError(s3err.ErrSSECBlocked)
		}
		key, err := parseCustomerKey(*req.customerKey)
		if err != nil {
			return nil, err
		}
		return sse.NewDataKey(sse.Envelope{Algorithm: types.ServerSideEncryptionAes256, CustomerKey: true}, key, nil)
	}

	if req.algorithm == "" {
		req.algorithm = rule.ApplyByDefault.SSEAlgorithm
		req.kmsKeyID = rule.ApplyByDefault.KMSMasterKeyID
	}
	fileKey := p.sseKeys.Keys().First()
	env := sse.Envelope{Algorithm: req.algorithm, KeyID: fileKey.ID()}
	if env.Algorithm == types.ServerSideEncryptionAes256 {
		return sse.NewDataKey(env, fileKey, nil)
	}

	if req.bucketKey == nil {
		req.bucketKey = &rule.BucketKeyEnabled
	}
	// dual-layer encryption has no bucket keys
	env.BucketKey = *req.bucketKey && env.Algorithm == types.ServerSideEncryptionAwsKms
	env.KMSKeyID = getString(req.kmsKeyID)
	if env.KMSKeyID == "" {
		env.KMSKeyID = kms.DefaultKeyID
	}
	env.KMSContext, err = kmsContext(getString(req.kmsContext), bucket, object, env.BucketKey)
	if err != nil {
		return nil, err
	}
	key, err := p.gatewayKey(&env)
	if err != nil {
		return nil, err
	}
	return sse.NewDataKey(env, key, fileKey)
}

// kmsContext returns the KMS encryption context of a request in JSON, with the
// ARN that S3 adds to it. It is empty if the request has none. The context is
// validated here, where it is parsed to be completed.
func kmsContext(encoded, bucket, object string, bucketKey bool) (string, error) {
	if encoded == "" {
		return "", nil
	}
	var context map[string]string
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err == nil {
		err = json.Unmarshal(b, &context)
	}
	if err != nil || context == nil {
		debuglogger.Logf("invalid KMS encryption context: %v", err)
		// the error has the JSON of a map whose values are not all strings
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) == nil && fields != nil {
			encoded = string(b)
		}
		return "", s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContext, encoded)
	}
	if len(context) == 0 {
		return "", nil
	}

	const arnKey = "aws:s3:arn"
	arn := fmt.Sprintf("arn:aws:s3:::%s/%s", bucket, object)
	if got, ok := context[arnKey]; ok && got != arn {
		debuglogger.Logf("KMS encryption context has the ARN %q, not %q", got, arn)
		return "", s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContextARN, encoded)
	}
	for key, value := range context {
		if key == "" || value == "" {
			debuglogger.Logf("KMS encryption context has an empty key or value")
			return "", s3err.GetAPIError(s3err.ErrKMSInvalidEncryptionContext)
		}
	}
	if bucketKey {
		arn = "arn:aws:s3:::" + bucket
	}
	context[arnKey] = arn
	b, err = json.Marshal(context)
	return string(b), err
}

// gatewayKey returns the key that the data key of env is sealed with, if it's
// not a customer key.
func (p *Posix) gatewayKey(env *sse.Envelope) (sse.Key, error) {
	if env.KMSKeyID == "" || env.KMSKeyID == kms.DefaultKeyID {
		return p.fileKey(env.KeyID)
	}
	err := kms.ErrKeyNotFound
	if p.kms != nil {
		var key sse.Key
		key, err = p.kms.Key(env.KMSKeyID)
		if err == nil {
			return key, nil
		}
	}
	if errors.Is(err, kms.ErrKeyNotFound) {
		return nil, s3err.GetKMSKeyNotFoundErr(env.KMSKeyID)
	}
	return nil, fmt.Errorf("get KMS key %v: %w", env.KMSKeyID, err)
}

// fileKey returns a key of the encryption key file.
func (p *Posix) fileKey(id keyring.ID) (*keyring.Key, error) {
	if p.sseKeys == nil {
		return nil, errNoKeyFile
	}
	key, ok := p.sseKeys.Keys().Lookup(id)
	if !ok {
		return nil, fmt.Errorf("no key %s in the encryption key file", id)
	}
	return key, nil
}

// bucketEncryptionRule returns the encryption configuration of a bucket.
func (p *Posix) bucketEncryptionRule(bucket string) (*s3response.ServerSideEncryptionRule, error) {
	data, err := p.meta.RetrieveAttribute(nil, bucket, "", encryptionkey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return &s3response.DefaultBucketEncryption().Rules[0], nil
	}
	if err != nil {
		return nil, fmt.Errorf("get encryption config: %w", err)
	}
	config, err := s3response.ParseBucketEncryptionOutput(data)
	if err != nil {
		return nil, fmt.Errorf("parse encryption config: %w", err)
	}
	return &config.Rules[0], nil
}

// checkSSECBlocked returns an error for an upload with a customer key to a
// bucket that blocks them.
func (p *Posix) checkSSECBlocked(bucket string, customerKey *string) error {
	if customerKey == nil {
		return nil
	}
	rule, err := p.bucketEncryptionRule(bucket)
	if err != nil {
		return err
	}
	if rule.BlocksSSEC() {
		return s3err.GetAPIError(s3err.ErrSSECBlocked)
	}
	return nil
}

func parseCustomerKey(encoded string) (*keyring.Key, error) {
	material, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(material) != keyring.KeySize {
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECInvalidKey, "")
	}
	return keyring.NewKey("sse-c", material)
}

// openEnvelope opens the data key of an object for a request with
// customerKey, which is nil if the request has none. mismatch is the error for
// a key that is not the one of the object.
func (p *Posix) openEnvelope(env *sse.Envelope, customerKey *string, mismatch s3err.ErrorCode) (*sse.DataKey, error) {
	if err := requireCustomerKey(env, customerKey); err != nil {
		return nil, err
	}
	if env.IsCustomer() {
		key, err := parseCustomerKey(*customerKey)
		if err != nil {
			return nil, err
		}
		dataKey, err := env.Open(key, nil)
		if errors.Is(err, keyring.ErrOpen) {
			return nil, s3err.GetAPIError(mismatch)
		}
		return dataKey, err
	}

	if customerKey != nil {
		return nil, s3err.GetAPIError(s3err.ErrSSECNotApplicable)
	}
	if env == nil {
		return nil, nil
	}
	key, err := p.gatewayKey(env)
	if err != nil {
		return nil, err
	}
	fileKey, err := p.fileKey(env.KeyID)
	if err != nil {
		return nil, err
	}
	return env.Open(key, fileKey)
}

// requireCustomerKey returns an error if an object that needs a customer key
// is requested without one.
func requireCustomerKey(env *sse.Envelope, customerKey *string) error {
	if env.IsCustomer() && customerKey == nil {
		return s3err.GetAPIError(s3err.ErrSSECKeyRequired)
	}
	return nil
}

// loadEnvelope returns the envelope of an object or a multipart upload, or nil
// if it is not encrypted or is gone.
func (p *Posix) loadEnvelope(bucket, object string) (*sse.Envelope, error) {
	enc, err := p.loadEncryption(nil, bucket, object)
	if IsEntryGone(err) {
		return nil, nil
	}
	return enc.envelope(), err
}

// uploadEnvelope returns the envelope of a multipart upload, or nil if its
// object is stored as it is.
func (p *Posix) uploadEnvelope(bucket, uploadPath string) (*sse.Envelope, error) {
	enc, err := p.loadEncryption(nil, bucket, uploadPath)
	if err == nil && enc == nil {
		// A completion renames the upload and its attributes, and renames
		// them back if it fails, the directory last. The attribute is only
		// known to be missing if it is with the directory in place.
		_, err = os.Stat(p.ObjectPath(bucket, uploadPath))
		if err == nil {
			enc, err = p.loadEncryption(nil, bucket, uploadPath)
		}
	}
	if IsEntryGone(err) {
		// a completion has the upload in a directory named by its ID and more
		uploadID, _, _ := strings.Cut(filepath.Base(uploadPath), ".")
		return nil, s3err.GetNoSuchUploadErr(uploadID)
	}
	return enc.envelope(), err
}

// finishedUploadEnvelope is uploadEnvelope for an upload whose directory is
// gone: a completion has it, or has made it the object at the key.
func (p *Posix) finishedUploadEnvelope(bucket, key, objdir, uploadID string) (*sse.Envelope, error) {
	if claimed := p.claimedUploadDir(bucket, objdir, uploadID); claimed != "" {
		env, err := p.uploadEnvelope(bucket, claimed)
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)) {
			return env, err
		}
	}

	object := p.encodeKey(key)
	if err := p.validateObjectName(bucket, object); err != nil {
		return nil, err
	}
	upload, err := p.openObjectOfUpload(bucket, object, uploadID)
	if errors.Is(err, errNoUploadObject) {
		return nil, s3err.GetNoSuchUploadErr(uploadID)
	}
	if err != nil {
		return nil, err
	}
	defer upload.f.Close()
	enc, err := p.loadEncryption(upload.f, bucket, object)
	return enc.envelope(), err
}

// uploadDataKey returns the data key for a new part of a multipart upload, or
// nil if its object is stored as it is.
func (p *Posix) uploadDataKey(bucket, uploadPath string, customerKey *string) (*sse.DataKey, error) {
	if err := p.checkSSECBlocked(bucket, customerKey); err != nil {
		return nil, err
	}
	env, err := p.uploadEnvelope(bucket, uploadPath)
	if err != nil {
		return nil, err
	}
	if env.IsCustomer() != (customerKey != nil) {
		return nil, s3err.GetAPIError(s3err.ErrSSECUploadKeyRequired)
	}
	return p.openEnvelope(env, customerKey, s3err.ErrSSECKeyMismatch)
}

// completeEnvelope returns the envelope of a multipart upload that is being
// completed. The data key is not needed for it, and neither is the customer
// key, unless the upload has checksums.
func (p *Posix) completeEnvelope(bucket, uploadPath string, customerKey *string, hasChecksums bool) (*sse.Envelope, error) {
	env, err := p.uploadEnvelope(bucket, uploadPath)
	if err != nil {
		return nil, err
	}
	if env != nil && p.sseKeys == nil {
		return nil, errNoKeyFile
	}
	if customerKey == nil && (!env.IsCustomer() || !hasChecksums) {
		return env, nil
	}
	if err := p.checkCompleteKey(env, customerKey); err != nil {
		return nil, err
	}
	return env, nil
}

// completedEnvelope returns the envelope at path of a multipart upload that
// another request completed or is completing. The customer key is checked
// only if the request has one.
func (p *Posix) completedEnvelope(bucket, path string, customerKey *string) (*sse.Envelope, error) {
	env, err := p.loadEnvelope(bucket, path)
	if err != nil || customerKey == nil {
		return env, err
	}
	if err := p.checkCompleteKey(env, customerKey); err != nil {
		return nil, err
	}
	return env, nil
}

// checkCompleteKey checks the customer key of a request that completes a
// multipart upload encrypted with env.
func (p *Posix) checkCompleteKey(env *sse.Envelope, customerKey *string) error {
	_, err := p.openEnvelope(env, customerKey, s3err.ErrSSECKeyMismatch)
	var apiErr s3err.APIError
	if errors.As(err, &apiErr) {
		return s3err.GetAPIError(s3err.ErrSSECCompleteUploadKeyRequired)
	}
	return err
}

// checkListPartsKey checks the customer key of a request for the parts of a
// multipart upload whose parts have checksums: it takes the key of the
// upload, and none if the upload has no customer key.
func (p *Posix) checkListPartsKey(bucket, uploadPath string, customerKey *string) error {
	env, err := p.uploadEnvelope(bucket, uploadPath)
	if err != nil {
		return err
	}
	if env.IsCustomer() != (customerKey != nil) {
		return s3err.GetAPIError(s3err.ErrSSECListPartsKeyRequired)
	}
	if customerKey == nil {
		return nil
	}
	_, err = p.openEnvelope(env, customerKey, s3err.ErrSSECKeyMismatch)
	return err
}

// storeEncryption stores how an object of size bytes in a file of fileSize
// bytes is encrypted. It does nothing for a plain object, which has no
// envelope.
func (p *Posix) storeEncryption(f *os.File, bucket, object string, env *sse.Envelope, size, fileSize int64) error {
	if env == nil {
		return nil
	}
	b, err := json.Marshal(objectEncryption{Envelope: *env, Size: size, FileSize: fileSize})
	if err != nil {
		return fmt.Errorf("marshal object encryption: %w", err)
	}
	err = p.meta.StoreAttribute(f, bucket, object, ssekey, b)
	if err != nil {
		return fmt.Errorf("set object encryption attr: %w", err)
	}
	return nil
}

// loadEncryption returns the encryption attribute of an object, a part or an
// upload, or nil if it has none.
func (p *Posix) loadEncryption(f *os.File, bucket, object string) (*objectEncryption, error) {
	b, err := p.meta.RetrieveAttribute(f, bucket, object, ssekey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get object encryption attr: %w", err)
	}
	var enc objectEncryption
	if err := json.Unmarshal(b, &enc); err != nil {
		return nil, fmt.Errorf("parse object encryption attr: %w", err)
	}
	return &enc, nil
}

// objectSize returns the size of the object, or part, in the file fi. It only
// fails if the file is gone. Without encryption keys no attribute is read for
// it, and an object that was encrypted with keys has the size of its file.
func (p *Posix) objectSize(bucket, object string, fi fs.FileInfo) (int64, error) {
	if fi.IsDir() {
		return 0, nil
	}
	if p.sseKeys == nil {
		return fi.Size(), nil
	}
	data, err := p.statObjectData(nil, bucket, object, fi)
	if IsEntryGone(err) {
		return 0, err
	}
	if err != nil {
		debuglogger.InternalError(fmt.Errorf("get size of %v/%v: %w", bucket, object, err))
		return fi.Size(), nil
	}
	return data.size, nil
}

// objectData tells of the data of an object: its size before it was encrypted,
// and what it takes to read it.
type objectData struct {
	size int64
	// envelope is nil if the object is not encrypted
	envelope *sse.Envelope
	layout   *sse.Layout
	key      *sse.DataKey
}

// statObjectData returns what the attribute of an object tells of its data.
// If the attribute is about another file than fi, the object was replaced
// meanwhile or the file was changed outside of the gateway: the object is
// looked up again, and the footer of its file tells if that doesn't help.
func (p *Posix) statObjectData(f *os.File, bucket, object string, fi fs.FileInfo) (*objectData, error) {
	data, err := p.objectDataFromAttr(f, bucket, object, fi)
	if err != nil || data != nil {
		return data, err
	}

	f, fi, err = openRegular(p.ObjectPath(bucket, object))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err = p.objectDataFromAttr(f, bucket, object, fi)
	if err != nil || data != nil {
		return data, err
	}
	return p.objectDataFromFile(f, bucket, object, fi)
}

// openObjectData returns the data in the object file f, which unlock makes
// readable. If preRead rejects the file, as for one that is archived, the file
// is not read and neither can the data be.
func (p *Posix) openObjectData(f *os.File, bucket, object string, fi fs.FileInfo, preRead func(f *os.File) error) (*objectData, error) {
	readable := p.sseKeys != nil && !fi.IsDir() && (preRead == nil || preRead(f) == nil)
	if readable {
		data, err := p.objectDataFromFile(f, bucket, object, fi)
		if err != nil || data.envelope != nil {
			return data, err
		}
	}
	data, err := p.objectDataFromAttr(f, bucket, object, fi)
	if err == nil && data == nil {
		data = &objectData{size: fi.Size()}
	}
	if err == nil && readable && data.envelope != nil && fi.Size() > 0 {
		// the file doesn't start as the encrypted file its attribute is about.
		// A file without data, as the version of a directory object, has its
		// envelope in the attribute only.
		return nil, fmt.Errorf("open data of %v/%v: %w: no header", bucket, object, sse.ErrInvalidFile)
	}
	return data, err
}

// openPartData is openObjectData for GetPart, which doesn't support SSE-C.
func (p *Posix) openPartData(f *os.File, bucket, object string, fi fs.FileInfo) (*objectData, error) {
	data, err := p.openObjectData(f, bucket, object, fi, nil)
	if err != nil {
		return nil, err
	}
	if data.envelope.IsCustomer() {
		return nil, s3err.GetAPIError(s3err.ErrSSECNotSupported)
	}
	return data, p.unlock(data, nil, s3err.ErrSSECKeyMismatch)
}

// unlock opens the data key of the data. See openEnvelope for the errors.
func (p *Posix) unlock(d *objectData, customerKey *string, mismatch s3err.ErrorCode) error {
	if d.layout == nil && customerKey == nil && !d.envelope.IsCustomer() {
		// plain, or encrypted with a key of the gateway and not to be read
		return nil
	}
	key, err := p.openEnvelope(d.envelope, customerKey, mismatch)
	if err != nil {
		return err
	}
	d.key = key
	return nil
}

// reader returns a reader of length bytes of the data from off. openFile
// returns one of a range of the file.
func (d *objectData) reader(off, length int64, openFile func(off, length int64) (io.ReadCloser, error)) (io.ReadCloser, error) {
	if d.envelope == nil || d.size == 0 {
		return openFile(off, length)
	}
	if d.layout == nil {
		return nil, errors.New("encrypted data can't be read: the file is archived, or no encryption key file is configured")
	}
	return d.layout.NewReader(d.key, off, length, openFile)
}

// sectionReader returns a reader of length bytes of the data in f from off.
// It leaves f open.
func (d *objectData) sectionReader(f *os.File, off, length int64) (io.Reader, error) {
	return d.reader(off, length, func(off, length int64) (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(f, off, length)), nil
	})
}

// objectDataFromAttr returns what the attribute of an object tells of its
// data. It is nil if the attribute is about another file than fi.
func (p *Posix) objectDataFromAttr(f *os.File, bucket, object string, fi fs.FileInfo) (*objectData, error) {
	enc, err := p.loadEncryption(f, bucket, object)
	switch {
	case err != nil:
		return nil, err
	case fi.IsDir():
		return &objectData{envelope: enc.envelope()}, nil
	case enc == nil:
		return &objectData{size: fi.Size()}, nil
	case enc.FileSize == fi.Size():
		return &objectData{size: enc.Size, envelope: &enc.Envelope}, nil
	}
	return nil, nil
}

// objectDataFromFile returns what the footer of the object file f tells of its
// data, which unlock makes readable.
func (p *Posix) objectDataFromFile(f *os.File, bucket, object string, fi fs.FileInfo) (*objectData, error) {
	if p.sseKeys == nil {
		return &objectData{size: fi.Size()}, nil
	}
	layout, err := sse.ReadLayout(blockReader(f), fi.Size(), p.sseKeys.Keys(), isPart(object))
	if err != nil {
		return nil, fmt.Errorf("open data of %v/%v: %w", bucket, object, err)
	}
	if layout == nil {
		return &objectData{size: fi.Size()}, nil
	}
	return &objectData{size: layout.Size(), envelope: &layout.Envelope, layout: layout}, nil
}

// encryptData returns a reader of the file that holds the data of r, for the
// object, or part, at the path object.
func (p *Posix) encryptData(r io.Reader, key *sse.DataKey, object string) (*sse.Encrypter, error) {
	return key.Encrypt(r, p.sseKeys.Keys().First(), isPart(object))
}

// writeFooter ends the file of an object that is assembled from encrypted
// parts, and returns the size of what it writes.
func (p *Posix) writeFooter(f *os.File, layout *sse.Layout) (int64, error) {
	footer, err := layout.Footer(p.sseKeys.Keys().First())
	if err != nil {
		return 0, fmt.Errorf("build encrypted object footer: %w", err)
	}
	// copying the parts may leave the offset where it was
	_, err = f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, fmt.Errorf("seek to the end of the object: %w", err)
	}
	_, err = f.Write(footer)
	switch {
	case errors.Is(err, syscall.EDQUOT):
		return 0, s3err.GetAPIError(s3err.ErrQuotaExceeded)
	case errors.Is(err, syscall.ENOSPC):
		return 0, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
	case err != nil:
		return 0, fmt.Errorf("write encrypted object footer: %w", err)
	}
	return int64(len(footer)), nil
}

// partLayout reads the layout of an encrypted part.
func (p *Posix) partLayout(path string) (*sse.Layout, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	layout, err := sse.ReadLayout(f, fi.Size(), p.sseKeys.Keys(), true)
	if err == nil && layout == nil {
		err = errors.New("part of an encrypted upload is not encrypted")
	}
	return layout, err
}

// isPart tells whether an object path is that of a part of an upload.
func isPart(object string) bool {
	return strings.HasPrefix(object, MetaTmpMultipartDir)
}
