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
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

var _ backend.EncryptionKeyReloader = &Posix{}

// ReloadEncryptionKeys reads the key files again, each whatever becomes of
// the other. The keys loaded before stay in use if a file is not valid.
func (p *Posix) ReloadEncryptionKeys() (string, error) {
	if p.sseKeys == nil {
		return "", nil
	}
	err := p.sseKeys.Reload()
	summary := strings.Join(p.sseKeys.Keys().IDs(), ", ")
	if err != nil {
		err = fmt.Errorf("%w (still using keys: %s)", err, summary)
	}
	if p.kms != nil {
		ids, kmsErr := p.kms.Reload()
		if kmsErr != nil {
			err = errors.Join(err, fmt.Errorf("%w (still using the KMS keys loaded before)", kmsErr))
		}
		summary += "; KMS keys: " + strings.Join(ids, ", ")
	}
	if err != nil {
		return "", err
	}
	return summary, nil
}

// PutBucketEncryption stores the encryption configuration of a bucket. A nil
// config removes it.
func (p *Posix) PutBucketEncryption(ctx context.Context, bucket string, config []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil {
		return s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetAPIError(s3err.ErrInvalidBucketName)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if config == nil {
		err = p.meta.DeleteAttribute(bucket, "", encryptionkey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("remove encryption config: %w", err)
		}

		return nil
	}

	err = p.meta.StoreAttribute(nil, bucket, "", encryptionkey, config)
	if err != nil {
		return fmt.Errorf("set encryption config: %w", err)
	}

	return nil
}

// GetBucketEncryption returns the encryption configuration of a bucket, which
// is the default one when none is stored.
func (p *Posix) GetBucketEncryption(ctx context.Context, bucket string) ([]byte, error) {
	if p.sseKeys == nil {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetAPIError(s3err.ErrInvalidBucketName)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	config, err := p.meta.RetrieveAttribute(nil, bucket, "", encryptionkey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return xml.Marshal(s3response.DefaultBucketEncryption())
	}
	if err != nil {
		return nil, fmt.Errorf("get encryption config: %w", err)
	}

	return config, nil
}

// DeleteBucketEncryption resets a bucket to the default encryption.
func (p *Posix) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	return p.PutBucketEncryption(ctx, bucket, nil)
}

// GetMultipartUploadEncryption returns the encryption a multipart upload was
// created with. A completed upload keeps it, so that a repeated completion is
// authorized like the first. Without encryption keys no upload is looked up.
func (p *Posix) GetMultipartUploadEncryption(ctx context.Context, bucket, key, uploadID string) (types.ServerSideEncryption, string, error) {
	if p.sseKeys == nil {
		return "", "", nil
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return "", "", err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return "", "", s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	if err := p.doesBucketExist(bucket); err != nil {
		return "", "", err
	}
	if err := p.ValidateUploadID(uploadID); err != nil {
		return "", "", err
	}

	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	env, err := p.uploadEnvelope(bucket, filepath.Join(objdir, uploadID))
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)) {
		env, err = p.finishedUploadEnvelope(bucket, key, objdir, uploadID)
	}
	if err != nil {
		return "", "", err
	}
	return env.ServerSideEncryption(), getString(env.ReportedKMSKeyID()), nil
}

// newSSEKeys loads the key file that enables server side encryption. It
// returns nil without one.
func newSSEKeys(ms meta.MetadataStorer, path string) (*keyring.Keyring, error) {
	if path == "" {
		return nil, nil
	}
	if _, ok := ms.(meta.NoMeta); ok {
		return nil, errors.New("server side encryption needs metadata storage (not --nometa)")
	}
	// New changes the working directory, and the file is read again after it
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("get absolute path of the encryption key file: %w", err)
	}
	return keyring.New("server side encryption", keyring.FileSource(path))
}

// newKMS loads the file with the keys of SSE-KMS. It returns nil without one.
func newKMS(path string, sseKeys *keyring.Keyring) (kms.Provider, error) {
	if path == "" {
		return nil, nil
	}
	if sseKeys == nil {
		return nil, errors.New("KMS keys (--sse-kms-keys) need an encryption key file (--sse-keys)")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("get absolute path of the KMS key file: %w", err)
	}
	return kms.NewFile(path)
}
