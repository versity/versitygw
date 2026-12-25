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

package auth

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// The condition keys of a request that writes an object.
const (
	encryptionConditionKey        = "s3:x-amz-server-side-encryption"
	kmsKeyIDConditionKey          = "s3:x-amz-server-side-encryption-aws-kms-key-id"
	customerAlgorithmConditionKey = "s3:x-amz-server-side-encryption-customer-algorithm"
)

// UploadEncryption is how the object a request writes is encrypted, as its
// encryption condition keys tell it. Only requests authorized as
// s3:PutObject have one.
type UploadEncryption struct {
	// algorithm is the encryption with a key of the gateway that the
	// request asks for
	algorithm types.ServerSideEncryption
	// kmsKeyID is the KMS key the request names
	kmsKeyID string
	// customerAlgorithm is the algorithm of the request's own key
	customerAlgorithm string
	// uploadID is set for a part of a multipart upload and for a completion,
	// which have the algorithm and kmsKeyID of the upload
	uploadID *string
}

// NewUploadEncryption returns the encryption that the headers of an upload
// ask for.
func NewUploadEncryption(algorithm types.ServerSideEncryption, kmsKeyID, customerAlgorithm *string) *UploadEncryption {
	return &UploadEncryption{
		algorithm:         algorithm,
		kmsKeyID:          backend.GetStringFromPtr(kmsKeyID),
		customerAlgorithm: backend.GetStringFromPtr(customerAlgorithm),
	}
}

// NewMultipartEncryption returns the encryption of a request for a part of a
// multipart upload, or for its completion.
func NewMultipartEncryption(uploadID string, customerAlgorithm *string) *UploadEncryption {
	return &UploadEncryption{
		uploadID:          &uploadID,
		customerAlgorithm: backend.GetStringFromPtr(customerAlgorithm),
	}
}

// Resolve sets what the request leaves to its multipart upload or to the
// bucket: the algorithm and KMS key of the upload, or the KMS key the object
// gets, which is the bucket's when the request asks for no encryption at all.
// As in S3, the bucket's algorithm doesn't become the one of the request. An
// upload that doesn't exist has no encryption: its request is authorized
// without one, and fails for the upload afterwards.
func (e *UploadEncryption) Resolve(ctx context.Context, be backend.Backend, bucket, object string) error {
	if e == nil {
		return nil
	}

	if e.uploadID != nil {
		algorithm, kmsKeyID, err := be.GetMultipartUploadEncryption(ctx, bucket, object, *e.uploadID)
		if err != nil && !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)) {
			return err
		}
		e.algorithm, e.kmsKeyID = algorithm, kmsKeyID
		return nil
	}

	algorithm := e.algorithm
	if algorithm == "" && e.customerAlgorithm == "" {
		rule, err := bucketDefaultEncryption(ctx, be, bucket)
		if err != nil {
			return err
		}
		if rule != nil {
			algorithm, e.kmsKeyID = rule.SSEAlgorithm, backend.GetStringFromPtr(rule.KMSMasterKeyID)
		}
	}
	switch {
	case !kms.IsAlgorithm(algorithm):
		e.kmsKeyID = ""
	case e.kmsKeyID == "":
		e.kmsKeyID = kms.DefaultKeyID
	}
	return nil
}

// UsesKMS tells whether the object is encrypted with a KMS key, once e is
// resolved.
func (e *UploadEncryption) UsesKMS() bool {
	return e != nil && e.kmsKeyID != ""
}

// ReadUsesKMS tells whether an object with the given encryption is read with
// a KMS key of the backend, which S3 lets only a signed request use. An
// object that the store behind the backend encrypted is read without one.
func ReadUsesKMS(ctx context.Context, be backend.Backend, bucket string, algorithm types.ServerSideEncryption) bool {
	if !kms.IsAlgorithm(algorithm) {
		return false
	}
	_, err := be.GetBucketEncryption(ctx, bucket)
	return !errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented))
}

// addConditionKeys adds the encryption condition keys of the request, each
// absent if the request has no value for it.
func (e *UploadEncryption) addConditionKeys(condCtx map[string][]string) {
	if e == nil {
		return
	}
	for key, value := range map[string]string{
		encryptionConditionKey:        string(e.algorithm),
		kmsKeyIDConditionKey:          e.kmsKeyID,
		customerAlgorithmConditionKey: e.customerAlgorithm,
	} {
		if value != "" {
			condCtx[key] = []string{value}
		}
	}
}

// bucketDefaultEncryption returns how a bucket encrypts the uploads that
// don't ask for an encryption, or nil if the backend doesn't encrypt.
func bucketDefaultEncryption(ctx context.Context, be backend.Backend, bucket string) (*s3response.ServerSideEncryptionDefault, error) {
	data, err := be.GetBucketEncryption(ctx, bucket)
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNotImplemented)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	config, err := s3response.ParseBucketEncryptionOutput(data)
	if err != nil {
		return nil, err
	}
	return config.Rules[0].ApplyByDefault, nil
}
