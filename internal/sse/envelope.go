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

// Package sse encrypts object data at rest.
//
// An encrypted file is self-contained:
//
//	magic | segment... | padding | body | tag | key id | body size | magic
//
// A segment holds the data of one part of the object, in chunks sealed with
// AES-256-GCM under a key derived from the object's data key and the
// segment's salt. A dual-layer object (aws:kms:dsse) has its chunks sealed
// again with a second data key. The body is the envelope, which holds the
// sealed data keys, and the size and salt of every segment. The tag
// authenticates it with a key of the key file. The padding makes the file a
// multiple of BlockSize. The magic at the start tells a file that lost its end
// from one that is not encrypted.
//
// Every part of a multipart upload is an encrypted file of its own, and the
// data of the completed object is those files one after another. What a part
// has around its segment is skipped when the object is read. The body of a part
// tells that it is one, so that it can't stand in for the object.
package sse

import (
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/internal/keyring"
)

const dataKeySize = 32

// Envelope tells how an object is encrypted and holds its data key, sealed.
type Envelope struct {
	Algorithm types.ServerSideEncryption `json:"algorithm"`
	// CustomerKey is set if a key of the customer sealed DataKey
	CustomerKey bool `json:"customerKey,omitempty"`
	// KMSKeyID is the KMS key of an SSE-KMS object
	KMSKeyID string `json:"kmsKeyId,omitempty"`
	// KMSContext is the encryption context of an SSE-KMS object, in JSON
	KMSContext string `json:"kmsContext,omitempty"`
	// BucketKey is set if the object was requested to use an S3 Bucket Key
	BucketKey bool `json:"bucketKey,omitempty"`
	// KeyID is the key of the key file that sealed OuterKey. It sealed
	// DataKey too, unless a customer key or a named KMS key did.
	KeyID keyring.ID `json:"keyId,omitzero"`
	// DataKey is the sealed key of the data
	DataKey []byte `json:"dataKey,omitempty"`
	// OuterKey is the data key of the second layer of a dual-layer object
	OuterKey []byte `json:"outerKey,omitempty"`
}

// IsCustomer tells whether the object is encrypted with a key of the customer.
// Like the methods that report the encryption of an object, it takes the nil
// envelope of a plain object.
func (env *Envelope) IsCustomer() bool {
	return env != nil && env.CustomerKey
}

// ServerSideEncryption returns the algorithm to report for an object that is
// encrypted with a key of the gateway.
func (env *Envelope) ServerSideEncryption() types.ServerSideEncryption {
	if env == nil || env.CustomerKey {
		return ""
	}
	return env.Algorithm
}

// CustomerAlgorithm returns the algorithm to report for an object that is
// encrypted with a customer key.
func (env *Envelope) CustomerAlgorithm() *string {
	if !env.IsCustomer() {
		return nil
	}
	algorithm := string(env.Algorithm)
	return &algorithm
}

// ReportedKMSKeyID returns the KMS key to report for an SSE-KMS object.
func (env *Envelope) ReportedKMSKeyID() *string {
	if env == nil || env.KMSKeyID == "" {
		return nil
	}
	return &env.KMSKeyID
}

// ReportedKMSContext returns the base64 encoded encryption context to report
// for an SSE-KMS object that has one.
func (env *Envelope) ReportedKMSContext() *string {
	if env == nil || env.KMSContext == "" {
		return nil
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(env.KMSContext))
	return &encoded
}

// ReportedBucketKey returns the S3 Bucket Key setting to report for an
// SSE-KMS object, which is only reported if it is on.
func (env *Envelope) ReportedBucketKey() *bool {
	if env == nil || !env.BucketKey {
		return nil
	}
	return &env.BucketKey
}

// OpaqueETag tells whether the ETag of the object says nothing about its data.
// Only that of a plain object and of an SSE-S3 object is the MD5 of the data.
func (env *Envelope) OpaqueETag() bool {
	return env != nil && env.ServerSideEncryption() != types.ServerSideEncryptionAes256
}

// FileSize returns the size of the file that holds size bytes of data.
func (env *Envelope) FileSize(size int64) (int64, error) {
	if env == nil {
		return size, nil
	}
	b, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	n := magicSize + env.sealedSize(size) + int64(bodyHeaderSize+len(b)+segmentSize+trailerSize)
	return n + padding(n), nil
}

// Open opens the data key of the envelope with key, which sealed it. outerKey,
// a key of the key file, sealed the key of the second layer of a dual-layer
// object.
func (env *Envelope) Open(key, outerKey Key) (*DataKey, error) {
	aad, err := env.additionalData()
	if err != nil {
		return nil, err
	}
	k := &DataKey{envelope: *env}
	k.secret, err = key.Open(env.DataKey, aad)
	if err != nil {
		return nil, fmt.Errorf("open data key: %w", err)
	}
	if env.isDualLayer() {
		k.outer, err = outerKey.Open(env.OuterKey, aad)
		if err != nil {
			return nil, fmt.Errorf("open outer data key: %w", err)
		}
	}
	return k, nil
}

// Key seals and opens data keys.
type Key interface {
	Seal(plaintext, additionalData []byte) ([]byte, error)
	Open(sealed, additionalData []byte) ([]byte, error)
}

// DataKey is an opened envelope. It encrypts and decrypts object data.
type DataKey struct {
	envelope Envelope
	secret   []byte
	// outer is the secret of the second layer of a dual-layer object
	outer []byte
}

// NewDataKey returns a new random data key with the envelope env, sealed with
// key. outerKey, a key of the key file, seals the key of the second layer of a
// dual-layer object.
func NewDataKey(env Envelope, key, outerKey Key) (*DataKey, error) {
	aad, err := env.additionalData()
	if err != nil {
		return nil, err
	}
	k := &DataKey{}
	k.secret, env.DataKey, err = newSecret(key, aad)
	if err != nil {
		return nil, err
	}
	if env.isDualLayer() {
		k.outer, env.OuterKey, err = newSecret(outerKey, aad)
		if err != nil {
			return nil, err
		}
	}
	k.envelope = env
	return k, nil
}

// Envelope returns the envelope of the key. It's nil for a nil key, which
// stands for a plain object.
func (k *DataKey) Envelope() *Envelope {
	if k == nil {
		return nil
	}
	return &k.envelope
}

// ETag returns the ETag of an object encrypted with the key, whose data has the
// ETag plain. Objects with different keys have different ETags, whatever their
// data, if OpaqueETag.
func (k *DataKey) ETag(plain string) (string, error) {
	if !k.Envelope().OpaqueETag() {
		return plain, nil
	}
	sum, err := hkdf.Key(sha256.New, k.secret, []byte(plain), "versitygw sse etag", md5.Size)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("\"%x\"", sum), nil
}

// isDualLayer tells whether the data is encrypted twice.
func (env *Envelope) isDualLayer() bool {
	return env.Algorithm == types.ServerSideEncryptionAwsKmsDsse
}

// tagSize returns how much longer a chunk is once it is sealed.
func (env *Envelope) tagSize() int64 {
	if env.isDualLayer() {
		return 2 * gcmTagSize
	}
	return gcmTagSize
}

// sealedSize returns the size of the chunks that hold size bytes.
func (env *Envelope) sealedSize(size int64) int64 {
	return size + (size+ChunkSize-1)/ChunkSize*env.tagSize()
}

// additionalData is what a sealed data key is bound to: everything else in
// the envelope.
func (env *Envelope) additionalData() ([]byte, error) {
	bound := *env
	bound.DataKey, bound.OuterKey = nil, nil
	return json.Marshal(bound)
}

func newSecret(key Key, additionalData []byte) (secret, sealed []byte, err error) {
	secret = make([]byte, dataKeySize)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, err
	}
	sealed, err = key.Seal(secret, additionalData)
	if err != nil {
		return nil, nil, fmt.Errorf("seal data key: %w", err)
	}
	return secret, sealed, nil
}
