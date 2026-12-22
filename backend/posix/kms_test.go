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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/internal/sse"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

const testKMSKey = "key-a"

// writeKMSKeys writes a file with a new key for each of the IDs, in front of
// the keys that the file has if keep is set.
func writeKMSKeys(t *testing.T, path string, keep bool, ids ...string) {
	t.Helper()
	var data strings.Builder
	for _, id := range ids {
		key, err := keyring.GenerateKey()
		require.NoError(t, err)
		data.WriteString(id + " " + key + "\n")
	}
	if keep {
		old, err := os.ReadFile(path)
		require.NoError(t, err)
		data.Write(old)
	}
	require.NoError(t, os.WriteFile(path, []byte(data.String()), 0600))
}

// newKMSTestPosix returns a backend with testKMSKey, and its KMS key file.
func newKMSTestPosix(t *testing.T, mkMeta func(t *testing.T) (meta.MetadataStorer, PosixOpts)) (*Posix, string) {
	t.Helper()
	keys := filepath.Join(t.TempDir(), "kms.keys")
	writeKMSKeys(t, keys, false, testKMSKey)
	p, _ := newSSETestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
		ms, opts := mkMeta(t)
		opts.SSEKMSKeyFile = keys
		return ms, opts
	})
	createTestBucket(t, p, sseTestBucket)
	return p, keys
}

func putWithKMS(p *Posix, key string, data []byte, input s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	input.Bucket = aws.String(sseTestBucket)
	input.Key = &key
	input.Body = bytes.NewReader(data)
	input.ContentLength = aws.Int64(int64(len(data)))
	return p.PutObject(context.Background(), input)
}

func getKMSObject(p *Posix, key string) ([]byte, error) {
	out, err := p.GetObject(context.Background(), &s3.GetObjectInput{Bucket: aws.String(sseTestBucket), Key: &key})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(out.Body)
}

func TestKMSKeyFile(t *testing.T) {
	dir := t.TempDir()
	sseKeys, kmsKeys := filepath.Join(dir, "sse"), filepath.Join(dir, "kms")
	writeSSEKeys(t, sseKeys)
	writeKMSKeys(t, kmsKeys, false, testKMSKey)

	_, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{SSEKMSKeyFile: kmsKeys})
	assert.ErrorContains(t, err, "need an encryption key file (--sse-keys)")
	_, err = New(t.TempDir(), meta.XattrMeta{}, PosixOpts{SSEKeyFile: sseKeys, SSEKMSKeyFile: sseKeys})
	assert.ErrorContains(t, err, "KMS keys: line 1")
	_, err = New(t.TempDir(), meta.XattrMeta{}, PosixOpts{SSEKeyFile: sseKeys, SSEKMSKeyFile: filepath.Join(dir, "missing")})
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestKMSObject(t *testing.T) {
	data := sseTestData(sse.ChunkSize + 1)
	for name, mkMeta := range metaModes(t) {
		for _, algorithm := range []types.ServerSideEncryption{types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse} {
			for _, keyID := range []string{"", kms.DefaultKeyID, testKMSKey} {
				t.Run(name+" "+string(algorithm)+" "+keyID, func(t *testing.T) {
					p, _ := newKMSTestPosix(t, mkMeta)
					out, err := putWithKMS(p, "obj", data, s3response.PutObjectInput{
						ServerSideEncryption: algorithm, SSEKMSKeyId: &keyID,
					})
					require.NoError(t, err)
					expectedID := keyID
					if expectedID == "" {
						expectedID = kms.DefaultKeyID
					}
					assert.Equal(t, algorithm, out.ServerSideEncryption)
					assert.Equal(t, expectedID, *out.SSEKMSKeyId)
					assert.Nil(t, out.BucketKeyEnabled)
					assert.Nil(t, out.SSEKMSEncryptionContext)
					assert.NotEqual(t, md5Etag(data), out.ETag)

					file, err := os.ReadFile(p.ObjectPath(sseTestBucket, "obj"))
					require.NoError(t, err)
					assert.False(t, bytes.Contains(file, []byte("plaintext")), "the file has plaintext")

					got, err := getKMSObject(p, "obj")
					require.NoError(t, err)
					assert.True(t, bytes.Equal(data, got), "data differs")
					require.NoError(t, p.meta.DeleteAttribute(sseTestBucket, "obj", ssekey))
					got, err = getKMSObject(p, "obj")
					require.NoError(t, err)
					assert.True(t, bytes.Equal(data, got), "data differs without the attribute")
				})
			}
		}
	}
}

// An object needs the KMS key that it was written with, in any of its versions.
func TestKMSKeyRotation(t *testing.T) {
	p, keys := newKMSTestPosix(t, metaModes(t)["xattr"])
	input := s3response.PutObjectInput{
		ServerSideEncryption: types.ServerSideEncryptionAwsKms, SSEKMSKeyId: aws.String(testKMSKey),
	}
	_, err := putWithKMS(p, "old", []byte("old"), input)
	require.NoError(t, err)

	writeKMSKeys(t, keys, true, testKMSKey, "key-b")
	summary, err := p.ReloadEncryptionKeys()
	require.NoError(t, err)
	assert.Equal(t, strings.Join(p.sseKeys.Keys().IDs(), ", ")+"; KMS keys: key-a, key-b", summary)
	_, err = putWithKMS(p, "new", []byte("new"), input)
	require.NoError(t, err)
	for _, key := range []string{"old", "new"} {
		got, err := getKMSObject(p, key)
		require.NoError(t, err)
		assert.Equal(t, key, string(got))
	}

	writeKMSKeys(t, keys, false, "key-b")
	_, err = p.ReloadEncryptionKeys()
	require.NoError(t, err)
	notFound := s3err.GetKMSKeyNotFoundErr(testKMSKey)
	_, err = getKMSObject(p, "old")
	assert.Equal(t, notFound, err)
	_, err = putWithKMS(p, "old", nil, input)
	assert.Equal(t, notFound, err)
	// what is known without the key is still returned
	head, err := p.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String(sseTestBucket), Key: aws.String("old")})
	require.NoError(t, err)
	assert.Equal(t, testKMSKey, *head.SSEKMSKeyId)

	require.NoError(t, os.WriteFile(keys, nil, 0600))
	_, err = p.ReloadEncryptionKeys()
	assert.ErrorContains(t, err, "still using the KMS keys")
	_, err = putWithKMS(p, "b", nil, s3response.PutObjectInput{
		ServerSideEncryption: types.ServerSideEncryptionAwsKms, SSEKMSKeyId: aws.String("key-b"),
	})
	assert.NoError(t, err)
}

func TestKMSContext(t *testing.T) {
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	const objectARN, bucketARN = "arn:aws:s3:::bucket/dir/obj", "arn:aws:s3:::bucket"
	invalid := func(value string) error {
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContext, value)
	}

	for _, test := range []struct {
		context   string
		bucketKey bool
		expected  string
		err       error
	}{
		{context: ""},
		{context: encode(`{}`)},
		{context: encode(`{"a":"b"}`), expected: `{"a":"b","aws:s3:arn":"` + objectARN + `"}`},
		{context: encode(`{"a":"b"}`), bucketKey: true, expected: `{"a":"b","aws:s3:arn":"` + bucketARN + `"}`},
		{context: encode(`{"aws:s3:arn":"` + objectARN + `"}`), expected: `{"aws:s3:arn":"` + objectARN + `"}`},
		{
			context: encode(`{"aws:s3:arn":"` + bucketARN + `"}`),
			err:     s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContextARN, encode(`{"aws:s3:arn":"`+bucketARN+`"}`)),
		},
		// the JSON of a map is named as it is, and anything else as it came
		{context: encode(`{"a":1}`), err: invalid(`{"a":1}`)},
		{context: encode(`{"a":{"b":"c"}}`), err: invalid(`{"a":{"b":"c"}}`)},
		{context: encode(`["a"]`), err: invalid(encode(`["a"]`))},
		{context: encode(`null`), err: invalid(encode(`null`))},
		{context: encode(`{"a":"b"`), err: invalid(encode(`{"a":"b"`))},
		{context: "not base64", err: invalid("not base64")},
		{context: encode(`{"":"b"}`), err: s3err.GetAPIError(s3err.ErrKMSInvalidEncryptionContext)},
		{context: encode(`{"a":""}`), err: s3err.GetAPIError(s3err.ErrKMSInvalidEncryptionContext)},
	} {
		got, err := kmsContext(test.context, "bucket", "dir/obj", test.bucketKey)
		if test.err != nil {
			assert.Equal(t, test.err, err, test.context)
			continue
		}
		assert.NoError(t, err, test.context)
		assert.Equal(t, test.expected, got, test.context)
	}
}

// The bucket's key and bucket key setting are used as S3 does.
func TestKMSBucketDefault(t *testing.T) {
	p, _ := newKMSTestPosix(t, metaModes(t)["xattr"])
	setDefault := func(algorithm types.ServerSideEncryption, keyID string) {
		t.Helper()
		config := s3response.DefaultBucketEncryption()
		config.Rules[0].ApplyByDefault.SSEAlgorithm = algorithm
		config.Rules[0].ApplyByDefault.KMSMasterKeyID = &keyID
		config.Rules[0].BucketKeyEnabled = true
		b, err := xml.Marshal(config)
		require.NoError(t, err)
		require.NoError(t, p.PutBucketEncryption(context.Background(), sseTestBucket, b))
	}
	const awsKMS, dsse = types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse

	for _, test := range []struct {
		name              string
		bucketAlgorithm   types.ServerSideEncryption
		input             s3response.PutObjectInput
		expectedAlgorithm types.ServerSideEncryption
		expectedKeyID     *string
		expectedBucketKey *bool
	}{
		{"default", awsKMS, s3response.PutObjectInput{},
			awsKMS, aws.String(testKMSKey), aws.Bool(true)},
		{"bucket key turned off", awsKMS, s3response.PutObjectInput{BucketKeyEnabled: aws.Bool(false)},
			awsKMS, aws.String(testKMSKey), nil},
		{"algorithm without key", awsKMS, s3response.PutObjectInput{ServerSideEncryption: awsKMS},
			awsKMS, aws.String(kms.DefaultKeyID), aws.Bool(true)},
		{"SSE-S3", awsKMS, s3response.PutObjectInput{ServerSideEncryption: types.ServerSideEncryptionAes256},
			types.ServerSideEncryptionAes256, nil, nil},
		{"dual layer", dsse, s3response.PutObjectInput{},
			dsse, aws.String(testKMSKey), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			setDefault(test.bucketAlgorithm, testKMSKey)
			out, err := putWithKMS(p, "obj", []byte("data"), test.input)
			require.NoError(t, err)
			assert.Equal(t, test.expectedAlgorithm, out.ServerSideEncryption)
			assert.Equal(t, test.expectedKeyID, out.SSEKMSKeyId)
			assert.Equal(t, test.expectedBucketKey, out.BucketKeyEnabled)
		})
	}

	setDefault(awsKMS, "missing")
	_, err := putWithKMS(p, "obj", nil, s3response.PutObjectInput{})
	assert.Equal(t, s3err.GetKMSKeyNotFoundErr("missing"), err)
}

func TestGetMultipartUploadEncryption(t *testing.T) {
	const awsKMS, dsse, aes256 = types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse, types.ServerSideEncryptionAes256
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newKMSTestPosix(t, mkMeta)

			tests := []struct {
				name              string
				bucketAlgorithm   types.ServerSideEncryption
				input             s3response.CreateMultipartUploadInput
				expectedAlgorithm types.ServerSideEncryption
				expectedKeyID     string
			}{
				{"bucket default", aes256, s3response.CreateMultipartUploadInput{}, aes256, ""},
				{"SSE-S3", awsKMS, s3response.CreateMultipartUploadInput{ServerSideEncryption: aes256}, aes256, ""},
				{"KMS key", aes256, s3response.CreateMultipartUploadInput{ServerSideEncryption: awsKMS, SSEKMSKeyId: aws.String(testKMSKey)},
					awsKMS, testKMSKey},
				{"KMS default key", aes256, s3response.CreateMultipartUploadInput{ServerSideEncryption: dsse}, dsse, kms.DefaultKeyID},
				{"bucket default KMS key", awsKMS, s3response.CreateMultipartUploadInput{}, awsKMS, testKMSKey},
				{"customer key", awsKMS, s3response.CreateMultipartUploadInput{SSECustomerKey: testCustomerKey}, "", ""},
			}
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					rule := &s3response.ServerSideEncryptionDefault{SSEAlgorithm: test.bucketAlgorithm}
					if test.bucketAlgorithm == awsKMS {
						rule.KMSMasterKeyID = aws.String(testKMSKey)
					}
					config, err := xml.Marshal(s3response.ServerSideEncryptionConfiguration{
						Rules: []s3response.ServerSideEncryptionRule{{ApplyByDefault: rule}},
					})
					require.NoError(t, err)
					require.NoError(t, p.PutBucketEncryption(ctx, bucket, config))

					test.input.Bucket, test.input.Key = aws.String(bucket), aws.String(key)
					mp, err := p.CreateMultipartUpload(ctx, test.input)
					require.NoError(t, err)

					algorithm, keyID, err := p.GetMultipartUploadEncryption(ctx, bucket, key, mp.UploadId)
					require.NoError(t, err)
					assert.Equal(t, test.expectedAlgorithm, algorithm)
					assert.Equal(t, test.expectedKeyID, keyID)

					// as CreateMultipartUpload reports it
					assert.Equal(t, mp.ServerSideEncryption, algorithm)
					assert.Equal(t, getString(mp.SSEKMSKeyId), keyID)
				})
			}

			_, _, err := p.GetMultipartUploadEncryption(ctx, bucket, key, "f0f0f0f0-0000-4000-8000-000000000000")
			assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrNoSuchUpload))
			_, _, err = p.GetMultipartUploadEncryption(ctx, "missing-bucket", key, "f0f0f0f0-0000-4000-8000-000000000000")
			assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrNoSuchBucket))
		})
	}

	// a backend that doesn't encrypt doesn't look the upload up
	p := newTestPosix(t, metaModes(t)["xattr"])
	algorithm, keyID, err := p.GetMultipartUploadEncryption(ctx, bucket, key, "missing")
	require.NoError(t, err)
	assert.Empty(t, algorithm)
	assert.Empty(t, keyID)
}

// An upload keeps its encryption while a completion has it, and after it,
// until its object is replaced.
func TestGetMultipartUploadEncryptionOfFinishedUpload(t *testing.T) {
	ctx, bucket, key := context.Background(), sseTestBucket, "obj"
	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newKMSTestPosix(t, mkMeta)
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket, Key: &key,
				ServerSideEncryption: types.ServerSideEncryptionAwsKms, SSEKMSKeyId: aws.String(testKMSKey),
			})
			require.NoError(t, err)
			etag := uploadTestPart(t, p, bucket, key, mp.UploadId, 1, sseTestData(100), "")
			check := func() {
				t.Helper()
				algorithm, keyID, err := p.GetMultipartUploadEncryption(ctx, bucket, key, mp.UploadId)
				require.NoError(t, err)
				assert.Equal(t, types.ServerSideEncryptionAwsKms, algorithm)
				assert.Equal(t, testKMSKey, keyID)
			}

			uploadPath := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))), mp.UploadId)
			claimed := uploadPath + ".0123456789abcdef-1" + inProgressSuffix
			require.NoError(t, os.Rename(p.ObjectPath(bucket, uploadPath), p.ObjectPath(bucket, claimed)))
			require.NoError(t, p.meta.RenameObject(bucket, uploadPath, claimed))
			check()
			require.NoError(t, p.meta.RenameObject(bucket, claimed, uploadPath))
			require.NoError(t, os.Rename(p.ObjectPath(bucket, claimed), p.ObjectPath(bucket, uploadPath)))

			_, _, err = p.CompleteMultipartUpload(ctx, completeTestUploadInput(bucket, key, mp.UploadId,
				[]types.CompletedPart{{ETag: &etag, PartNumber: aws.Int32(1)}}))
			require.NoError(t, err)
			check()

			// the object is the one of this upload only
			other := createTestUpload(t, p, bucket, key, "", "")
			require.NoError(t, p.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &bucket, Key: &key, UploadId: &other}))
			_, _, err = p.GetMultipartUploadEncryption(ctx, bucket, key, other)
			assert.Equal(t, s3err.GetNoSuchUploadErr(other), err)
			_, _, err = p.GetMultipartUploadEncryption(ctx, bucket, "other", mp.UploadId)
			assert.Equal(t, s3err.GetNoSuchUploadErr(mp.UploadId), err)

			_, err = putWithKMS(p, key, sseTestData(10), s3response.PutObjectInput{})
			require.NoError(t, err)
			_, _, err = p.GetMultipartUploadEncryption(ctx, bucket, key, mp.UploadId)
			assert.Equal(t, s3err.GetNoSuchUploadErr(mp.UploadId), err)
		})
	}
}
