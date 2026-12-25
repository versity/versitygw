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

package integration

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/versity/versitygw/s3err"
)

const (
	// defaultKMSKey is the KMS key that is used if neither the request nor
	// the bucket has one.
	defaultKMSKey        = "alias/aws/s3"
	sseCustomerAlgorithm = "AES256"
)

var sseCustomerKey, sseCustomerKeyMD5 = func() (string, string) {
	key := bytes.Repeat([]byte{0x42}, 32)
	return base64.StdEncoding.EncodeToString(key), md5Base64(key)
}()

// objectSSE is how a request wants an object to be encrypted: with a key of
// the gateway, or with the base64 encoded customerKey.
type objectSSE struct {
	algorithm types.ServerSideEncryption
	kmsKeyID  string
	// kmsContext is JSON
	kmsContext string
	// bucketKey is empty if it's not specified
	bucketKey   string
	customerKey string
}

var (
	sseS3        = objectSSE{algorithm: types.ServerSideEncryptionAes256}
	sseKMS       = objectSSE{algorithm: types.ServerSideEncryptionAwsKms, kmsKeyID: defaultKMSKey}
	sseDualLayer = objectSSE{algorithm: types.ServerSideEncryptionAwsKmsDsse, kmsKeyID: defaultKMSKey}
	sseC         = objectSSE{customerKey: sseCustomerKey}
	sseCOtherKey = objectSSE{customerKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x43}, 32))}
)

// forEachSSE runs handler with each way of encrypting an object that the
// tested gateway supports.
func forEachSSE(s *S3Conf, handler func(e objectSSE) error) error {
	supported := []objectSSE{sseS3, sseKMS, sseDualLayer}
	if s.sseKMSKey != "" {
		supported = append(supported,
			objectSSE{algorithm: types.ServerSideEncryptionAwsKms, kmsKeyID: s.sseKMSKey, bucketKey: "true"})
	}
	if s.sseCEnabled() {
		supported = append(supported, sseC)
	}
	for _, e := range supported {
		if err := handler(e); err != nil {
			return fmt.Errorf("%v: %w", e, err)
		}
	}
	return nil
}

func (e objectSSE) String() string {
	if e.customerKey != "" {
		return "SSE-C"
	}
	if e.kmsKeyID != "" {
		return fmt.Sprintf("%s with key %s", e.algorithm, e.kmsKeyID)
	}
	return string(e.algorithm)
}

// context returns the base64 encoded KMS encryption context.
func (e objectSSE) context() string {
	return base64.StdEncoding.EncodeToString([]byte(e.kmsContext))
}

// reportedBucketKey returns what a response has for the bucket key setting,
// which is only there if it's on.
func (e objectSSE) reportedBucketKey() string {
	if e.bucketKey != "true" {
		return ""
	}
	return e.bucketKey
}

// customer returns the algorithm and the MD5 of the customer key, which are
// empty without one.
func (e objectSSE) customer() (algorithm, keyMD5 string) {
	if e.customerKey == "" {
		return "", ""
	}
	key, _ := base64.StdEncoding.DecodeString(e.customerKey)
	return sseCustomerAlgorithm, md5Base64(key)
}

// apply sets the encryption fields that the input of an action has.
func (e objectSSE) apply(input any) {
	setField(input, "ServerSideEncryption", e.algorithm)
	setField(input, "SSEKMSKeyId", getNonEmptyPtr(e.kmsKeyID))
	setField(input, "SSEKMSEncryptionContext", getNonEmptyPtr(e.context()))
	if e.bucketKey != "" {
		setField(input, "BucketKeyEnabled", getPtr(e.bucketKey == "true"))
	}
	e.applyCustomer(input, "SSECustomer")
}

// applyCopySource sets the fields that the input of a copy has for reading a
// source encrypted with e.
func (e objectSSE) applyCopySource(input any) {
	e.applyCustomer(input, "CopySourceSSECustomer")
}

func (e objectSSE) applyCustomer(input any, prefix string) {
	algorithm, keyMD5 := e.customer()
	setField(input, prefix+"Algorithm", getNonEmptyPtr(algorithm))
	setField(input, prefix+"Key", getNonEmptyPtr(e.customerKey))
	setField(input, prefix+"KeyMD5", getNonEmptyPtr(keyMD5))
}

// check checks the encryption fields that the output of an action has.
func (e objectSSE) check(output any) error {
	algorithm, keyMD5 := e.customer()
	return errors.Join(
		checkField(output, "ServerSideEncryption", string(e.algorithm)),
		checkField(output, "SSEKMSKeyId", e.kmsKeyID),
		checkField(output, "SSEKMSEncryptionContext", e.context()),
		checkField(output, "BucketKeyEnabled", e.reportedBucketKey()),
		checkField(output, "SSECustomerAlgorithm", algorithm),
		checkField(output, "SSECustomerKeyMD5", keyMD5),
	)
}

// headers returns the request headers, or POST object fields, for e.
func (e objectSSE) headers() map[string]string {
	algorithm, keyMD5 := e.customer()
	headers := map[string]string{
		"x-amz-server-side-encryption":                    string(e.algorithm),
		"x-amz-server-side-encryption-aws-kms-key-id":     e.kmsKeyID,
		"x-amz-server-side-encryption-context":            e.context(),
		"x-amz-server-side-encryption-bucket-key-enabled": e.bucketKey,
		"x-amz-server-side-encryption-customer-algorithm": algorithm,
		"x-amz-server-side-encryption-customer-key":       e.customerKey,
		"x-amz-server-side-encryption-customer-key-md5":   keyMD5,
	}
	maps.DeleteFunc(headers, func(_, value string) bool { return value == "" })
	return headers
}

// checkHeaders checks the encryption headers of a response.
func (e objectSSE) checkHeaders(h http.Header) error {
	algorithm, keyMD5 := e.customer()
	for name, expected := range map[string]string{
		"x-amz-server-side-encryption":                    string(e.algorithm),
		"x-amz-server-side-encryption-aws-kms-key-id":     e.kmsKeyID,
		"x-amz-server-side-encryption-context":            e.context(),
		"x-amz-server-side-encryption-bucket-key-enabled": e.reportedBucketKey(),
		"x-amz-server-side-encryption-customer-algorithm": algorithm,
		"x-amz-server-side-encryption-customer-key-md5":   keyMD5,
	} {
		if got := h.Get(name); got != expected {
			return fmt.Errorf("expected the %v header to be %q, instead got %q", name, expected, got)
		}
	}
	return nil
}

// checkETag checks the ETag of an object that was uploaded in one request. It
// is the MD5 of the data for SSE-S3, and for nothing else.
func (e objectSSE) checkETag(etag *string, data []byte) error {
	sum := fmt.Sprintf("%q", md5String(data))
	if (getString(etag) == sum) != (e.algorithm == types.ServerSideEncryptionAes256) || len(getString(etag)) != len(sum) {
		return fmt.Errorf("unexpected ETag %v for data with the MD5 %v", getString(etag), sum)
	}
	return nil
}

// md5Base64 returns the MD5 of a customer key the way its header has it.
func md5Base64(key []byte) string {
	sum := md5.Sum(key)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func setField(input any, name string, value any) {
	field := reflect.ValueOf(input).Elem().FieldByName(name)
	if field.IsValid() {
		field.Set(reflect.ValueOf(value))
	}
}

// checkField checks a field, or what it points to, if output has it.
func checkField(output any, name, expected string) error {
	field := reflect.ValueOf(output).Elem().FieldByName(name)
	if !field.IsValid() {
		return nil
	}
	var got string
	if value := reflect.Indirect(field); value.IsValid() {
		got = fmt.Sprint(value.Interface())
	}
	if got != expected {
		return fmt.Errorf("expected %s of %T to be %q, instead got %q", name, output, expected, got)
	}
	return nil
}

// sseObjectSizes are the sizes around those of the chunks and the blocks the
// data is stored in.
var sseObjectSizes = []int64{0, 1, 4096, 64<<10 - 1, 64 << 10, 64<<10 + 1, 300_000}

// checkObjectSSE checks an object encrypted with e: what HEAD tells, and what
// GET returns of data, whole and in ranges.
func checkObjectSSE(client *s3.Client, bucket, key, versionId string, data []byte, e objectSSE) error {
	size := int64(len(data))
	headInput := &s3.HeadObjectInput{Bucket: &bucket, Key: &key, VersionId: getNonEmptyPtr(versionId)}
	e.apply(headInput)
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	head, err := client.HeadObject(ctx, headInput)
	cancel()
	if err != nil {
		return fmt.Errorf("head %v: %w", key, err)
	}
	if err := e.check(head); err != nil {
		return err
	}
	if aws.ToInt64(head.ContentLength) != size {
		return fmt.Errorf("head %v: expected the size to be %v, instead got %v", key, size, aws.ToInt64(head.ContentLength))
	}

	for _, r := range [][2]int64{
		{0, size},
		{0, 1},
		{size - 1, size},
		{size / 3, size / 2},
		{64<<10 - 1, 64<<10 + 1},
		{64 << 10, 128 << 10},
		{128<<10 - 10, size},
	} {
		if r[0] < 0 || r[0] >= r[1] || r[1] > size {
			continue
		}
		input := &s3.GetObjectInput{Range: getPtr(fmt.Sprintf("bytes=%d-%d", r[0], r[1]-1))}
		if err := checkGetObjectSSE(client, bucket, key, versionId, input, data[r[0]:r[1]], e); err != nil {
			return err
		}
	}
	if err := checkGetObjectSSE(client, bucket, key, versionId, &s3.GetObjectInput{}, data, e); err != nil {
		return err
	}
	if size == 0 {
		return nil
	}

	// ranges without an end, or with one after the data
	half := size / 2
	for _, r := range []string{
		fmt.Sprintf("bytes=%d-", half),
		fmt.Sprintf("bytes=-%d", size-half),
		fmt.Sprintf("bytes=%d-%d", half, size+1000),
	} {
		err := checkGetObjectSSE(client, bucket, key, versionId, &s3.GetObjectInput{Range: &r}, data[half:], e)
		if err != nil {
			return err
		}
	}
	headInput.Range = getPtr(fmt.Sprintf("bytes=%d-", half))
	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	head, err = client.HeadObject(ctx, headInput)
	cancel()
	if err != nil {
		return fmt.Errorf("head %v, range %q: %w", key, *headInput.Range, err)
	}
	if aws.ToInt64(head.ContentLength) != size-half {
		return fmt.Errorf("head %v, range %q: expected the length to be %v, instead got %v",
			key, *headInput.Range, size-half, aws.ToInt64(head.ContentLength))
	}

	// more is stored than the data, which a range can't reach
	input := &s3.GetObjectInput{Bucket: &bucket, Key: &key, VersionId: getNonEmptyPtr(versionId),
		Range: getPtr(fmt.Sprintf("bytes=%d-", size))}
	e.apply(input)
	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	_, err = client.GetObject(ctx, input)
	cancel()
	if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidRange)); err != nil {
		return fmt.Errorf("get %v, range %q: %w", key, *input.Range, err)
	}
	return nil
}

// checkGetObjectSSE checks that input gets the expected data of an object
// encrypted with e.
func checkGetObjectSSE(client *s3.Client, bucket, key, versionId string, input *s3.GetObjectInput, expected []byte, e objectSSE) error {
	input.Bucket, input.Key, input.VersionId = &bucket, &key, getNonEmptyPtr(versionId)
	e.apply(input)
	desc := fmt.Sprintf("get %v, range %q, part %v", key, getString(input.Range), aws.ToInt32(input.PartNumber))

	ctx, cancel := context.WithTimeout(context.Background(), longTimeout)
	defer cancel()
	out, err := client.GetObject(ctx, input)
	if err != nil {
		return fmt.Errorf("%s: %w", desc, err)
	}
	defer out.Body.Close()
	if err := e.check(out); err != nil {
		return fmt.Errorf("%s: %w", desc, err)
	}
	if aws.ToInt64(out.ContentLength) != int64(len(expected)) {
		return fmt.Errorf("%s: expected the length to be %v, instead got %v", desc, len(expected), aws.ToInt64(out.ContentLength))
	}
	got, err := io.ReadAll(out.Body)
	if err != nil {
		return fmt.Errorf("%s: %w", desc, err)
	}
	if !bytes.Equal(got, expected) {
		return fmt.Errorf("%s: the data differs from the uploaded data", desc)
	}
	return nil
}

// putObjectSSE uploads size random bytes to an object encrypted with e.
func putObjectSSE(client *s3.Client, bucket, key string, size int64, e objectSSE) (*putObjectOutput, error) {
	input := &s3.PutObjectInput{Bucket: &bucket, Key: &key}
	e.apply(input)
	return putObjectWithData(size, input, client)
}

// putObjectsSSE uploads an object for each way of encrypting it and size, and
// returns what they are listed as.
func putObjectsSSE(s *S3Conf, client *s3.Client, bucket string) ([]types.Object, error) {
	var objects []types.Object
	for _, size := range sseObjectSizes {
		err := forEachSSE(s, func(e objectSSE) error {
			key := fmt.Sprintf("my-obj-%03d", len(objects))
			out, err := putObjectSSE(client, bucket, key, size, e)
			if err != nil {
				return err
			}
			objects = append(objects, types.Object{
				Key:          &key,
				ETag:         out.res.ETag,
				Size:         &size,
				StorageClass: types.ObjectStorageClassStandard,
			})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return objects, nil
}

// copyObjectSSE copies an object encrypted with src to one encrypted with dst.
func copyObjectSSE(client *s3.Client, bucket, srcKey, dstKey string, src, dst objectSSE) (*s3.CopyObjectOutput, error) {
	input := &s3.CopyObjectInput{Bucket: &bucket, Key: &dstKey, CopySource: getPtr(bucket + "/" + srcKey)}
	src.applyCopySource(input)
	dst.apply(input)
	ctx, cancel := context.WithTimeout(context.Background(), longTimeout)
	defer cancel()
	return client.CopyObject(ctx, input)
}

type sseCInvalidCase struct {
	algorithm, key, keyMD5 *string
	err                    s3err.S3Error
}

// sseCInvalidCases are customer key headers that are refused, in the order
// they are checked in: what is missing, the MD5, the algorithm, the key size.
func sseCInvalidCases() []sseCInvalidCase {
	algorithm, aes128 := getPtr(sseCustomerAlgorithm), getPtr("AES128")
	shortKey := bytes.Repeat([]byte{0x42}, 16)
	shortKeyB64, shortKeyMD5 := getPtr(base64.StdEncoding.EncodeToString(shortKey)), getPtr(md5Base64(shortKey))
	wrongMD5 := getPtr(base64.StdEncoding.EncodeToString(make([]byte, 16)))
	invalid := func(arg s3err.InvalidArgErrorCode, value string) s3err.S3Error {
		return s3err.GetInvalidArgumentErr(arg, value)
	}
	return []sseCInvalidCase{
		{algorithm: algorithm, err: invalid(s3err.InvalidArgSSECMissingKey, "")},
		{key: &sseCustomerKey, err: invalid(s3err.InvalidArgSSECMissingAlgorithm, "")},
		{keyMD5: &sseCustomerKeyMD5, err: invalid(s3err.InvalidArgSSECMissingAlgorithm, "")},
		{key: &sseCustomerKey, keyMD5: &sseCustomerKeyMD5, err: invalid(s3err.InvalidArgSSECMissingAlgorithm, "")},
		{algorithm: algorithm, key: &sseCustomerKey, err: invalid(s3err.InvalidArgSSECMissingKeyMD5, "")},
		{algorithm: algorithm, key: &sseCustomerKey, keyMD5: wrongMD5, err: invalid(s3err.InvalidArgSSECKeyMD5Mismatch, "")},
		{algorithm: algorithm, key: getPtr("not base64"), keyMD5: &sseCustomerKeyMD5, err: invalid(s3err.InvalidArgSSECKeyMD5Mismatch, "")},
		{algorithm: algorithm, key: shortKeyB64, keyMD5: &sseCustomerKeyMD5, err: invalid(s3err.InvalidArgSSECKeyMD5Mismatch, "")},
		{algorithm: aes128, key: &sseCustomerKey, keyMD5: wrongMD5, err: invalid(s3err.InvalidArgSSECKeyMD5Mismatch, "")},
		{algorithm: aes128, key: &sseCustomerKey, keyMD5: &sseCustomerKeyMD5, err: invalid(s3err.InvalidArgSSECInvalidAlgorithm, "AES128")},
		{algorithm: aes128, key: shortKeyB64, keyMD5: shortKeyMD5, err: invalid(s3err.InvalidArgSSECInvalidAlgorithm, "AES128")},
		{algorithm: algorithm, key: shortKeyB64, keyMD5: shortKeyMD5, err: invalid(s3err.InvalidArgSSECInvalidKey, "")},
	}
}

// sseCKeyCase is a request for key with customer keys that don't fit, and the
// error for it.
type sseCKeyCase struct {
	key string
	sse objectSSE
	err s3err.S3Error
}

// sseCReadCases uploads the objects that are read with customer keys that
// don't fit. mismatch is the error of the action for another key.
func sseCReadCases(client *s3.Client, bucket string, mismatch s3err.ErrorCode) ([]sseCKeyCase, error) {
	objects := map[string]objectSSE{"sse-c-obj": sseC, "sse-c-dir/": sseC, "plain-obj": sseS3, "kms-obj": sseKMS}
	for key, e := range objects {
		if _, err := putObjectSSE(client, bucket, key, objDataLen(key, 1000), e); err != nil {
			return nil, err
		}
	}
	return []sseCKeyCase{
		{"sse-c-obj", objectSSE{}, s3err.GetAPIError(s3err.ErrSSECKeyRequired)},
		{"sse-c-obj", sseCOtherKey, s3err.GetAPIError(mismatch)},
		{"sse-c-dir/", objectSSE{}, s3err.GetAPIError(s3err.ErrSSECKeyRequired)},
		{"sse-c-dir/", sseCOtherKey, s3err.GetAPIError(mismatch)},
		{"plain-obj", sseC, s3err.GetAPIError(s3err.ErrSSECNotApplicable)},
		{"kms-obj", sseC, s3err.GetAPIError(s3err.ErrSSECNotApplicable)},
	}, nil
}

// checkSSECUploadKeys checks the errors of an action that uploads a part for
// customer keys other than the one of the upload.
func checkSSECUploadKeys(client *s3.Client, bucket string, action func(ctx context.Context, key, uploadId string, e objectSSE) error) error {
	for _, test := range []struct {
		upload, part objectSSE
		err          s3err.ErrorCode
	}{
		{sseC, objectSSE{}, s3err.ErrSSECUploadKeyRequired},
		{sseC, sseCOtherKey, s3err.ErrSSECKeyMismatch},
		{sseS3, sseC, s3err.ErrSSECUploadKeyRequired},
	} {
		mp, err := createMp(client, bucket, "my-obj", withSSE(test.upload))
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		err = action(ctx, "my-obj", *mp.UploadId, test.part)
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(test.err)); err != nil {
			return fmt.Errorf("%v upload: %w", test.upload, err)
		}
	}
	return nil
}

// blockSSEC makes a bucket refuse the uploads with a customer key.
func blockSSEC(client *s3.Client, bucket string) error {
	return putBucketEncryption(client, bucket,
		encryptionRule(types.ServerSideEncryptionAes256, "", false, types.EncryptionTypeSseC))
}

type sseInvalidCase struct {
	headers map[string]string
	err     s3err.S3Error
}

// sseInvalidCases are headers, and POST object fields, that can't choose the
// encryption of a new object. With encryption enabled, it sets a default KMS key
// for the bucket that doesn't exist.
func sseInvalidCases(s *S3Conf, client *s3.Client, bucket string) ([]sseInvalidCase, error) {
	invalidMethod := func(method string) sseInvalidCase {
		return sseInvalidCase{
			headers: map[string]string{"x-amz-server-side-encryption": method},
			err:     s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEInvalidEncryptionMethod, method),
		}
	}
	// a customer key with an encryption method is refused on any connection
	customerKey := sseC.headers()
	customerKey["x-amz-server-side-encryption"] = "AES256"
	cases := []sseInvalidCase{
		{
			headers: customerKey,
			err:     s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECIncompatibleEncryption, "AES256"),
		},
		invalidMethod("aes256"),
		invalidMethod("AES128"),
		invalidMethod("aws:fsx"),
		{
			headers: map[string]string{"x-amz-server-side-encryption-aws-kms-key-id": "key"},
			err:     s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEKMSRequiresMethod, ""),
		},
		{
			headers: map[string]string{
				"x-amz-server-side-encryption":                "AES256",
				"x-amz-server-side-encryption-aws-kms-key-id": "key",
			},
			err: s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEKMSRequiresMethod, "AES256"),
		},
		{
			headers: map[string]string{
				"x-amz-server-side-encryption":         "AES256",
				"x-amz-server-side-encryption-context": "e30=",
			},
			err: s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEKMSRequiresMethod, "AES256"),
		},
		{
			headers: map[string]string{"x-amz-server-side-encryption-bucket-key-enabled": "maybe"},
			err:     s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEBucketKeyEnabled, ""),
		},
	}
	if !s.sseEnabled {
		return cases, nil
	}

	const missingKey = "missing-key"
	err := putBucketEncryption(client, bucket,
		encryptionRule(types.ServerSideEncryptionAwsKms, missingKey, false, types.EncryptionTypeNone))
	if err != nil {
		return nil, err
	}
	cases = append(cases,
		sseInvalidCase{err: s3err.GetKMSKeyNotFoundErr(missingKey)},
		sseInvalidCase{
			headers: map[string]string{
				"x-amz-server-side-encryption":         "aws:kms",
				"x-amz-server-side-encryption-context": "not base64",
			},
			err: s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContext, "not base64"),
		})
	for _, algorithm := range []types.ServerSideEncryption{types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse} {
		e := objectSSE{algorithm: algorithm, kmsKeyID: "other-missing-key"}
		cases = append(cases, sseInvalidCase{e.headers(), s3err.GetKMSKeyNotFoundErr(e.kmsKeyID)})
		for _, kmsContext := range []string{"not JSON", "null", `["a"]`, `{"a":1}`, `{"a":{"b":"c"}}`} {
			e := objectSSE{algorithm: algorithm, kmsContext: kmsContext}
			// the error has the JSON of an object, and the header otherwise
			value := e.context()
			if strings.HasPrefix(kmsContext, "{") {
				value = kmsContext
			}
			cases = append(cases, sseInvalidCase{e.headers(), s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContext, value)})
		}
		for _, kmsContext := range []string{`{"":"b"}`, `{"a":""}`} {
			e := objectSSE{algorithm: algorithm, kmsContext: kmsContext}
			cases = append(cases, sseInvalidCase{e.headers(), s3err.GetAPIError(s3err.ErrKMSInvalidEncryptionContext)})
		}
		e = objectSSE{algorithm: algorithm, kmsContext: `{"aws:s3:arn":"arn:aws:s3:::other/my-obj"}`}
		cases = append(cases, sseInvalidCase{e.headers(), s3err.GetInvalidArgumentErr(s3err.InvalidArgKMSContextARN, e.context())})
	}
	return cases, nil
}

// checkSSEKMSBucketDefaults checks how the configuration of a bucket completes
// what a request asks for. write writes an object and checks the response.
func checkSSEKMSBucketDefaults(s *S3Conf, client *s3.Client, bucket string, write func(request, expected objectSSE) error) error {
	const kms, dsse = types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	withBucketKey := func(e objectSSE) objectSSE {
		e.bucketKey = "true"
		return e
	}

	type request struct{ request, expected objectSSE }
	for _, test := range []struct {
		algorithm types.ServerSideEncryption
		keyID     string
		bucketKey bool
		requests  []request
	}{
		{kms, s.sseKMSKey, true, []request{
			{objectSSE{}, objectSSE{algorithm: kms, kmsKeyID: s.sseKMSKey, bucketKey: "true"}},
			{objectSSE{bucketKey: "false"}, objectSSE{algorithm: kms, kmsKeyID: s.sseKMSKey}},
			// the key of the bucket is only for its own algorithm
			{objectSSE{algorithm: kms}, withBucketKey(sseKMS)},
			{objectSSE{algorithm: dsse}, sseDualLayer},
			{sseS3, sseS3},
		}},
		{kms, "", false, []request{
			{objectSSE{}, sseKMS},
			{objectSSE{bucketKey: "true"}, withBucketKey(sseKMS)},
			{objectSSE{algorithm: kms, kmsKeyID: s.sseKMSKey}, objectSSE{algorithm: kms, kmsKeyID: s.sseKMSKey}},
		}},
		{dsse, s.sseKMSKey, true, []request{
			{objectSSE{}, objectSSE{algorithm: dsse, kmsKeyID: s.sseKMSKey}},
			{objectSSE{bucketKey: "true"}, objectSSE{algorithm: dsse, kmsKeyID: s.sseKMSKey}},
			{objectSSE{algorithm: kms}, withBucketKey(sseKMS)},
		}},
		{types.ServerSideEncryptionAes256, "", true, []request{
			{objectSSE{}, sseS3},
			{objectSSE{algorithm: kms}, withBucketKey(sseKMS)},
		}},
	} {
		rule := encryptionRule(test.algorithm, test.keyID, test.bucketKey, types.EncryptionTypeNone)
		if err := putBucketEncryption(client, bucket, rule); err != nil {
			return err
		}
		for _, r := range test.requests {
			if err := write(r.request, r.expected); err != nil {
				return fmt.Errorf("bucket with %v, request with %+v: %w", sprintEncryptionRules(rule), r.request, err)
			}
		}
	}
	return nil
}

// checkSSEKMSContexts checks the encryption context that the response of an
// action that writes key has. write is as for checkSSEKMSBucketDefaults.
func checkSSEKMSContexts(bucket, key string, write func(request, expected objectSSE) error) error {
	const kms, dsse = types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	bucketARN := "arn:aws:s3:::" + bucket
	objectARN := bucketARN + "/" + key
	for _, test := range []struct {
		algorithm                    types.ServerSideEncryption
		context, bucketKey, expected string
	}{
		{kms, `{}`, "", ""},
		{kms, `{"a":"b"}`, "", fmt.Sprintf(`{"a":"b","aws:s3:arn":%q}`, objectARN)},
		{kms, `{"a":"b"}`, "true", fmt.Sprintf(`{"a":"b","aws:s3:arn":%q}`, bucketARN)},
		{kms, fmt.Sprintf(`{"aws:s3:arn":%q}`, objectARN), "", fmt.Sprintf(`{"aws:s3:arn":%q}`, objectARN)},
		{dsse, `{}`, "", ""},
		{dsse, `{"a":"b"}`, "", fmt.Sprintf(`{"a":"b","aws:s3:arn":%q}`, objectARN)},
		// a dual layer encryption has no bucket key
		{dsse, `{"a":"b"}`, "true", fmt.Sprintf(`{"a":"b","aws:s3:arn":%q}`, objectARN)},
	} {
		request := objectSSE{algorithm: test.algorithm, kmsKeyID: defaultKMSKey, kmsContext: test.context, bucketKey: test.bucketKey}
		expected := request
		expected.kmsContext = test.expected
		if test.algorithm == dsse {
			expected.bucketKey = ""
		}
		if err := write(request, expected); err != nil {
			return fmt.Errorf("%v, context %v, bucket key %q: %w", test.algorithm, test.context, test.bucketKey, err)
		}
	}
	return nil
}

// checkInvalidSSEHeaders checks the errors of an action that writes an object
// for headers that can't choose its encryption.
func checkInvalidSSEHeaders(s *S3Conf, client *s3.Client, bucket string, action func(ctx context.Context, opts ...func(*s3.Options)) error) error {
	cases, err := sseInvalidCases(s, client, bucket)
	if err != nil {
		return err
	}
	for _, test := range cases {
		var opts []func(*s3.Options)
		for name, value := range test.headers {
			opts = append(opts, withRequestHeader(name, value))
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		err := action(ctx, opts...)
		cancel()
		if err := checkApiErr(err, test.err); err != nil {
			return fmt.Errorf("%v: %w", test.headers, err)
		}
	}
	return nil
}

// postObjectSSE uploads data to my-obj with a form that has the encryption
// fields. The form is signed by usr, or by root if it is empty.
func postObjectSSE(s *S3Conf, usr user, bucket string, data []byte, fields map[string]string) (*http.Response, error) {
	var conditions []any
	for name, value := range fields {
		conditions = append(conditions, []any{"eq", "$" + name, value})
	}
	return sendPostObject(PostRequestConfig{
		bucket:           bucket,
		key:              "my-obj",
		access:           usr.access,
		secret:           usr.secret,
		s3Conf:           s,
		fileContent:      data,
		policyConditions: conditions,
		extraFields:      fields,
	})
}

// checkPostObjectSSE uploads data with a form that asks for request, and checks
// that the object is encrypted as expected.
func checkPostObjectSSE(s *S3Conf, client *s3.Client, bucket string, data []byte, request, expected objectSSE) error {
	resp, err := postObjectSSE(s, user{}, bucket, data, request.headers())
	if err != nil {
		return err
	}
	if err := checkPostObjectSuccess(resp); err != nil {
		return err
	}
	if err := expected.checkHeaders(resp.Header); err != nil {
		return err
	}
	return checkObjectSSE(client, bucket, "my-obj", "", data, expected)
}

// checkSSENotImplemented checks that a gateway without encryption keys
// refuses to encrypt what write uploads.
func checkSSENotImplemented(write func(e objectSSE) error) error {
	for _, method := range []types.ServerSideEncryption{
		types.ServerSideEncryptionAes256,
		types.ServerSideEncryptionAwsKms,
		types.ServerSideEncryptionAwsKmsDsse,
	} {
		e := objectSSE{algorithm: method}
		if err := checkApiErr(write(e), s3err.GetAPIError(s3err.ErrNotImplemented)); err != nil {
			return fmt.Errorf("%v: %w", e, err)
		}
	}
	return nil
}

// objectChecksum returns the checksum of an object: the one of its data, or
// for a composite one, the one of the checksums of its parts.
func objectChecksum(algo types.ChecksumAlgorithm, t types.ChecksumType, parts []types.Part, data ...[]byte) (string, error) {
	hasher, err := NewHasher(algo)
	if err != nil {
		return "", err
	}
	if t != types.ChecksumTypeComposite {
		hasher.Write(bytes.Join(data, nil))
		return base64.StdEncoding.EncodeToString(hasher.Sum(nil)), nil
	}
	for _, part := range parts {
		if err := processCompositeChecksum(hasher, getString(getPartChecksum(part, algo))); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s-%d", base64.StdEncoding.EncodeToString(hasher.Sum(nil)), len(parts)), nil
}

// checkHeadChecksumSSE checks the checksum that HEAD reports for an object
// encrypted with e.
func checkHeadChecksumSSE(client *s3.Client, bucket, key string, e objectSSE, algo types.ChecksumAlgorithm, expected string) error {
	input := &s3.HeadObjectInput{Bucket: &bucket, Key: &key, ChecksumMode: types.ChecksumModeEnabled}
	e.apply(input)
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	out, err := client.HeadObject(ctx, input)
	if err != nil {
		return err
	}
	if got := getString(getHeadObjectChecksum(out, algo)); got != expected {
		return fmt.Errorf("expected the %v checksum of %v to be %v, instead got %v", algo, key, expected, got)
	}
	return nil
}

// checkUnsupportedSSEHeaders checks that an action that doesn't choose the
// encryption of an object refuses the headers that would. checkErr is
// checkApiErr, or checkHeadApiErr for a HEAD request.
func checkUnsupportedSSEHeaders(checkErr func(error, s3err.S3Error) error, action func(ctx context.Context, opts ...func(*s3.Options)) error) error {
	for _, header := range [][2]string{
		{"x-amz-server-side-encryption", "AES256"},
		{"x-amz-server-side-encryption-aws-kms-key-id", "key"},
		{"x-amz-server-side-encryption-context", "e30="},
		{"x-amz-server-side-encryption-bucket-key-enabled", "true"},
	} {
		name, value := header[0], header[1]
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		err := action(ctx, withRequestHeader(name, value))
		cancel()
		if err := checkErr(err, s3err.GetUnsupportedHeaderErr(name, value)); err != nil {
			return fmt.Errorf("%v: %w", name, err)
		}
	}
	return nil
}

// The condition keys of a bucket policy for the encryption of an upload.
const (
	sseConditionKey         = "s3:x-amz-server-side-encryption"
	sseKMSKeyIDConditionKey = "s3:x-amz-server-side-encryption-aws-kms-key-id"
	sseCustomerConditionKey = "s3:x-amz-server-side-encryption-customer-algorithm"
)

// ssePolicyCase is an upload into a bucket with a default encryption, and
// whether a bucket policy denies it.
type ssePolicyCase struct {
	// bucket is the default encryption of the bucket, AES256 if it is empty
	bucket objectSSE
	// request is what the upload asks for, or what its multipart upload was
	// created with
	request objectSSE
	// denied is for a request that asks for the encryption itself, and
	// partDenied for one that has it from its multipart upload
	denied, partDenied bool
}

// ssePolicyTest is the condition of a statement that denies s3:PutObject, and
// the uploads to check it with.
type ssePolicyTest struct {
	condition string
	cases     []ssePolicyCase
}

// ssePolicyTests returns the encryption conditions that the tested gateway
// can be checked with.
func ssePolicyTests(s *S3Conf) []ssePolicyTest {
	const kms, dsse = types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	none, kmsBucket := objectSSE{}, objectSSE{algorithm: kms}

	tests := []ssePolicyTest{
		{
			// the request has to ask for aws:kms
			condition: fmt.Sprintf(`{"StringNotEquals":{%q:"aws:kms"}}`, sseConditionKey),
			cases: []ssePolicyCase{
				{request: sseKMS},
				{request: sseS3, denied: true, partDenied: true},
				{request: sseDualLayer, denied: true, partDenied: true},
				{request: sseC, denied: true, partDenied: true},
				{request: none, denied: true, partDenied: true},
				// the algorithm of the bucket isn't one that the request
				// asks for, but it is the one of the multipart upload
				{bucket: kmsBucket, request: none, denied: true},
			},
		},
		{
			// the request has to ask for an encryption
			condition: fmt.Sprintf(`{"Null":{%q:"true"}}`, sseConditionKey),
			cases: []ssePolicyCase{
				{request: sseS3},
				{request: sseDualLayer},
				{request: sseC, denied: true, partDenied: true},
				{request: none, denied: true},
			},
		},
		{
			// the object can't be encrypted with the default KMS key
			condition: fmt.Sprintf(`{"StringEquals":{%q:%q}}`, sseKMSKeyIDConditionKey, defaultKMSKey),
			cases: []ssePolicyCase{
				{request: sseKMS, denied: true, partDenied: true},
				{request: sseDualLayer, denied: true, partDenied: true},
				{request: objectSSE{algorithm: kms}, denied: true, partDenied: true},
				{request: sseS3},
				{request: sseC},
				{request: none},
				// without an encryption of its own, the request has the
				// key of the bucket
				{bucket: kmsBucket, request: none, denied: true, partDenied: true},
				{bucket: kmsBucket, request: sseS3},
				{bucket: kmsBucket, request: sseC},
			},
		},
		{
			// the request can't have a key of its own
			condition: fmt.Sprintf(`{"Null":{%q:"false"}}`, sseCustomerConditionKey),
			cases: []ssePolicyCase{
				{request: sseC, denied: true, partDenied: true},
				{request: sseS3},
				{request: sseKMS},
				{request: none},
			},
		},
	}
	if s.sseKMSKey == "" {
		return tests
	}

	key := objectSSE{algorithm: kms, kmsKeyID: s.sseKMSKey}
	dsseKey := objectSSE{algorithm: dsse, kmsKeyID: s.sseKMSKey}
	return append(tests, ssePolicyTest{
		// the object has to be encrypted with the KMS key of the gateway
		condition: fmt.Sprintf(`{"StringNotEquals":{%q:%q}}`, sseKMSKeyIDConditionKey, s.sseKMSKey),
		cases: []ssePolicyCase{
			{request: key},
			{request: dsseKey},
			{request: sseKMS, denied: true, partDenied: true},
			{request: sseS3, denied: true, partDenied: true},
			{request: none, denied: true, partDenied: true},
			{bucket: key, request: none},
			{bucket: dsseKey, request: none},
			// the key of the bucket is only for a request without an
			// encryption of its own
			{bucket: key, request: objectSSE{algorithm: kms}, denied: true, partDenied: true},
			{bucket: key, request: sseS3, denied: true, partDenied: true},
			{bucket: key, request: sseC, denied: true, partDenied: true},
		},
	})
}

// ssePolicyUser is a user with a policy that denies uploads by their
// encryption.
type ssePolicyUser struct {
	user   user
	client *s3.Client
	// deny puts the policy, which allows the user every action and denies
	// s3:PutObject under condition
	deny func(condition json.RawMessage) error
	// denied returns the error of a denied upload of key
	denied func(key string) s3err.S3Error
}

// newSSEBucketPolicyUser returns a new user that the policy of bucket denies
// uploads.
func newSSEBucketPolicyUser(s *S3Conf, bucket string) (ssePolicyUser, error) {
	testuser := getUser("user")
	if err := createUsers(s, []user{testuser}); err != nil {
		return ssePolicyUser{}, err
	}
	return ssePolicyUser{
		user:   testuser,
		client: s.getUserClient(testuser),
		deny: func(condition json.RawMessage) error {
			return putBucketPolicyDoc(s, bucket,
				bucketStatement{
					Effect:    "Allow",
					Principal: testuser.access,
					Action:    "s3:*",
					Resource:  []string{bucketArn(bucket), objectsArn(bucket)},
				},
				bucketStatement{
					Effect:    "Deny",
					Principal: testuser.access,
					Action:    "s3:PutObject",
					Resource:  objectsArn(bucket),
					Condition: condition,
				})
		},
		denied: func(key string) s3err.S3Error {
			return wantExplicitResourceDeny(testuser.access, "s3:PutObject", objectArn(bucket, key))
		},
	}, nil
}

// ssePolicyUpload is an upload that a user sends for an object encrypted with
// sse. For an action on a multipart upload, it is one that was created with
// sse and has parts.
type ssePolicyUpload struct {
	user     user
	client   *s3.Client
	key      string
	uploadId string
	parts    []types.Part
	sse      objectSSE
}

// checkSSEPolicyConditions checks which uploads of a user a bucket policy
// denies by their encryption. upload sends the request of the action; if
// multipart is set, the action is one on a multipart upload.
func checkSSEPolicyConditions(s *S3Conf, client *s3.Client, bucket string, multipart bool, upload func(u ssePolicyUpload) error) error {
	usr, err := newSSEBucketPolicyUser(s, bucket)
	if err != nil {
		return err
	}
	return checkSSEPolicyUser(s, client, bucket, usr, multipart, upload)
}

// checkSSEPolicyUser is checkSSEPolicyConditions for the policy of usr.
func checkSSEPolicyUser(s *S3Conf, client *s3.Client, bucket string, usr ssePolicyUser, multipart bool, upload func(u ssePolicyUpload) error) error {
	u := ssePolicyUpload{user: usr.user, client: usr.client, key: "my-obj"}

	for _, test := range ssePolicyTests(s) {
		if err := usr.deny(json.RawMessage(test.condition)); err != nil {
			return fmt.Errorf("policy condition %v: %w", test.condition, err)
		}
		for _, c := range test.cases {
			if c.request.customerKey != "" && !s.sseCEnabled() {
				continue
			}
			rule := defaultEncryptionRule()
			if c.bucket.algorithm != "" {
				rule = encryptionRule(c.bucket.algorithm, c.bucket.kmsKeyID, false, types.EncryptionTypeNone)
			}
			if err := putBucketEncryption(client, bucket, rule); err != nil {
				return err
			}

			u.sse = c.request
			expectDenied := c.denied
			if multipart {
				var err error
				u.uploadId, u.parts, _, err = uploadPartsWithData(client, bucket, u.key, []int64{100}, withSSE(c.request))
				if err != nil {
					return err
				}
				expectDenied = c.partDenied
			}

			err := upload(u)
			if expectDenied {
				err = checkApiErr(err, usr.denied(u.key))
			}
			if err != nil {
				return fmt.Errorf("policy condition %v, bucket with %v, request with %+v: %w",
					test.condition, sprintEncryptionRules(rule), c.request, err)
			}
		}
	}
	if !multipart {
		return nil
	}

	// a multipart upload that doesn't exist has no encryption for the policy
	u.uploadId, u.sse = uuid.NewString(), objectSSE{}
	for _, test := range []struct {
		null     string
		expected s3err.S3Error
	}{
		{"true", usr.denied(u.key)},
		{"false", s3err.GetAPIError(s3err.ErrNoSuchUpload)},
	} {
		condition := fmt.Sprintf(`{"Null":{%q:%q}}`, sseConditionKey, test.null)
		if err := usr.deny(json.RawMessage(condition)); err != nil {
			return err
		}
		if err := checkApiErr(upload(u), test.expected); err != nil {
			return fmt.Errorf("policy condition %v, upload that doesn't exist: %w", condition, err)
		}
	}
	return nil
}

// uploadPartSSE uploads a part of a multipart upload that is encrypted with e.
func uploadPartSSE(client *s3.Client, bucket, key, uploadId string, partNumber int32, e objectSSE) error {
	input := &s3.UploadPartInput{
		Bucket:     &bucket,
		Key:        &key,
		UploadId:   &uploadId,
		PartNumber: &partNumber,
		Body:       bytes.NewReader([]byte("data")),
	}
	e.apply(input)
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	_, err := client.UploadPart(ctx, input)
	return err
}

// encryptionRule returns a complete bucket encryption rule, the way the
// gateway reports it. An empty kmsKeyID is left out.
func encryptionRule(algo types.ServerSideEncryption, kmsKeyID string, bucketKey bool, blocked types.EncryptionType) types.ServerSideEncryptionRule {
	return types.ServerSideEncryptionRule{
		ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
			SSEAlgorithm:   algo,
			KMSMasterKeyID: getNonEmptyPtr(kmsKeyID),
		},
		BucketKeyEnabled: &bucketKey,
		BlockedEncryptionTypes: &types.BlockedEncryptionTypes{
			EncryptionType: []types.EncryptionType{blocked},
		},
	}
}

// defaultEncryptionRule is the rule of a bucket with no configuration.
func defaultEncryptionRule() types.ServerSideEncryptionRule {
	return encryptionRule(types.ServerSideEncryptionAes256, "", false, types.EncryptionTypeNone)
}

func putBucketEncryption(client *s3.Client, bucket string, rules ...types.ServerSideEncryptionRule) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	_, err := client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
		Bucket: &bucket,
		ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
			Rules: rules,
		},
	})
	return err
}

func deleteBucketEncryption(client *s3.Client, bucket string) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	_, err := client.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{
		Bucket: &bucket,
	})
	return err
}

// checkBucketEncryption checks that the bucket's configuration is exactly
// the expected rule.
func checkBucketEncryption(client *s3.Client, bucket string, expected types.ServerSideEncryptionRule) error {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	out, err := client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{
		Bucket: &bucket,
	})
	if err != nil {
		return err
	}

	if out.ServerSideEncryptionConfiguration == nil {
		return fmt.Errorf("expected a non nil bucket encryption configuration")
	}
	if got := out.ServerSideEncryptionConfiguration.Rules; !reflect.DeepEqual(got, []types.ServerSideEncryptionRule{expected}) {
		return fmt.Errorf("expected the bucket encryption rules to be %+v, instead got %+v",
			sprintEncryptionRules(expected), sprintEncryptionRules(got...))
	}

	return nil
}

func sprintEncryptionRules(rules ...types.ServerSideEncryptionRule) string {
	var out string
	for _, rule := range rules {
		var bucketKey any
		if rule.BucketKeyEnabled != nil {
			bucketKey = *rule.BucketKeyEnabled
		}
		out += fmt.Sprintf("{bucket key: %v", bucketKey)
		if def := rule.ApplyServerSideEncryptionByDefault; def != nil {
			out += fmt.Sprintf(", algorithm: %q, kms key: %q", def.SSEAlgorithm, getString(def.KMSMasterKeyID))
		}
		if rule.BlockedEncryptionTypes != nil {
			out += fmt.Sprintf(", blocked: %q", rule.BlockedEncryptionTypes.EncryptionType)
		}
		out += "}"
	}
	return out
}

// sendPutBucketEncryption sends a body the SDK can't build.
func sendPutBucketEncryption(s *S3Conf, bucket, body string) (*http.Response, error) {
	req, err := createSignedReq(http.MethodPut, s.endpoint, bucket+"?encryption=",
		s.awsID, s.awsSecret, "s3", s.awsRegion, "", []byte(body), time.Now(), nil)
	if err != nil {
		return nil, err
	}
	return s.httpClient.Do(req)
}
