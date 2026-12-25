// Copyright 2023 Versity Software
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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func CopyObject_non_existing_dst_bucket(s *S3Conf) error {
	testName := "CopyObject_non_existing_dst_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &obj,
			CopySource: getPtr("bucket/obj"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)); err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_incorrect_expected_bucket_owner(s *S3Conf) error {
	testName := "CopyObject_incorrect_expected_bucket_owner"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "my-obj"
		_, err := putObjects(s3client, []string{srcObj}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:              &bucket,
			Key:                 getPtr("obj-copy"),
			CopySource:          getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ExpectedBucketOwner: getPtr(s.awsID + "something"),
		})
		cancel()

		return checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied))
	})
}

func CopyObject_expected_bucket_owner(s *S3Conf) error {
	testName := "CopyObject_expected_bucket_owner"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "my-obj"
		_, err := putObjects(s3client, []string{srcObj}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:              &bucket,
			Key:                 getPtr("obj-copy"),
			CopySource:          getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ExpectedBucketOwner: &s.awsID,
		})
		cancel()

		return err
	})
}

func CopyObject_not_owned_source_bucket(s *S3Conf) error {
	testName := "CopyObject_not_owned_source_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "my-obj"
		_, err := putObjects(s3client, []string{srcObj}, bucket)
		if err != nil {
			return err
		}

		testuser := getUser("user")

		userClient := s.getUserClient(testuser)

		err = createUsers(s, []user{testuser})
		if err != nil {
			return err
		}

		dstBucket := getBucketName()
		err = setup(s, dstBucket)
		if err != nil {
			return err
		}

		err = changeBucketsOwner(s, []string{bucket}, testuser.access)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = userClient.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &dstBucket,
			Key:        getPtr("obj-1"),
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return err
		}

		err = teardown(s, dstBucket)
		if err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_copy_to_itself(s *S3Conf) error {
	testName := "CopyObject_copy_to_itself"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &obj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidCopyDest)); err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_copy_to_itself_invalid_directive(s *S3Conf) error {
	testName := "CopyObject_copy_to_itself_invalid_directive"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			MetadataDirective: types.MetadataDirective("invalid"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgMetadataDirective, "invalid")); err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_invalid_tagging_directive(s *S3Conf) error {
	testName := "CopyObject_invalid_tagging_directive"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:           &bucket,
			Key:              &obj,
			CopySource:       getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			TaggingDirective: types.TaggingDirective("invalid"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgTaggingDirective, "invalid")); err != nil {
			return err
		}
		return nil
	})
}

func CopyObject_range_headers(s *S3Conf) error {
	testName := "CopyObject_range_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "destination-object"
		_, err := putObjects(s3client, []string{srcObj}, bucket)
		if err != nil {
			return err
		}

		testuser := getUser("user")
		err = createUsers(s, []user{testuser})
		if err != nil {
			return err
		}

		copySource := fmt.Sprintf("%v/%v", bucket, srcObj)
		rangeErr := func(value string) s3err.S3Error {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgCopyObjectRangeHeader, value)
		}
		copySourceRangeErr := func(value string) s3err.S3Error {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgCopyObjectCopySourceRangeHeader, value)
		}

		for i, test := range []struct {
			headers    map[string]string
			asTestUser bool
			err        s3err.S3Error
		}{
			{map[string]string{"Range": "bytes=0-3"}, false, rangeErr("bytes=0-3")},
			{map[string]string{"X-Amz-Copy-Source-Range": "bytes=0-3"}, false, copySourceRangeErr("bytes=0-3")},
			// a header sent with an empty value is refused too
			{map[string]string{"Range": ""}, false, rangeErr("")},
			{map[string]string{"X-Amz-Copy-Source-Range": ""}, false, copySourceRangeErr("")},
			// x-amz-copy-source-range is reported before Range
			{map[string]string{"Range": "bytes=0-3", "X-Amz-Copy-Source-Range": "bytes=4-7"}, false, copySourceRangeErr("bytes=4-7")},
			// the range is refused before any other check of the request
			{map[string]string{"Range": "bytes=0-3", "X-Amz-Metadata-Directive": "invalid"}, false, rangeErr("bytes=0-3")},
			{map[string]string{"Range": "bytes=0-3", "X-Amz-Copy-Source": bucket}, false, rangeErr("bytes=0-3")},
			{map[string]string{"Range": "bytes=0-3"}, true, rangeErr("bytes=0-3")},
		} {
			if _, ok := test.headers["X-Amz-Copy-Source"]; !ok {
				test.headers["X-Amz-Copy-Source"] = copySource
			}
			access, secret := s.awsID, s.awsSecret
			if test.asTestUser {
				access, secret = testuser.access, testuser.secret
			}
			req, err := createSignedReq(http.MethodPut, s.endpoint, fmt.Sprintf("%s/%s", bucket, dstObj),
				access, secret, "s3", s.awsRegion, "", nil, time.Now(), test.headers)
			if err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
			resp, err := s.httpClient.Do(req)
			if err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}

			// nothing is copied
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &dstObj,
			})
			cancel()
			if err == nil {
				return fmt.Errorf("test case %v: expected the destination object not to exist", i)
			}
			if err := checkSdkApiErr(err, "NotFound"); err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
		}

		return nil
	})
}

func CopyObject_should_copy_tagging(s *S3Conf) error {
	testName := "CopyObject_should_copy_tagging"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"
		tagging := "foo=bar&baz=quxx"

		_, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket:  &bucket,
			Key:     &srcObj,
			Tagging: &tagging,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		expectedTagSet := []types.Tag{
			{Key: getPtr("foo"), Value: getPtr("bar")},
			{Key: getPtr("baz"), Value: getPtr("quxx")},
		}

		if !areTagsSame(res.TagSet, expectedTagSet) {
			return fmt.Errorf("expected the tag set to be %v, instead got %v",
				expectedTagSet, res.TagSet)
		}

		return nil
	})
}

func CopyObject_should_replace_tagging(s *S3Conf) error {
	testName := "CopyObject_should_replace_tagging"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket:  &bucket,
			Key:     &obj,
			Tagging: getPtr("key=value&key1=value1"),
		}, s3client)
		if err != nil {
			return err
		}
		testTagging := func(taggging string, result map[string]string, expectedErr error) error {
			dstObj := "destination-object"
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:           &bucket,
				Key:              &dstObj,
				Tagging:          &taggging,
				CopySource:       getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
				TaggingDirective: types.TaggingDirectiveReplace,
			})
			cancel()
			if err == nil && expectedErr != nil {
				return fmt.Errorf("expected err %w, instead got nil", expectedErr)
			}
			if err != nil {
				if expectedErr == nil {
					return err
				}
				switch eErr := expectedErr.(type) {
				case s3err.S3Error:
					return checkApiErr(err, eErr)
				default:
					return fmt.Errorf("invalid err provided: %w", expectedErr)
				}
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
				Bucket: &bucket,
				Key:    &dstObj,
			})
			cancel()
			if err != nil {
				return err
			}

			if len(res.TagSet) != len(result) {
				return fmt.Errorf("tag lengths are not equal: (expected): %v, (got): %v",
					len(result), len(res.TagSet))
			}

			for _, tag := range res.TagSet {
				val, ok := result[getString(tag.Key)]
				if !ok {
					return fmt.Errorf("tag key not found: %v", getString(tag.Key))
				}

				if val != getString(tag.Value) {
					return fmt.Errorf("expected the %v tag value to be %v, instead got %v",
						getString(tag.Key), val, getString(tag.Value))
				}
			}

			return nil
		}

		for i, el := range []struct {
			tagging     string
			result      map[string]string
			expectedErr error
		}{
			// success cases
			{"AWS:x=value", map[string]string{"AWS:x": "value"}, nil},
			{"aws=value", map[string]string{"aws": "value"}, nil},
			{"key=aws:x", map[string]string{"key": "aws:x"}, nil},
			{"&", map[string]string{}, nil},
			{"&&&", map[string]string{}, nil},
			{"key", map[string]string{"key": ""}, nil},
			{"key&", map[string]string{"key": ""}, nil},
			{"key=&", map[string]string{"key": ""}, nil},
			{"key=val&", map[string]string{"key": "val"}, nil},
			{"key1&key2", map[string]string{"key1": "", "key2": ""}, nil},
			{"key1=val1&key2=val2", map[string]string{"key1": "val1", "key2": "val2"}, nil},
			{"key@=val@", map[string]string{"key@": "val@"}, nil},
			// invalid url-encoded
			{"=", nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, "")},
			{"key%", nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, "")},
			// duplicate keys
			{"key=val&key=val", nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgURLEncodedTagging, "")},
			// reserved prefix
			{"aws:x=value", nil, s3err.GetAPIError(s3err.ErrObjectTagKeyAWSPrefix)},
			{"aws%3Ax=value", nil, s3err.GetAPIError(s3err.ErrObjectTagKeyAWSPrefix)},
			// invalid tag keys
			{"key?=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key(=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key*=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key$=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key#=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key!=val", nil, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			// invalid tag values
			{"key=val?", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{"key=val(", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{"key=val*", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{"key=val$", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{"key=val#", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{"key=val!", nil, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			// success special chars
			{"key-key_key.key/key=value-value_value.value/value",
				map[string]string{"key-key_key.key/key": "value-value_value.value/value"},
				nil},
			// should handle supported encoded characters
			{"key%2E=value%2F", map[string]string{"key.": "value/"}, nil},
			{"key%2D=value%2B", map[string]string{"key-": "value+"}, nil},
			{"key++key=value++value", map[string]string{"key  key": "value  value"}, nil},
			{"key%20key=value%20value", map[string]string{"key key": "value value"}, nil},
			{"key%5Fkey=value%5Fvalue", map[string]string{"key_key": "value_value"}, nil},
		} {
			if s.azureTests {
				// azure doesn't support '@' character
				if strings.Contains(el.tagging, "@") {
					continue
				}
			}
			err := testTagging(el.tagging, el.result, el.expectedErr)
			if err != nil {
				return fmt.Errorf("test case %v failed: %w", i+1, err)
			}
		}
		return nil
	})
}

func CopyObject_to_itself_with_new_metadata(s *S3Conf) error {
	testName := "CopyObject_to_itself_with_new_metadata"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		meta := map[string]string{
			"Hello": "World",
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			Metadata:          meta,
			MetadataDirective: types.MetadataDirectiveReplace,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		resp, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		meta = map[string]string{
			"hello": "World",
		}

		if !areMapsSame(resp.Metadata, meta) {
			return fmt.Errorf("expected uploaded object metadata to be %v, instead got %v",
				meta, resp.Metadata)
		}

		// verify updating metadata has correct meta
		meta = map[string]string{
			"new": "Metadata",
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			Metadata:          meta,
			MetadataDirective: types.MetadataDirectiveReplace,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		resp, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		if !areMapsSame(resp.Metadata, meta) {
			return fmt.Errorf("expected uploaded object metadata to be %v, instead got %v",
				meta, resp.Metadata)
		}

		return nil
	})
}

func CopyObject_long_metadata(s *S3Conf) error {
	testName := "CopyObject_long_metadata"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "destination-object"
		_, err := putObjectWithData(9, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
			Metadata: map[string]string{
				strings.Repeat("s", 2048): "value",
			},
		})
		cancel()

		return checkApiErr(err, s3err.GetAPIError(s3err.ErrMetadataTooLarge))
	})
}

func CopyObject_copy_source_starting_with_slash(s *S3Conf) error {
	testName := "CopyObject_CopySource_starting_with_slash"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		dataLength, obj := int64(1234567), "src-obj"
		dstBucket := getBucketName()
		if err := setup(s, dstBucket); err != nil {
			return err
		}

		r, err := putObjectWithData(dataLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &dstBucket,
			Key:        &obj,
			CopySource: getPtr(fmt.Sprintf("/%v/%v", bucket, obj)),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &dstBucket,
			Key:    &obj,
		})
		defer cancel()
		if err != nil {
			return err
		}
		if out.ContentLength == nil {
			return fmt.Errorf("expected content-length to be set, instead got nil")
		}
		if *out.ContentLength != dataLength {
			return fmt.Errorf("expected content-length %v, instead got %v",
				dataLength, *out.ContentLength)
		}

		defer out.Body.Close()

		bdy, err := io.ReadAll(out.Body)
		if err != nil {
			return err
		}
		outCsum := sha256.Sum256(bdy)
		if outCsum != r.csum {
			return fmt.Errorf("invalid object data")
		}

		if err := teardown(s, dstBucket); err != nil {
			return err
		}

		return nil
	})
}

func CopyObject_invalid_copy_source(s *S3Conf) error {
	testName := "CopyObject_invalid_copy_source"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			copySource  string
			expectedErr s3err.S3Error
		}{
			// invalid encoding
			{
				// Invalid hex digits
				copySource:  "bucket/%ZZ",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/%ZZ"),
			},
			{
				// Ends with incomplete escape
				copySource:  "100%/foo/bar/baz",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "100%/foo/bar/baz"),
			},
			{
				// Only one digit after %
				copySource:  "bucket/%A/bar",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/%A/bar"),
			},
			{
				// 'G' is not a hex digit
				copySource:  "bucket/%G1/",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/%G1/"),
			},
			{
				// Just a single percent sign
				copySource:  "%",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "%"),
			},
			{
				// Only one hex digit
				copySource:  "bucket/%1",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/%1"),
			},
			{
				// Incomplete multibyte UTF-8
				copySource:  "bucket/%C3%",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEncoding, "bucket/%C3%"),
			},
			// invalid bucket name
			{
				// ip v4 address
				copySource:  "192.168.1.1/foo",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, "192.168.1.1/foo"),
			},
			{
				// ip v6 address
				copySource:  "2001:0db8:85a3:0000:0000:8a2e:0370:7334/something",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, "2001:0db8:85a3:0000:0000:8a2e:0370:7334/something"),
			},
			{
				// some special chars
				copySource:  "my-buc@k&()t/obj",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceBucket, "my-buc@k&()t/obj"),
			},
			// invalid object key
			{
				// object is missing
				copySource:  "bucket",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, ""),
			},
			{
				// object is missing
				copySource:  "bucket/",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceObject, ""),
			},
			// invalid query
			{
				// empty versionId
				copySource:  "bucket/obj?versionId=",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceEmptyVersionId, ""),
			},
			{
				// versionId without a value
				copySource:  "bucket/obj?versionId",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/obj?versionId"),
			},
			{
				// a query parameter other than versionId
				copySource:  "bucket/obj?foo=bar",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/obj?foo=bar"),
			},
			{
				// versionId with another query parameter
				copySource:  "bucket/obj?versionId=id&foo=bar",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/obj?versionId=id&foo=bar"),
			},
			{
				// an unencoded '?' in the key starts the query
				copySource:  "bucket/my?obj",
				expectedErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgCopySourceURI, "bucket/my?obj"),
			},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        getPtr("obj"),
				CopySource: &test.copySource,
			})
			cancel()
			if err := checkApiErr(err, test.expectedErr); err != nil {
				return err
			}
		}

		return nil
	})
}

// An encoded "?versionId=" in the copy source is part of the source key: the
// copy reads the object whose key ends with it, not the object named by the
// key before it.
func CopyObject_copy_source_encoded_version_id_separator(s *S3Conf) error {
	testName := "CopyObject_copy_source_encoded_version_id_separator"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj, dstObj := "my-obj", "dst-obj"
		literalObj := obj + "?versionId="

		_, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}
		r, err := putObjectWithData(200, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &literalObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%s/%s%%3FversionId%%3D", bucket, obj)),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}
		defer out.Body.Close()

		body, err := io.ReadAll(out.Body)
		if err != nil {
			return err
		}
		if sha256.Sum256(body) != r.csum {
			return fmt.Errorf("expected the copy of %q, instead got another object's data", literalObj)
		}

		return nil
	})
}

func CopyObject_dot_segment_object_names(s *S3Conf) error {
	testName := "CopyObject_dot_segment_object_names"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// S3 takes "." and ".." segments as part of the key, in the copy
		// source too, so none of these is a copy of "obj"
		srcObjs := []string{"./obj", "a/../obj"}
		if !s.hostStyle {
			// without the bucket in the path these climb above its root,
			// which S3 rejects
			srcObjs = append(srcObjs, "../obj", "a/../../obj", "../"+bucket+"/obj")
		}

		for _, obj := range append([]string{"obj"}, srcObjs...) {
			_, err := putObjectWithData(0, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &obj,
				Body:   strings.NewReader(obj),
			}, s3client)
			if err != nil {
				return fmt.Errorf("put %v: %w", obj, err)
			}
		}

		for _, srcObj := range srcObjs {
			// the destination key holds the dot segments as well
			dstObj := srcObj + "-copy"
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        &dstObj,
				CopySource: getPtr(bucket + "/" + srcObj),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("copy %v: %w", srcObj, err)
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bucket,
				Key:    &dstObj,
			})
			if err != nil {
				cancel()
				return fmt.Errorf("get %v: %w", dstObj, err)
			}
			body, err := io.ReadAll(out.Body)
			out.Body.Close()
			cancel()
			if err != nil {
				return err
			}
			if string(body) != srcObj {
				return fmt.Errorf("expected the body of %v to be %q, instead got %q", dstObj, srcObj, body)
			}
		}

		return nil
	})
}

func CopyObject_non_existing_dir_object(s *S3Conf) error {
	testName := "CopyObject_non_existing_dir_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		dataLength, obj := int64(1234567), "my-obj"
		dstBucket := getBucketName()
		err := setup(s, dstBucket)
		if err != nil {
			return err
		}

		_, err = putObjectWithData(dataLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}

		obj = "my-obj/"

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &dstBucket,
			Key:        &obj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchKey)); err != nil {
			return err
		}

		err = teardown(s, dstBucket)
		if err != nil {
			return nil
		}

		return nil
	})
}

func CopyObject_should_copy_meta_props(s *S3Conf) error {
	testName := "CopyObject_should_copy_meta_props"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"

		cType, cEnc, cDesp, cLang, cLength := "application/json", "base64", "test-desp", "us", int64(100)
		cacheControl, expires := "no-cache", time.Now().Add(time.Hour*10)
		redirectLocation := "/source-redirect"
		meta := map[string]string{
			"foo": "bar",
			"baz": "quxx",
		}

		_, err := putObjectWithData(cLength, &s3.PutObjectInput{
			Bucket:                  &bucket,
			Key:                     &srcObj,
			ContentDisposition:      &cDesp,
			ContentEncoding:         &cEnc,
			ContentLanguage:         &cLang,
			ContentType:             &cType,
			CacheControl:            &cacheControl,
			Expires:                 &expires,
			WebsiteRedirectLocation: &redirectLocation,
			Metadata:                meta,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(bucket + "/" + srcObj),
		})
		cancel()
		if err != nil {
			return err
		}

		if err := checkObjectMetaProps(s3client, bucket, dstObj, ObjectMetaProps{
			ContentLength:      cLength,
			ContentType:        cType,
			ContentEncoding:    cEnc,
			ContentDisposition: cDesp,
			ContentLanguage:    cLang,
			CacheControl:       cacheControl,
			ExpiresString:      expires.UTC().Format(timefmt),
			Metadata:           meta,
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}
		if got := getString(out.WebsiteRedirectLocation); got != "" {
			return fmt.Errorf("expected WebsiteRedirectLocation not to be copied, got %v", got)
		}

		return nil
	})
}

func CopyObject_should_not_copy_website_redirect_without_user_metadata(s *S3Conf) error {
	testName := "CopyObject_should_not_copy_website_redirect_without_user_metadata"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"
		redirectLocation := "/source-redirect"

		// The redirect location is the only thing set on the source: no user
		// metadata and no Expires. Backends that keep it alongside user metadata
		// have to drop it on copy, and the filtered set is empty here, so a
		// backend whose copy treats "empty metadata" the same as "metadata not
		// specified" will silently inherit the source's redirect instead.
		_, err := putObjectWithData(int64(100), &s3.PutObjectInput{
			Bucket:                  &bucket,
			Key:                     &srcObj,
			WebsiteRedirectLocation: &redirectLocation,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(bucket + "/" + srcObj),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}
		if got := getString(out.WebsiteRedirectLocation); got != "" {
			return fmt.Errorf("expected WebsiteRedirectLocation not to be copied, got %v", got)
		}
		if len(out.Metadata) != 0 {
			return fmt.Errorf("expected no user metadata on the destination, instead got %v", out.Metadata)
		}

		return nil
	})
}

func CopyObject_should_replace_meta_props(s *S3Conf) error {
	testName := "CopyObject_should_replace_meta_props"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"
		expire := time.Now().Add(time.Minute * 10)
		contentLength := int64(200)

		_, err := putObjectWithData(contentLength, &s3.PutObjectInput{
			Bucket:             &bucket,
			Key:                &srcObj,
			ContentDisposition: getPtr("test"),
			ContentEncoding:    getPtr("test"),
			ContentLanguage:    getPtr("test"),
			ContentType:        getPtr("test"),
			CacheControl:       getPtr("test"),
			Expires:            &expire,
			Metadata: map[string]string{
				"key": "val",
			},
		}, s3client)
		if err != nil {
			return err
		}

		cType, cEnc, cDesp, cLang := "application/binary", "hex", "desp", "mex"
		cacheControl, expires := "no-cache", time.Now().Add(time.Hour*10)
		redirectLocation := "https://example.com/replaced"
		meta := map[string]string{
			"foo":                    "bar",
			"baz":                    "quxx",
			strings.Repeat("d", 500): strings.Repeat("e", 400),
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                  &bucket,
			Key:                     &dstObj,
			CopySource:              getPtr(bucket + "/" + srcObj),
			MetadataDirective:       types.MetadataDirectiveReplace,
			ContentDisposition:      &cDesp,
			ContentEncoding:         &cEnc,
			ContentLanguage:         &cLang,
			ContentType:             &cType,
			CacheControl:            &cacheControl,
			Expires:                 &expires,
			WebsiteRedirectLocation: &redirectLocation,
			Metadata:                meta,
		})
		cancel()
		if err != nil {
			return err
		}

		return checkObjectMetaProps(s3client, bucket, dstObj, ObjectMetaProps{
			ContentLength:           contentLength,
			ContentType:             cType,
			ContentEncoding:         cEnc,
			ContentDisposition:      cDesp,
			ContentLanguage:         cLang,
			CacheControl:            cacheControl,
			ExpiresString:           expires.UTC().Format(timefmt),
			WebsiteRedirectLocation: redirectLocation,
			Metadata:                meta,
		})
	})
}

func CopyObject_overwrite_resets_attributes(s *S3Conf) error {
	testName := "CopyObject_overwrite_resets_attributes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"
		expires := time.Now().Add(time.Hour)

		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket:                  &bucket,
			Key:                     &dstObj,
			ContentType:             getPtr("text/plain"),
			ContentEncoding:         getPtr("gzip"),
			ContentDisposition:      getPtr("inline"),
			ContentLanguage:         getPtr("en"),
			CacheControl:            getPtr("no-cache"),
			Expires:                 &expires,
			WebsiteRedirectLocation: getPtr("/redirect"),
			Metadata:                map[string]string{"foo": "bar"},
			Tagging:                 getPtr("key=val"),
		}, s3client)
		if err != nil {
			return err
		}

		_, err = putObjectWithData(20, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		// the source has no attributes to copy
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(bucket + "/" + srcObj),
		})
		cancel()
		if err != nil {
			return err
		}

		// the destination holds none of the replaced object's attributes
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(out.ContentType) != defaultContentType {
			return fmt.Errorf("expected default %s Content-Type, instead got %s",
				defaultContentType, getString(out.ContentType))
		}
		for _, hdr := range []struct {
			name  string
			value *string
		}{
			{"Content-Encoding", out.ContentEncoding},
			{"Content-Disposition", out.ContentDisposition},
			{"Content-Language", out.ContentLanguage},
			{"Cache-Control", out.CacheControl},
			{"Expires", out.ExpiresString},
			{"x-amz-website-redirect-location", out.WebsiteRedirectLocation},
		} {
			if hdr.value != nil {
				return fmt.Errorf("expected nil %s, instead got %s", hdr.name, *hdr.value)
			}
		}
		if len(out.Metadata) != 0 {
			return fmt.Errorf("expected empty metadata, instead got %v", out.Metadata)
		}
		if out.TagCount != nil {
			return fmt.Errorf("expected nil tag count, instead got %v", *out.TagCount)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		tagging, err := s3client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		if len(tagging.TagSet) != 0 {
			return fmt.Errorf("expected empty tag set, instead got %v", tagging.TagSet)
		}

		return nil
	})
}

func CopyObject_invalid_website_redirect_location(s *S3Conf) error {
	testName := "CopyObject_invalid_website_redirect_location"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"

		_, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                  &bucket,
			Key:                     &dstObj,
			CopySource:              getPtr(bucket + "/" + srcObj),
			WebsiteRedirectLocation: getPtr("ftp://example.com"),
		})
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidRedirectLocation))
	})
}

func CopyObject_default_content_type_with_replace_metadata(s *S3Conf) error {
	testName := "CopyObject_default_content_type_with_replace_metadata"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "destination-object"
		_, err := putObjectWithData(1, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
			// with metadata directive REPLACE, Content-Type should default to binary/octet-stream
			MetadataDirective: types.MetadataDirectiveReplace,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(res.ContentType) != defaultContentType {
			return fmt.Errorf("expected default %s Content-Type, instead got %s", defaultContentType, getString(res.ContentType))
		}

		return nil
	})
}

func CopyObject_missing_bucket_lock(s *S3Conf) error {
	testName := "CopyObject_missing_bucket_lock"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dst-object"
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		// with retention
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       &dstObj,
			CopySource:                getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
			ObjectLockMode:            types.ObjectLockModeGovernance,
			ObjectLockRetainUntilDate: getPtr(time.Now().AddDate(0, 1, 0)),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)); err != nil {
			return err
		}

		// with legal hold, of either status
		for _, status := range []types.ObjectLockLegalHoldStatus{
			types.ObjectLockLegalHoldStatusOn,
			types.ObjectLockLegalHoldStatusOff,
		} {
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:                    &bucket,
				Key:                       &dstObj,
				CopySource:                getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
				ObjectLockLegalHoldStatus: status,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)); err != nil {
				return fmt.Errorf("legal hold %s: %w", status, err)
			}
		}

		return nil
	})
}

func CopyObject_invalid_legal_hold(s *S3Conf) error {
	testName := "CopyObject_invalid_legal_hold"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dst-object"
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       &dstObj,
			CopySource:                getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatus("invalid_status"),
		})
		cancel()
		return checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgLegalHoldStatus, "invalid_status"))
	}, withLock())
}

func CopyObject_invalid_object_lock_mode(s *S3Conf) error {
	testName := "CopyObject_invalid_object_lock_mode"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dst-object"
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		rDate := time.Now().Add(time.Hour * 20)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       &dstObj,
			CopySource:                getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ObjectLockRetainUntilDate: &rDate,
			ObjectLockMode:            types.ObjectLockMode("invalid_mode"),
		})
		cancel()
		return checkApiErr(err, s3err.GetInvalidArgumentErr(s3err.InvalidArgObjectLockMode, "invalid_mode"))
	}, withLock())
}

func CopyObject_with_legal_hold(s *S3Conf) error {
	testName := "CopyObject_with_legal_hold"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dst-object"
		_, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       &dstObj,
			CopySource:                getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
			return fmt.Errorf("expected the copied object legal hold status to be %v, instead got %v",
				types.ObjectLockLegalHoldStatusOn, res.LegalHold.Status)
		}

		return cleanupLockedObjects(s3client, bucket, []objToDelete{{key: dstObj, removeOnlyLeglHold: true}})
	}, withLock())
}

func CopyObject_with_retention_lock(s *S3Conf) error {
	testName := "CopyObject_with_retention_lock"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dst-object"
		_, err := putObjectWithData(200, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		retDate := time.Now().Add(time.Hour * 7)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       &dstObj,
			CopySource:                getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ObjectLockMode:            types.ObjectLockModeGovernance,
			ObjectLockRetainUntilDate: &retDate,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.Retention.Mode != types.ObjectLockRetentionModeGovernance {
			return fmt.Errorf("expected the copied object retention mode to be %v, instead got %v",
				types.ObjectLockRetentionModeGovernance, res.Retention.Mode)
		}
		if res.Retention.RetainUntilDate.UTC().Unix() != retDate.UTC().Unix() {
			return fmt.Errorf("expected the retention date to be %v, instead got %v",
				retDate.Format(time.RFC1123), res.Retention.RetainUntilDate.Format(time.RFC1123))
		}

		return cleanupLockedObjects(s3client, bucket, []objToDelete{{key: dstObj}})
	}, withLock())
}

func CopyObject_conditional_reads(s *S3Conf) error {
	testName := "CopyObject_conditional_reads"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return testCopySourcePreconditions(s, s3client, bucket,
			fmt.Sprintf("%s/dst-obj", bucket))
	})
}

func CopyObject_conditional_reads_date_formats(s *S3Conf) error {
	testName := "CopyObject_conditional_reads_date_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return testCopySourceDateFormats(s, s3client, bucket,
			fmt.Sprintf("%s/dst-obj", bucket))
	})
}

func CopyObject_conditional_writes(s *S3Conf) error {
	testName := "CopyObject_conditional_writes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		src, obj := "src-obj", "my-obj"
		_, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &src,
		}, s3client)
		if err != nil {
			return err
		}
		res, err := putObjectWithData(0, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
			Body:   strings.NewReader("dummy"),
		}, s3client)
		if err != nil {
			return err
		}

		etag := res.res.ETag
		etagTrimmed := strings.Trim(*etag, `"`)
		incorrectEtag := getPtr("incorrect_etag")
		errPrecond := s3err.GetAPIError(s3err.ErrPreconditionFailed)
		errNoSuchKey := s3err.GetAPIError(s3err.ErrNoSuchKey)
		errNotImplemented := s3err.GetAPIError(s3err.ErrNotImplemented)

		for i, test := range []struct {
			obj         string
			ifMatch     *string
			ifNoneMatch *string
			err         error
		}{
			{obj, etag, nil, nil},
			{obj, etag, etag, errNotImplemented},
			{obj, etag, incorrectEtag, errNotImplemented},
			{obj, incorrectEtag, incorrectEtag, errNotImplemented},
			{obj, incorrectEtag, etag, errNotImplemented},
			{obj, incorrectEtag, nil, errPrecond},
			{obj, nil, incorrectEtag, errNotImplemented},
			{obj, nil, etag, errNotImplemented},
			{obj, nil, getPtr("*"), errPrecond},
			{obj, etag, getPtr("*"), errNotImplemented},
			{obj, getPtr("*"), nil, errNotImplemented},
			{obj, getPtr("*"), getPtr("*"), errNotImplemented},
			{obj, nil, nil, nil},

			// precondition headers without quotes
			{obj, &etagTrimmed, nil, nil},
			{obj, &etagTrimmed, &etagTrimmed, errNotImplemented},
			{obj, &etagTrimmed, incorrectEtag, errNotImplemented},
			{obj, incorrectEtag, &etagTrimmed, errNotImplemented},
			{obj, nil, &etagTrimmed, errNotImplemented},

			// destination doesn't exist tests
			{"obj-1", incorrectEtag, etag, errNotImplemented},
			{"obj-2", etag, etag, errNotImplemented},
			{"obj-3", etag, nil, errNoSuchKey},
			{"obj-4", etag, incorrectEtag, errNotImplemented},
			{"obj-5", incorrectEtag, nil, errNoSuchKey},
			{"obj-6", nil, etag, errNotImplemented},
			{"obj-7", nil, getPtr("*"), nil},
			{"obj-8", etag, getPtr("*"), errNotImplemented},
			{"obj-9", getPtr("*"), nil, errNotImplemented},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:      &bucket,
				Key:         &test.obj,
				CopySource:  getPtr(fmt.Sprintf("%s/%s", bucket, src)),
				IfMatch:     test.ifMatch,
				IfNoneMatch: test.ifNoneMatch,
			})
			cancel()
			if err == nil && test.obj == obj {
				// azure blob storage generates different ETags for
				// the exact same data.
				// to avoid ETag collision reassign the etag value
				*etag = *out.CopyObjectResult.ETag
				etagTrimmed = strings.Trim(*etag, `"`)
			}
			if test.err == nil && err != nil {
				return fmt.Errorf("test case %v: expected no error, instead got %w", i, err)
			}
			if test.err != nil {
				apierr, ok := test.err.(s3err.APIError)
				if !ok {
					return fmt.Errorf("test case %v: invalid error type: %w", i, test.err)
				}

				if err := checkApiErr(err, apierr); err != nil {
					return fmt.Errorf("test case %v: %w", i, err)
				}

				if test.obj != obj {
					continue
				}
				// a rejected copy leaves the destination as it was
				dstEtag, err := headObjectETag(s3client, bucket, obj)
				if err != nil {
					return fmt.Errorf("test case %v: %w", i, err)
				}
				if dstEtag != *etag {
					return fmt.Errorf("test case %v: expected the destination ETag to stay %v, instead got %v",
						i, *etag, dstEtag)
				}
			}
		}

		return nil
	})
}

// The destination's If-Match/If-None-Match are evaluated before the copy
// source is looked up, so they decide the outcome over a missing source, a
// failing copy-source precondition and an invalid copy onto itself.
func CopyObject_conditional_writes_precedence(s *S3Conf) error {
	testName := "CopyObject_conditional_writes_precedence"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		src, obj := "src-obj", "my-obj"
		srcRes, err := putObjectWithData(10, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &src,
		}, s3client)
		if err != nil {
			return err
		}
		res, err := putObjectWithData(20, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}
		etag := getString(res.res.ETag)
		staleEtag := `"0123456789abcdef0123456789abcdef"`

		for i, test := range []struct {
			copySource string
			headers    map[string]string
			err        s3err.S3Error
		}{
			{src, map[string]string{"If-Match": staleEtag},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)},
			{src, map[string]string{"If-None-Match": "*"},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfNoneMatch)},
			{src, map[string]string{"If-Match": "*"},
				s3err.GetNotImplementedErr("If-Match", s3err.NmpAdditionalMessageIfMatch)},
			{src, map[string]string{"If-None-Match": etag},
				s3err.GetNotImplementedErr("If-None-Match", s3err.NmpAdditionalMessageIfNoneMatch)},
			{src, map[string]string{"If-Match": etag, "If-None-Match": etag},
				s3err.GetNotImplementedErr("If-Match,If-None-Match", s3err.NmpAdditionalMessageMultipleCondHeaders)},
			// a valid copy-source precondition doesn't help a stale destination
			{src, map[string]string{"If-Match": staleEtag, "X-Amz-Copy-Source-If-Match": getString(srcRes.res.ETag)},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)},
			// the destination fails before the copy-source precondition
			// is evaluated
			{src, map[string]string{"If-None-Match": "*", "X-Amz-Copy-Source-If-None-Match": getString(srcRes.res.ETag)},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfNoneMatch)},
			{"missing-src", map[string]string{"If-Match": staleEtag},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)},
			{"missing-src", map[string]string{"If-Match": "*"},
				s3err.GetNotImplementedErr("If-Match", s3err.NmpAdditionalMessageIfMatch)},
			// a copy onto itself without a metadata directive
			{obj, map[string]string{"If-Match": staleEtag},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)},
			{obj, map[string]string{"If-None-Match": "*"},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfNoneMatch)},
			// and with a REPLACE one
			{obj, map[string]string{"If-Match": staleEtag, "X-Amz-Metadata-Directive": "REPLACE"},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfMatch)},
			{obj, map[string]string{"If-None-Match": "*", "X-Amz-Metadata-Directive": "REPLACE"},
				s3err.GetPreconditionFailedErr(s3err.ConditionIfNoneMatch)},
		} {
			test.headers["X-Amz-Copy-Source"] = fmt.Sprintf("%s/%s", bucket, test.copySource)
			req, err := createSignedReq(http.MethodPut, s.endpoint, fmt.Sprintf("%s/%s", bucket, obj),
				s.awsID, s.awsSecret, "s3", s.awsRegion, "", nil, time.Now(), test.headers)
			if err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
			resp, err := s.httpClient.Do(req)
			if err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}

			dstEtag, err := headObjectETag(s3client, bucket, obj)
			if err != nil {
				return fmt.Errorf("test case %v: %w", i, err)
			}
			if dstEtag != etag {
				return fmt.Errorf("test case %v: expected the destination ETag to stay %v, instead got %v",
					i, etag, dstEtag)
			}
		}

		return nil
	})
}

func CopyObject_with_metadata(s *S3Conf) error {
	testName := "CopyObject_with_metadata"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "src-obj", "dst-obj"

		_, err := putObjectWithData(2, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
			Metadata: map[string]string{
				"key": "value",
			},
		}, s3client)
		if err != nil {
			return err
		}

		meta := map[string]string{
			"Key":                    "Val",
			"X-Test":                 "Example",
			"UPPERCASE":              "should-remain",
			"MiXeD-CaSe":             "normalize-to-lower",
			"with-number-123":        "numeric-test",
			"123numeric-prefix":      "value123",
			"key_with_underscore":    "underscore-ok",
			"key-with-dash":          "dash-ok",
			"key.with.dot":           "dot-ok",
			"KeyURL":                 "https://example.com/test?query=1",
			"EmptyValue":             "",
			strings.Repeat("v", 280): strings.Repeat("k", 300),
			"WhitespaceKey ":         " trailing-key",
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &dstObj,
			Metadata:          meta,
			CopySource:        getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
			MetadataDirective: types.MetadataDirectiveReplace,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}

		expectedMeta := map[string]string{
			"key":                    "Val",
			"x-test":                 "Example",
			"uppercase":              "should-remain",
			"mixed-case":             "normalize-to-lower",
			"with-number-123":        "numeric-test",
			"123numeric-prefix":      "value123",
			"key_with_underscore":    "underscore-ok",
			"key-with-dash":          "dash-ok",
			"key.with.dot":           "dot-ok",
			"keyurl":                 "https://example.com/test?query=1",
			"emptyvalue":             "",
			strings.Repeat("v", 280): strings.Repeat("k", 300),
			"whitespacekey":          "trailing-key",
		}

		if !areMapsSame(expectedMeta, res.Metadata) {
			return fmt.Errorf("expected the object metadata to be %v, instead got %v", expectedMeta, res.Metadata)
		}

		return nil
	})
}

func CopyObject_invalid_checksum_algorithm(s *S3Conf) error {
	testName := "CopyObject_invalid_checksum_algorithm"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			ChecksumAlgorithm: types.ChecksumAlgorithm("invalid_checksum_algorithm"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidChecksumAlgorithm)); err != nil {
			return err
		}

		return nil
	})
}

func CopyObject_create_checksum_on_copy(s *S3Conf) error {
	testName := "CopyObject_create_checksum_on_copy"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "source-object"
		dstObj := "destination-object"
		_, err := putObjectWithData(300, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &dstObj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(res.CopyObjectResult.ChecksumSHA256) == "" {
			return fmt.Errorf("expected non nil sha256 checksum")
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:       &bucket,
			Key:          &dstObj,
			ChecksumMode: types.ChecksumModeEnabled,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(out.ChecksumSHA256) != getString(res.CopyObjectResult.ChecksumSHA256) {
			return fmt.Errorf("expected the sha256 checksum to be %v, instead got %v",
				getString(res.CopyObjectResult.ChecksumSHA256), getString(out.ChecksumSHA256))
		}

		return nil
	})
}

func CopyObject_should_copy_the_existing_checksum(s *S3Conf) error {
	testName := "CopyObject_should_copy_the_existing_checksum"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "source-object"
		dstObj := "destination-object"
		out, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket:            &bucket,
			Key:               &srcObj,
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &bucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
		})
		cancel()
		if err != nil {
			return err
		}

		if res.CopyObjectResult.ChecksumCRC32C == nil {
			return fmt.Errorf("expected non empty crc32c checksum")
		}
		if getString(res.CopyObjectResult.ChecksumCRC32C) != getString(out.res.ChecksumCRC32C) {
			return fmt.Errorf("expected crc32c checksum to be %v, instead got %v",
				getString(out.res.ChecksumCRC32C), getString(res.CopyObjectResult.ChecksumCRC32C))
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		resp, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:       &bucket,
			Key:          &dstObj,
			ChecksumMode: types.ChecksumModeEnabled,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(resp.ChecksumCRC32C) != getString(res.CopyObjectResult.ChecksumCRC32C) {
			return fmt.Errorf("expected crc32c checksum to be %v, instead got %v",
				getString(res.CopyObjectResult.ChecksumCRC32C), getString(resp.ChecksumCRC32C))
		}

		return nil
	})
}

func CopyObject_should_replace_the_existing_checksum(s *S3Conf) error {
	testName := "CopyObject_should_replace_the_existing_checksum"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj := "source-object"
		dstObj := "destination-object"

		_, err := putObjectWithData(100, &s3.PutObjectInput{
			Bucket:            &bucket,
			Key:               &srcObj,
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &dstObj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
			ChecksumAlgorithm: types.ChecksumAlgorithmSha1, // replace crc32 with sha1
		})
		cancel()
		if err != nil {
			return err
		}

		if res.CopyObjectResult.ChecksumSHA1 == nil {
			return fmt.Errorf("expected non empty sha1 checksum")
		}
		if res.CopyObjectResult.ChecksumCRC32 != nil {
			return fmt.Errorf("expected empty crc32 checksum, instead got %v",
				*res.CopyObjectResult.ChecksumCRC32)
		}

		return nil
	})
}

func CopyObject_to_itself_by_replacing_the_checksum(s *S3Conf) error {
	testName := "CopyObject_to_itself_by_replacing_the_checksum"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"

		put, err := putObjectWithData(400, &s3.PutObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		}, s3client)
		if err != nil {
			return err
		}

		hasher, err := NewHasher(types.ChecksumAlgorithmCrc32)
		if err != nil {
			return err
		}
		hasher.Write(put.data)
		crc := base64.StdEncoding.EncodeToString(hasher.Sum(nil))

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &obj,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32, // replace sh256 with crc32
			MetadataDirective: types.MetadataDirectiveReplace,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(out.CopyObjectResult.ChecksumCRC32) != crc {
			return fmt.Errorf("expected the crc32 checksum to be %v, instead got %v",
				crc, getString(out.CopyObjectResult.ChecksumCRC32))
		}
		if out.CopyObjectResult.ChecksumType != types.ChecksumTypeFullObject {
			return fmt.Errorf("expected the checksum type to be %v, instead got %v",
				types.ChecksumTypeFullObject, out.CopyObjectResult.ChecksumType)
		}
		for _, algo := range types.ChecksumAlgorithmCrc32.Values() {
			if algo == types.ChecksumAlgorithmCrc32 {
				continue
			}
			if checksum := getCopyObjectChecksum(out.CopyObjectResult, algo); checksum != nil {
				return fmt.Errorf("expected empty %s checksum", algo)
			}
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:       &bucket,
			Key:          &obj,
			ChecksumMode: types.ChecksumModeEnabled,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(res.ChecksumCRC32) != crc {
			return fmt.Errorf("expected the crc32 checksum to be %v, instead got %v",
				crc, getString(res.ChecksumCRC32))
		}
		if res.ChecksumType != types.ChecksumTypeFullObject {
			return fmt.Errorf("expected the checksum type to be %v, instead got %v",
				types.ChecksumTypeFullObject, res.ChecksumType)
		}
		for _, algo := range types.ChecksumAlgorithmCrc32.Values() {
			if algo == types.ChecksumAlgorithmCrc32 {
				continue
			}
			if checksum := getHeadObjectChecksum(res, algo); checksum != nil {
				return fmt.Errorf("expected empty %s checksum", algo)
			}
		}

		return nil
	})
}

func CopyObject_success(s *S3Conf) error {
	testName := "CopyObject_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		dataLength, obj := int64(1234567), "my obj with spaces"
		dstBucket := getBucketName()
		err := setup(s, dstBucket)
		if err != nil {
			return err
		}

		r, err := putObjectWithData(dataLength, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &dstBucket,
			Key:        &obj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, obj)),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &dstBucket,
			Key:    &obj,
		})
		defer cancel()
		if err != nil {
			return err
		}
		if out.ContentLength == nil {
			return fmt.Errorf("expected content-length to be set, instead got nil")
		}
		if *out.ContentLength != dataLength {
			return fmt.Errorf("expected content-length %v, instead got %v",
				dataLength, *out.ContentLength)
		}

		bdy, err := io.ReadAll(out.Body)
		if err != nil {
			return err
		}
		defer out.Body.Close()
		outCsum := sha256.Sum256(bdy)
		if outCsum != r.csum {
			return fmt.Errorf("invalid object data")
		}

		err = teardown(s, dstBucket)
		if err != nil {
			return nil
		}

		return nil
	})
}

// CopyObject_cross_bucket_server_side_copy exercises a cross-bucket copy where
// source and destination live in different buckets. On the Azure backend this
// drives the server-side StartCopyFromURL path (added in copy.go), verifying that
// object data, user metadata, content-type and tags all survive the copy and that
// an ETag is returned. It also runs on the other backends as a plain copy.
func CopyObject_cross_bucket_server_side_copy(s *S3Conf) error {
	testName := "CopyObject_cross_bucket_server_side_copy"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcObj, dstObj := "source-object", "dest-object"
		dstBucket := getBucketName()
		if err := setup(s, dstBucket); err != nil {
			return err
		}

		dataLength := int64(1234567)
		cType := "application/json"
		meta := map[string]string{
			"foo": "bar",
			"baz": "quxx",
		}
		tagging := "foo=bar&baz=quxx"

		r, err := putObjectWithData(dataLength, &s3.PutObjectInput{
			Bucket:      &bucket,
			Key:         &srcObj,
			ContentType: &cType,
			Metadata:    meta,
			Tagging:     &tagging,
		}, s3client)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		copyOut, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     &dstBucket,
			Key:        &dstObj,
			CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, srcObj)),
		})
		cancel()
		if err != nil {
			return err
		}
		if copyOut.CopyObjectResult == nil || getString(copyOut.CopyObjectResult.ETag) == "" {
			return fmt.Errorf("expected non-empty ETag in copy result")
		}

		// Object data must be byte-for-byte identical.
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &dstBucket,
			Key:    &dstObj,
		})
		if err != nil {
			cancel()
			return err
		}
		bdy, err := io.ReadAll(out.Body)
		out.Body.Close()
		cancel()
		if err != nil {
			return err
		}
		if sha256.Sum256(bdy) != r.csum {
			return fmt.Errorf("invalid object data after copy")
		}

		// Content-type and user metadata must be preserved (MetadataDirective COPY).
		if err := checkObjectMetaProps(s3client, dstBucket, dstObj, ObjectMetaProps{
			ContentLength: dataLength,
			ContentType:   cType,
			Metadata:      meta,
		}); err != nil {
			return err
		}

		// Tags must be preserved (TaggingDirective COPY).
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		tagRes, err := s3client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
			Bucket: &dstBucket,
			Key:    &dstObj,
		})
		cancel()
		if err != nil {
			return err
		}
		expectedTagSet := []types.Tag{
			{Key: getPtr("foo"), Value: getPtr("bar")},
			{Key: getPtr("baz"), Value: getPtr("quxx")},
		}
		if !areTagsSame(tagRes.TagSet, expectedTagSet) {
			return fmt.Errorf("expected the tag set to be %v, instead got %v",
				expectedTagSet, tagRes.TagSet)
		}

		return teardown(s, dstBucket)
	})
}

func CopyObject_with_special_characters(s *S3Conf) error {
	testName := "CopyObject_with_special_characters"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// Test copying objects with special characters that need URL encoding
		// like curly braces, spaces, and other reserved characters
		testCases := []struct {
			name   string
			srcKey string
			dstKey string
		}{
			{
				name:   "curly braces",
				srcKey: "myfolder/{e14c392b-09ad-4188-85f4-b779af00fb88}/testfile",
				dstKey: "myfolder/{e14c392b-09ad-4188-85f4-b779af00fb88}/copy",
			},
			{
				name:   "multiple special chars",
				srcKey: "folder/{id}/file #1",
				dstKey: "folder/{id}/file #1 copy",
			},
			{
				name:   "ampersand and hash",
				srcKey: "file&with#special",
				dstKey: "file&with#special-copy",
			},
			{
				name:   "spaces and brackets",
				srcKey: "my file [2024].txt",
				dstKey: "my file [2024] copy.txt",
			},
		}

		for _, tc := range testCases {
			// Create source object
			dataLength := int64(100)
			r, err := putObjectWithData(dataLength, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &tc.srcKey,
			}, s3client)
			if err != nil {
				return fmt.Errorf("%s: failed to put source object: %w", tc.name, err)
			}

			// Copy the object
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        &tc.dstKey,
				CopySource: getPtr(fmt.Sprintf("%v/%v", bucket, tc.srcKey)),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%s: failed to copy object: %w", tc.name, err)
			}

			// Verify the copied object
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket: &bucket,
				Key:    &tc.dstKey,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%s: failed to get copied object: %w", tc.name, err)
			}

			if out.ContentLength == nil {
				return fmt.Errorf("%s: expected content-length to be set, instead got nil", tc.name)
			}
			if *out.ContentLength != dataLength {
				return fmt.Errorf("%s: expected content-length %v, instead got %v",
					tc.name, dataLength, *out.ContentLength)
			}

			bdy, err := io.ReadAll(out.Body)
			if err != nil {
				return fmt.Errorf("%s: failed to read body: %w", tc.name, err)
			}
			out.Body.Close()

			outCsum := sha256.Sum256(bdy)
			if outCsum != r.csum {
				return fmt.Errorf("%s: invalid object data, checksum mismatch", tc.name)
			}
		}

		return nil
	})
}

func CopyObject_object_acl_not_supported(s *S3Conf) error {
	testName := "CopyObject_object_acl_not_supported"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj, srcObj := "my-object", "source-object"
		testuser := getUser("user")
		err := createUsers(s, []user{testuser})
		if err != nil {
			return err
		}

		_, err = putObjectWithData(0, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &srcObj,
		}, s3client)
		if err != nil {
			return err
		}

		for i, modifyInput := range []func(*s3.CopyObjectInput){
			func(poi *s3.CopyObjectInput) { poi.ACL = types.ObjectCannedACLPublicRead },
			func(poi *s3.CopyObjectInput) { poi.GrantFullControl = &testuser.access },
			func(poi *s3.CopyObjectInput) { poi.GrantRead = &testuser.access },
			func(poi *s3.CopyObjectInput) { poi.GrantReadACP = &testuser.access },
			func(poi *s3.CopyObjectInput) { poi.GrantWriteACP = &testuser.access },
		} {
			input := &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        &obj,
				CopySource: getPtr(fmt.Sprintf("%s/%s", bucket, srcObj)),
			}

			modifyInput(input)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.CopyObject(ctx, input)
			cancel()
			if err != nil {
				return fmt.Errorf("test %v failed: %w", i+1, err)
			}
		}

		return nil
	})
}

func CopyObject_source_bucket_expected_owner(s *S3Conf) error {
	return copyObjectSourceBucketExpectedOwner(s, "CopyObject_source_bucket_expected_owner", s.awsID, nil)
}

func CopyObject_incorrect_source_bucket_expected_owner(s *S3Conf) error {
	return copyObjectSourceBucketExpectedOwner(s, "CopyObject_incorrect_source_bucket_expected_owner", "incorrect-owner", s3err.GetAPIError(s3err.ErrAccessDenied))
}

func copyObjectSourceBucketExpectedOwner(s *S3Conf, testName, owner string, expectedErr s3err.S3Error) error {
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		srcBucket := getBucketName()
		err := setup(s, srcBucket)
		if err != nil {
			return err
		}
		defer func() {
			_ = teardown(s, srcBucket)
		}()

		srcObj := "my-obj"
		_, err = putObjects(s3client, []string{srcObj}, srcBucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:                    &bucket,
			Key:                       getPtr("dst-obj"),
			CopySource:                getPtr(fmt.Sprintf("%v/%v", srcBucket, srcObj)),
			ExpectedSourceBucketOwner: &owner,
		})
		cancel()
		if expectedErr == nil {
			return err
		}
		return checkApiErr(err, expectedErr)
	})
}

// The action takes no body, and refuses any.
func CopyObject_non_empty_body(s *S3Conf) error {
	testName := "CopyObject_non_empty_body"
	return actionHandler(s, testName, func(_ *s3.Client, bucket string) error {
		return checkRequestBodyRefused(s, bucket, requestBodyLimit{
			method:  http.MethodPut,
			object:  true,
			headers: map[string]string{"X-Amz-Copy-Source": bucket + "/source-obj"},
			err:     s3err.GetAPIError(s3err.ErrNonEmptyRequestBody),
		})
	})
}

func CopyObject_sse(s *S3Conf) error {
	testName := "CopyObject_sse"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return forEachSSE(s, func(src objectSSE) error {
			for _, size := range sseObjectSizes {
				put, err := putObjectSSE(s3client, bucket, "src-obj", size, src)
				if err != nil {
					return err
				}
				err = forEachSSE(s, func(dst objectSSE) error {
					out, err := copyObjectSSE(s3client, bucket, "src-obj", "dst-obj", src, dst)
					if err != nil {
						return err
					}
					if err := dst.check(out); err != nil {
						return err
					}
					if err := dst.checkETag(out.CopyObjectResult.ETag, put.data); err != nil {
						return err
					}
					return checkObjectSSE(s3client, bucket, "dst-obj", "", put.data, dst)
				})
				if err != nil {
					return fmt.Errorf("copy of %v bytes to %w", size, err)
				}
			}
			return nil
		})
	})
}

// An object can be copied to itself without a change: it's encrypted anew.
func CopyObject_sse_unchanged_copy_to_itself(s *S3Conf) error {
	testName := "CopyObject_sse_unchanged_copy_to_itself"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return forEachSSE(s, func(e objectSSE) error {
			return forEachKey([]string{"my-obj", "my-dir/"}, func(obj string) error {
				put, err := putObjectSSE(s3client, bucket, obj, objDataLen(obj, 100_000), e)
				if err != nil {
					return err
				}
				out, err := copyObjectSSE(s3client, bucket, obj, obj, e, e)
				if err != nil {
					return err
				}
				if err := e.check(out); err != nil {
					return err
				}
				if err := checkObjectSSE(s3client, bucket, obj, "", put.data, e); err != nil {
					return err
				}

				// without encryption headers, the copy has the default of the bucket
				out, err = copyObjectSSE(s3client, bucket, obj, obj, e, objectSSE{})
				if err != nil {
					return err
				}
				if err := sseS3.check(out); err != nil {
					return err
				}
				return checkObjectSSE(s3client, bucket, obj, "", put.data, sseS3)
			})
		})
	})
}

func CopyObject_sse_kms_bucket_default(s *S3Conf) error {
	testName := "CopyObject_sse_kms_bucket_default"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		put, err := putObjectSSE(s3client, bucket, "src-obj", 100, sseS3)
		if err != nil {
			return err
		}
		return checkSSEKMSBucketDefaults(s, s3client, bucket, func(request, expected objectSSE) error {
			out, err := copyObjectSSE(s3client, bucket, "src-obj", "dst-obj", sseS3, request)
			if err != nil {
				return err
			}
			if err := expected.check(out); err != nil {
				return err
			}
			return checkObjectSSE(s3client, bucket, "dst-obj", "", put.data, expected)
		})
	})
}

func CopyObject_sse_kms_context(s *S3Conf) error {
	testName := "CopyObject_sse_kms_context"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		if _, err := putObjectSSE(s3client, bucket, "src-obj", 100, sseS3); err != nil {
			return err
		}
		return checkSSEKMSContexts(bucket, "dst-obj", func(request, expected objectSSE) error {
			out, err := copyObjectSSE(s3client, bucket, "src-obj", "dst-obj", sseS3, request)
			if err != nil {
				return err
			}
			return expected.check(out)
		})
	})
}

func CopyObject_sse_c_invalid_source_keys(s *S3Conf) error {
	testName := "CopyObject_sse_c_invalid_source_keys"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tests, err := sseCReadCases(s3client, bucket, s3err.ErrSSECKeyMismatch)
		if err != nil {
			return err
		}
		for _, test := range tests {
			_, err := copyObjectSSE(s3client, bucket, test.key, "dst-obj", test.sse, sseS3)
			if err := checkApiErr(err, test.err); err != nil {
				return fmt.Errorf("%v: %w", test.key, err)
			}
		}
		return nil
	})
}

func CopyObject_sse_c_key_rotation(s *S3Conf) error {
	testName := "CopyObject_sse_c_key_rotation"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		put, err := putObjectSSE(s3client, bucket, obj, 100_000, sseC)
		if err != nil {
			return err
		}
		if _, err := copyObjectSSE(s3client, bucket, obj, obj, sseC, sseCOtherKey); err != nil {
			return err
		}
		if err := checkObjectSSE(s3client, bucket, obj, "", put.data, sseCOtherKey); err != nil {
			return err
		}

		input := &s3.GetObjectInput{Bucket: &bucket, Key: &obj}
		sseC.apply(input)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.GetObject(ctx, input)
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrSSECIncorrectKey))
	})
}

func CopyObject_sse_c_blocked(s *S3Conf) error {
	testName := "CopyObject_sse_c_blocked"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		put, err := putObjectSSE(s3client, bucket, "src-obj", 100, sseC)
		if err != nil {
			return err
		}
		if err := blockSSEC(s3client, bucket); err != nil {
			return err
		}

		_, err = copyObjectSSE(s3client, bucket, "src-obj", "dst-obj", sseC, sseC)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrSSECBlocked)); err != nil {
			return err
		}
		// the key of the source is not blocked
		if _, err := copyObjectSSE(s3client, bucket, "src-obj", "dst-obj", sseC, sseS3); err != nil {
			return err
		}
		return checkObjectSSE(s3client, bucket, "dst-obj", "", put.data, sseS3)
	})
}

func CopyObject_sse_policy_conditions(s *S3Conf) error {
	testName := "CopyObject_sse_policy_conditions"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// the key of the source isn't a key that the request encrypts with
		srcObj, src := "src-obj", objectSSE{}
		if s.sseCEnabled() {
			src = sseC
		}
		if _, err := putObjectSSE(s3client, bucket, srcObj, 100, src); err != nil {
			return err
		}
		return checkSSEPolicyConditions(s, s3client, bucket, false, func(u ssePolicyUpload) error {
			_, err := copyObjectSSE(u.client, bucket, srcObj, u.key, src, u.sse)
			return err
		})
	})
}

func CopyObject_sse_invalid_headers(s *S3Conf) error {
	testName := "CopyObject_sse_invalid_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		if _, err := putObjects(s3client, []string{"src-obj"}, bucket); err != nil {
			return err
		}
		return checkInvalidSSEHeaders(s, s3client, bucket, func(ctx context.Context, opts ...func(*s3.Options)) error {
			_, err := s3client.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     &bucket,
				Key:        getPtr("dst-obj"),
				CopySource: getPtr(bucket + "/src-obj"),
			}, opts...)
			return err
		})
	})
}
