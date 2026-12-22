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
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/s3err"
)

func DeleteObject_non_existing_object(s *S3Conf) error {
	testName := "DeleteObject_non_existing_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    getPtr("my-obj"),
		})
		cancel()
		return err
	})
}

func DeleteObject_directory_object_noslash(s *S3Conf) error {
	testName := "DeleteObject_directory_object_noslash"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj/"
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		obj = "my-obj"
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		// the delete above should succeed, but the object should not be deleted
		// since it should not correctly match the directory name
		// so the below head object should also succeed
		obj = "my-obj/"
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

func DeleteObject_non_empty_dir_obj(s *S3Conf) error {
	testName := "DeleteObject_non_empty_dir_obj"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objToDel := "foo/"
		nestedObj := objToDel + "bar"
		_, err := putObjects(s3client, []string{nestedObj, objToDel}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &objToDel,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if len(res.Contents) != 1 {
			return fmt.Errorf("expected the object list length to be 1, instead got %v",
				len(res.Contents))
		}
		if getString(res.Contents[0].Key) != nestedObj {
			return fmt.Errorf("expected the object key to be %v, instead got %v",
				nestedObj, getString(res.Contents[0].Key))
		}

		return nil
	})
}

func DeleteObject_conditional_writes(s *S3Conf) error {
	testName := "DeleteObject_conditional_writes"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		var etag *string = getPtr("")
		var etagUnquoted *string = getPtr("")
		var size *int64 = getPtr(int64(0))
		var modTime *time.Time = getPtr(time.Now())

		createObj := func() error {
			res, err := putObjectWithData(0, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &obj,
				Body:   bytes.NewReader([]byte("dummy")),
			}, s3client)
			if err != nil {
				return err
			}

			// get the exact LastModified time
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err != nil {
				return err
			}

			*etag = *res.res.ETag
			if etag != nil {
				*etagUnquoted = strings.Trim(*etag, `"`)
			}
			*size = *res.res.Size
			*modTime = *out.LastModified

			return nil
		}

		err := createObj()
		if err != nil {
			return err
		}

		errPrecond := s3err.GetAPIError(s3err.ErrPreconditionFailed)

		for i, test := range []struct {
			ifMatch *string
			size    *int64
			modTime *time.Time
			err     error
		}{
			// no error cases
			{etag, size, modTime, nil},
			{etag, nil, nil, nil},
			{nil, size, nil, nil},
			{nil, nil, modTime, nil},
			{etag, size, nil, nil},
			{etag, nil, modTime, nil},
			{nil, size, modTime, nil},
			// unqoted etag
			{etagUnquoted, nil, nil, nil},
			// error cases
			{getPtr("incorrect_etag"), nil, nil, errPrecond},
			{nil, getPtr(int64(23234)), nil, errPrecond},
			{nil, nil, getPtr(time.Now().AddDate(-1, -1, -1)), errPrecond},
			// a future date can't match
			{nil, nil, getPtr(time.Now().AddDate(1, 0, 0)), errPrecond},
			// a zero size and a year-0001 date are conditions too
			{nil, getPtr(int64(0)), nil, errPrecond},
			{nil, nil, getPtr(time.Time{}), errPrecond},
			{getPtr("incorrect_etag"), getPtr(int64(23234)), nil, errPrecond},
			{getPtr("incorrect_etag"), getPtr(int64(23234)), getPtr(time.Now().AddDate(-1, -1, -1)), errPrecond},
			// quoted incorrect etag
			{getPtr(`"incorrect_etag"`), nil, nil, errPrecond},
		} {
			err := createObj()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:                  &bucket,
				Key:                     &obj,
				IfMatch:                 test.ifMatch,
				IfMatchSize:             test.size,
				IfMatchLastModifiedTime: test.modTime,
			})
			cancel()
			if test.err != nil {
				apiErr, ok := test.err.(s3err.APIError)
				if !ok {
					return fmt.Errorf("invalid error type: expected s3err.APIError")
				}
				if err := checkApiErr(err, apiErr); err != nil {
					return fmt.Errorf("test case %d failed: %w", i, err)
				}
			}
		}

		return nil
	})
}

func DeleteObject_conditional_wildcard(s *S3Conf) error {
	testName := "DeleteObject_conditional_wildcard"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, ifMatch := range []string{"*", `"*"`} {
			obj := "my-obj"
			_, err := putObjects(s3client, []string{obj}, bucket)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:  &bucket,
				Key:     &obj,
				IfMatch: &ifMatch,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("If-Match %v: %w", ifMatch, err)
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err := checkSdkApiErr(err, "NotFound"); err != nil {
				return fmt.Errorf("If-Match %v: %w", ifMatch, err)
			}
		}

		return nil
	})
}

func DeleteObject_conditional_non_existing_object(s *S3Conf) error {
	testName := "DeleteObject_conditional_non_existing_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, ifMatch := range []string{"*", "d41d8cd98f00b204e9800998ecf8427e"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:  &bucket,
				Key:     getPtr("my-obj"),
				IfMatch: &ifMatch,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchKey)); err != nil {
				return fmt.Errorf("If-Match %v: %w", ifMatch, err)
			}
		}

		return nil
	})
}

func DeleteObject_conditional_with_version_id(s *S3Conf) error {
	testName := "DeleteObject_conditional_with_version_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		res, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		for _, ifMatch := range []*string{res[0].ETag, getPtr("*")} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket:    &bucket,
				Key:       &obj,
				VersionId: getPtr("null"),
				IfMatch:   ifMatch,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetNotImplementedErr("If-Match", s3err.NmpAdditionalMessageVersionedDelete)); err != nil {
				return fmt.Errorf("If-Match %v: %w", *ifMatch, err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

func DeleteObject_conditional_date_formats(s *S3Conf) error {
	testName := "DeleteObject_conditional_date_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		header := "X-Amz-If-Match-Last-Modified-Time"
		for _, format := range ifMatchTimeDateFormats {
			_, err := putObjects(s3client, []string{obj}, bucket)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err != nil {
				return err
			}
			lastModified := *head.LastModified

			if format.result != ifMatchTimeExact {
				expected := s3err.GetAPIError(s3err.ErrInvalidDate)
				if format.result == ifMatchTimeYearAsWritten {
					expected = s3err.GetAPIError(s3err.ErrPreconditionFailed)
				}
				value := format.format(lastModified)
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: &bucket,
					Key:    &obj,
				}, withRequestHeader(header, value))
				cancel()
				if err := checkApiErr(err, expected); err != nil {
					return fmt.Errorf("%s %q: %w", format.name, value, err)
				}

				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: &bucket,
					Key:    &obj,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("%s %q: expected the object to be kept: %w", format.name, value, err)
				}
				continue
			}

			// a date a second before Last-Modified fails the precondition,
			// and Last-Modified itself deletes the object
			value := format.format(lastModified.Add(-time.Second))
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			}, withRequestHeader(header, value))
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrPreconditionFailed)); err != nil {
				return fmt.Errorf("%s %q: %w", format.name, value, err)
			}

			value = format.format(lastModified)
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			}, withRequestHeader(header, value))
			cancel()
			if err != nil {
				return fmt.Errorf("%s %q: expected the object to be deleted, instead got %w", format.name, value, err)
			}
		}

		return nil
	})
}

func DeleteObject_conditional_size_formats(s *S3Conf) error {
	testName := "DeleteObject_conditional_size_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		header := "X-Amz-If-Match-Size"
		// the object is 5 bytes long: a size with a leading '+' or leading
		// zeros is read as written, and one too large for an int64 can't
		// match
		for _, test := range []struct {
			value   string
			matches bool
		}{
			{"+5", true},
			{"0005", true},
			{"+005", true},
			{"+4", false},
			{"+0", false},
			{"9223372036854775808", false},
			{"18446744073709551615", false},
		} {
			_, err := putObjectWithData(5, &s3.PutObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			}, s3client)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			}, withRequestHeader(header, test.value))
			cancel()
			if test.matches {
				if err != nil {
					return fmt.Errorf("%q: expected the object to be deleted, instead got %w", test.value, err)
				}
				continue
			}
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrPreconditionFailed)); err != nil {
				return fmt.Errorf("%q: %w", test.value, err)
			}

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%q: expected the object to be kept: %w", test.value, err)
			}
		}

		return nil
	})
}

func DeleteObject_conditional_invalid_values(s *S3Conf) error {
	testName := "DeleteObject_conditional_invalid_values"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		errDate := s3err.GetAPIError(s3err.ErrInvalidDate)
		errSize := s3err.GetAPIError(s3err.ErrInvalidSize)

		for i, test := range []struct {
			headers map[string]string
			err     s3err.APIError
		}{
			{map[string]string{"X-Amz-If-Match-Size": "abc"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": "-1"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": "-0"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": "++5"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": "5.0"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": "18446744073709551616"}, errSize},
			{map[string]string{"X-Amz-If-Match-Size": ""}, errSize},
			// an invalid date fails the request ahead of an invalid size
			// and of a failing If-Match
			{map[string]string{
				"X-Amz-If-Match-Last-Modified-Time": "not-a-date",
				"X-Amz-If-Match-Size":               "abc",
			}, errDate},
			{map[string]string{
				"X-Amz-If-Match-Last-Modified-Time": "not-a-date",
				"If-Match":                          `"incorrect_etag"`,
			}, errDate},
		} {
			var opts []func(*s3.Options)
			for key, value := range test.headers {
				opts = append(opts, withRequestHeader(key, value))
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			}, opts...)
			cancel()
			if err := checkApiErr(err, test.err); err != nil {
				return fmt.Errorf("test case %d failed: %w", i, err)
			}
		}

		// none of the requests deleted the object
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

func DeleteObject_directory_not_empty(s *S3Conf) error {
	testName := "DeleteObject_directory_not_empty"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "dir/my-obj"
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		obj = "dir/"
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		// object servers will return no error, but the posix backend returns
		// a non-standard directory not empty. This test is a posix only test
		// to validate the specific error response.
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)); err != nil {
			return err
		}
		return nil
	})
}

func DeleteObject_non_existing_dir_object(s *S3Conf) error {
	testName := "DeleteObject_non_existing_dir_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		obj = "my-obj/"
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

func DeleteObject_directory_object(s *S3Conf) error {
	testName := "DeleteObject_directory_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "foo/bar/"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

func DeleteObject_success(s *S3Conf) error {
	testName := "DeleteObject_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		defer cancel()
		if err := checkSdkApiErr(err, "NoSuchKey"); err != nil {
			return err
		}
		return nil
	})
}

func DeleteObject_success_status_code(s *S3Conf) error {
	testName := "DeleteObject_success_status_code"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		req, err := createSignedReq(http.MethodDelete, s.endpoint,
			fmt.Sprintf("%v/%v", bucket, obj), s.awsID, s.awsSecret, "s3",
			s.awsRegion, "", nil, time.Now(), nil)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("expected response status to be %v, instead got %v",
				http.StatusNoContent, resp.StatusCode)
		}

		return nil
	})
}

func DeleteObject_incorrect_expected_bucket_owner(s *S3Conf) error {
	testName := "DeleteObject_incorrect_expected_bucket_owner"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			// anyways if object doesn't exist, a 200 response should be received
			Key:                 getPtr("my-obj"),
			ExpectedBucketOwner: getPtr(s.awsID + "something"),
		})
		cancel()

		return checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied))
	})
}

func DeleteObject_expected_bucket_owner(s *S3Conf) error {
	testName := "DeleteObject_expected_bucket_owner"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			// anyways if object doesn't exist, a 200 response should be received
			Key:                 getPtr("my-obj"),
			ExpectedBucketOwner: &s.awsID,
		})
		cancel()

		return err
	})
}

func DeleteObject_empty_version_id(s *S3Conf) error {
	return testEmptyVersionId(s, "DeleteObject_empty_version_id", http.MethodDelete, "", nil)
}

// The size in a condition is that of the object, not of what is stored.
func DeleteObject_sse_conditional_size(s *S3Conf) error {
	testName := "DeleteObject_sse_conditional_size"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return forEachSSE(s, func(e objectSSE) error {
			obj, size := "my-obj", int64(100_000)
			if _, err := putObjectSSE(s3client, bucket, obj, size, e); err != nil {
				return err
			}
			deleteIfSize := func(size int64) error {
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				defer cancel()
				_, err := s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:      &bucket,
					Key:         &obj,
					IfMatchSize: &size,
				})
				return err
			}
			if err := checkApiErr(deleteIfSize(size+1), s3err.GetAPIError(s3err.ErrPreconditionFailed)); err != nil {
				return err
			}
			return deleteIfSize(size)
		})
	})
}
