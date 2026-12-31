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
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func AbortMultipartUpload_non_existing_bucket(s *S3Conf) error {
	testName := "AbortMultipartUpload_non_existing_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   getPtr("incorrect-bucket"),
			Key:      getPtr("my-obj"),
			UploadId: getPtr("uploadId"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)); err != nil {
			return err
		}

		return nil
	})
}

func AbortMultipartUpload_incorrect_uploadId(s *S3Conf) error {
	testName := "AbortMultipartUpload_incorrect_uploadId"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      getPtr("my-obj"),
			UploadId: getPtr("invalid uploadId"),
		})
		cancel()
		if err := checkSdkApiErr(err, "NoSuchUpload"); err != nil {
			return err
		}

		return nil
	})
}

func AbortMultipartUpload_upload_id_path_traversal(s *S3Conf) error {
	testName := "AbortMultipartUpload_upload_id_path_traversal"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objs := []string{"victim-dir/1", "victim-dir/nested/obj"}
		_, err := putObjects(s3client, objs, bucket)
		if err != nil {
			return err
		}
		mp, err := createMp(s3client, bucket, "other-obj")
		if err != nil {
			return err
		}

		// A posix upload directory is three levels below its bucket, so
		// "../../../victim-dir" names the "victim-dir/" objects and ".."
		// the directory holding every upload of the bucket.
		for _, uploadId := range []string{"../../../victim-dir", ".."} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   &bucket,
				Key:      getPtr("my-obj"),
				UploadId: &uploadId,
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)); err != nil {
				return fmt.Errorf("upload id %q: %w", uploadId, err)
			}
		}

		for _, obj := range objs {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &obj,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("head %v: %w", obj, err)
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}
		if len(res.Uploads) != 1 || getString(res.Uploads[0].UploadId) != *mp.UploadId {
			return fmt.Errorf("expected just the upload %v, instead got %v", *mp.UploadId, res.Uploads)
		}

		return nil
	})
}

func AbortMultipartUpload_incorrect_object_key(s *S3Conf) error {
	testName := "AbortMultipartUpload_incorrect_object_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      getPtr("incorrect-object-key"),
			UploadId: out.UploadId,
		})
		cancel()
		if err := checkSdkApiErr(err, "NoSuchUpload"); err != nil {
			return err
		}

		return nil
	})
}

func AbortMultipartUpload_success(s *S3Conf) error {
	testName := "AbortMultipartUpload_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: out.UploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if len(res.Uploads) != 0 {
			return fmt.Errorf("expected 0 upload, instead got %v", len(res.Uploads))
		}

		return nil
	})
}

func AbortMultipartUpload_success_status_code(s *S3Conf) error {
	testName := "AbortMultipartUpload_success_status_code"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		req, err := createSignedReq(http.MethodDelete, s.endpoint,
			fmt.Sprintf("%v/%v?uploadId=%v", bucket, obj, *out.UploadId),
			s.awsID, s.awsSecret, "s3", s.awsRegion, "", nil, time.Now(), nil)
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

func AbortMultipartUpload_keeps_existing_object(s *S3Conf) error {
	testName := "AbortMultipartUpload_keeps_existing_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		body := []byte("existing object")
		_, err := putObjectWithData(int64(len(body)), &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
			Body:   bytes.NewReader(body),
		}, s3client)
		if err != nil {
			return err
		}

		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		if err := abortMp(s3client, bucket, obj, uploadId); err != nil {
			return err
		}

		return checkObjectBody(s3client, bucket, obj, body)
	})
}

// The parts of an aborted upload must not end up in, or fail, the next upload
// of the same key
func AbortMultipartUpload_parts_not_in_next_upload(s *S3Conf) error {
	testName := "AbortMultipartUpload_parts_not_in_next_upload"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			name  string
			sizes []int64
		}{
			{"fewer parts", []int64{50}},
			{"empty part", []int64{0}},
			{"empty last part", []int64{5 * 1024 * 1024, 0}},
		} {
			obj := "my-obj"
			_, err := putObjects(s3client, []string{obj}, bucket)
			if err != nil {
				return err
			}

			uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100, 100, 100})
			if err != nil {
				return err
			}
			if err := abortMp(s3client, bucket, obj, uploadId); err != nil {
				return err
			}

			uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, test.sizes)
			if err != nil {
				return err
			}
			_, err = completeMp(s3client, bucket, obj, uploadId, parts)
			if err != nil {
				return fmt.Errorf("%s: complete the next upload: %w", test.name, err)
			}

			err = checkObjectBody(s3client, bucket, obj, bytes.Join(data, nil))
			if err != nil {
				return fmt.Errorf("%s: %w", test.name, err)
			}
		}

		return nil
	})
}

// The key can be written again after an abort, with an object as large as those
// that a backend uploads in blocks
func AbortMultipartUpload_overwrite_object_after_abort(s *S3Conf) error {
	testName := "AbortMultipartUpload_overwrite_object_after_abort"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		if err := abortMp(s3client, bucket, obj, uploadId); err != nil {
			return err
		}

		body := bytes.Repeat([]byte("new data"), 256*1024) // 2 MiB
		_, err = putObjectWithData(int64(len(body)), &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    &obj,
			Body:   bytes.NewReader(body),
		}, s3client)
		if err != nil {
			return err
		}

		return checkObjectBody(s3client, bucket, obj, body)
	})
}

// The next upload of a key neither lists nor completes with the parts of an
// aborted one
func AbortMultipartUpload_parts_not_listed_in_next_upload(s *S3Conf) error {
	testName := "AbortMultipartUpload_parts_not_listed_in_next_upload"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}

		aborted, abortedParts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{5 * 1024 * 1024, 100})
		if err != nil {
			return err
		}
		if err := abortMp(s3client, bucket, obj, aborted); err != nil {
			return err
		}

		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, nil)
		if err != nil {
			return err
		}
		if err := checkListedParts(s3client, bucket, obj, uploadId, nil); err != nil {
			return err
		}

		partNumber := int32(1)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: &partNumber,
			Body:       bytes.NewReader(make([]byte, 5*1024*1024)),
		})
		cancel()
		if err != nil {
			return err
		}

		_, err = completeMp(s3client, bucket, obj, uploadId, []types.Part{
			{ETag: out.ETag, PartNumber: &partNumber},
			abortedParts[1],
		})
		return checkSdkApiErr(err, "InvalidPart")
	})
}

func AbortMultipartUpload_if_match_initiated_time(s *S3Conf) error {
	testName := "AbortMultipartUpload_if_match_initiated_time"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		var initiated *time.Time = getPtr(time.Now())

		// createMpUpload creates a multipart uplod
		// and retruns the uploadId and creation date
		abortMp := func(date *time.Time) error {
			mpObj := "my-obj"
			mp, err := createMp(s3client, bucket, mpObj)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
				Bucket: &bucket,
			})
			cancel()
			if err != nil {
				return err
			}

			var initiatedTime *time.Time

			for _, up := range res.Uploads {
				if getString(up.UploadId) == getString(mp.UploadId) {
					initiatedTime = up.Initiated
					break
				}
			}

			if initiatedTime == nil {
				return fmt.Errorf("unexpected err: the multipart upload is not found")
			}

			*initiated = *initiatedTime

			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:               &bucket,
				Key:                  &mpObj,
				UploadId:             mp.UploadId,
				IfMatchInitiatedTime: date,
			})
			cancel()

			return err
		}

		for i, test := range []struct {
			date *time.Time
			err  error
		}{
			{nil, nil},
			// match: success case
			{initiated, nil},
			// a future date can't match
			{getPtr(initiated.AddDate(1, 0, 0)), s3err.GetAPIError(s3err.ErrPreconditionFailed)},
			// nor can a year-0001 date
			{getPtr(time.Time{}), s3err.GetAPIError(s3err.ErrPreconditionFailed)},
			// should fail if the initiated date doesn't match
			{getPtr(initiated.AddDate(-1, 0, 1)), s3err.GetAPIError(s3err.ErrPreconditionFailed)},
		} {
			err := abortMp(test.date)
			if test.err == nil && err != nil {
				return fmt.Errorf("test case %d failed: expected no error, but got %v", i, err)
			}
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

func AbortMultipartUpload_if_match_initiated_time_date_formats(s *S3Conf) error {
	testName := "AbortMultipartUpload_if_match_initiated_time_date_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		header := "X-Amz-If-Match-Initiated-Time"
		for _, format := range ifMatchTimeDateFormats {
			mp, err := createMp(s3client, bucket, obj)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
				Bucket: &bucket,
			})
			cancel()
			if err != nil {
				return err
			}

			var initiated *time.Time
			for _, up := range res.Uploads {
				if getString(up.UploadId) == getString(mp.UploadId) {
					initiated = up.Initiated
					break
				}
			}
			if initiated == nil {
				return fmt.Errorf("%s: the multipart upload is not listed", format.name)
			}

			if format.result != ifMatchTimeExact {
				expected := s3err.GetAPIError(s3err.ErrInvalidDate)
				if format.result == ifMatchTimeYearAsWritten {
					expected = s3err.GetAPIError(s3err.ErrPreconditionFailed)
				}
				value := format.format(*initiated)
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &obj,
					UploadId: mp.UploadId,
				}, withRequestHeader(header, value))
				cancel()
				if err := checkApiErr(err, expected); err != nil {
					return fmt.Errorf("%s %q: %w", format.name, value, err)
				}

				// the upload is kept, so an unconditional abort succeeds
				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
					Bucket:   &bucket,
					Key:      &obj,
					UploadId: mp.UploadId,
				})
				cancel()
				if err != nil {
					return fmt.Errorf("%s %q: expected the upload to be kept: %w", format.name, value, err)
				}
				continue
			}

			// a date a second before the initiated time fails the
			// precondition, and the initiated time itself aborts the upload
			value := format.format(initiated.Add(-time.Second))
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &obj,
				UploadId: mp.UploadId,
			}, withRequestHeader(header, value))
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrPreconditionFailed)); err != nil {
				return fmt.Errorf("%s %q: %w", format.name, value, err)
			}

			value = format.format(*initiated)
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &obj,
				UploadId: mp.UploadId,
			}, withRequestHeader(header, value))
			cancel()
			if err != nil {
				return fmt.Errorf("%s %q: expected the upload to be aborted, instead got %w", format.name, value, err)
			}
		}

		return nil
	})
}

func AbortMultipartUpload_if_match_initiated_time_invalid_date_first(s *S3Conf) error {
	testName := "AbortMultipartUpload_if_match_initiated_time_invalid_date_first"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// an invalid date fails the request ahead of a malformed upload ID
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      getPtr("my-obj"),
			UploadId: getPtr("invalid-upload-id"),
		}, withRequestHeader("X-Amz-If-Match-Initiated-Time", "not-a-date"))
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidDate))
	})
}
