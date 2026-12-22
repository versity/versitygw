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
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/versity/versitygw/s3err"
)

// minPartSize is the smallest size of a part that isn't the last one of its
// upload
const minPartSize = 5 * 1024 * 1024

func GetPart_missing_upload_id(s *S3Conf) error {
	testName := "GetPart_missing_upload_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// a missing upload ID is reported whatever the part number is
		for _, query := range []string{
			"part",
			"part&partNumber=1",
			"part&partNumber=abc",
			"part&partNumber=0",
		} {
			resp, err := sendGetPartRequest(s, bucket, "my-obj", query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetMissingQueryParamErr("uploadId")); err != nil {
				return fmt.Errorf("%v: %w", query, err)
			}
		}

		return nil
	})
}

func GetPart_missing_part_number(s *S3Conf) error {
	testName := "GetPart_missing_part_number"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, query := range []string{
			"part&uploadId=" + uuid.NewString(),
			"part&uploadId=",
		} {
			resp, err := sendGetPartRequest(s, bucket, "my-obj", query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetMissingQueryParamErr("partNumber")); err != nil {
				return fmt.Errorf("%v: %w", query, err)
			}
		}

		return nil
	})
}

func GetPart_invalid_part_number(s *S3Conf) error {
	testName := "GetPart_invalid_part_number"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		for _, partNumber := range []string{
			"0",
			"-1",
			"10001",
			"2147483648",
			"4294967297",
			"99999999999999999999",
			"abc",
			"",
			"1.5",
			"1e0",
			"0x1",
			" 1",
			"1 ",
			"1,2",
		} {
			query := fmt.Sprintf("part&partNumber=%v&uploadId=%v", url.QueryEscape(partNumber), uploadId)
			resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, partNumber)); err != nil {
				return fmt.Errorf("part number %q: %w", partNumber, err)
			}
		}

		// an invalid part number is reported for an upload that doesn't exist too
		query := fmt.Sprintf("part&partNumber=0&uploadId=%v", uuid.NewString())
		resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
		if err != nil {
			return err
		}
		return checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "0"))
	})
}

func GetPart_part_number_formats(s *S3Conf) error {
	testName := "GetPart_part_number_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		// a sign and leading zeros are part of a valid part number
		for _, partNumber := range []string{"+1", "01", "0001", "+01"} {
			query := fmt.Sprintf("part&partNumber=%v&uploadId=%v", url.QueryEscape(partNumber), uploadId)
			resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("part number %q: expected the response status to be %v, instead got %v", partNumber, http.StatusOK, resp.StatusCode)
			}
			if !isSameData(body, data[0]) {
				return fmt.Errorf("part number %q: the data differs from what was uploaded", partNumber)
			}
		}

		return nil
	})
}

func GetPart_unsupported_headers(s *S3Conf) error {
	testName := "GetPart_unsupported_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v", uploadId)

		// GetPart takes no precondition, a matching one included, and no
		// encryption parameter
		for header, value := range map[string]string{
			"If-Match":                     *parts[0].ETag,
			"If-None-Match":                `"non-matching-etag"`,
			"If-Modified-Since":            time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat),
			"If-Unmodified-Since":          time.Now().Add(time.Hour).UTC().Format(http.TimeFormat),
			"If-Range":                     *parts[0].ETag,
			"X-Amz-Server-Side-Encryption": "AES256",
			"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id":     "my-key",
			"X-Amz-Server-Side-Encryption-Bucket-Key-Enabled": "true",
			"X-Amz-Server-Side-Encryption-Context":            "context",
			"X-Amz-Server-Side-Encryption-Customer-Algorithm": "AES256",
			"X-Amz-Server-Side-Encryption-Customer-Key":       "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=",
			"X-Amz-Server-Side-Encryption-Customer-Key-Md5":   "invalid",
			"X-Amz-Copy-Source":                               "bucket/object",
		} {
			// a header sent with an empty value is rejected too
			for _, value := range []string{value, ""} {
				resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{header: value})
				if err != nil {
					return err
				}
				// the error names the header in lower case
				if err := checkHTTPResponseApiErr(resp, s3err.GetUnsupportedHeaderErr(strings.ToLower(header), value)); err != nil {
					return fmt.Errorf("%v: %q: %w", header, value, err)
				}
			}
		}

		return nil
	})
}

func GetPart_unsupported_query_params(s *S3Conf) error {
	testName := "GetPart_unsupported_query_params"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		// a part is addressed by its upload, never by a version, and the
		// headers of its response can't be overridden
		for _, param := range []struct {
			name  string
			value string
		}{
			{"versionId", "01BX5ZZKBKACTAV9WEVGEMMVRZ"},
			{"versionId", "null"},
			{"versionId", ""},
			{"response-cache-control", "no-cache"},
			{"response-content-disposition", "attachment"},
			{"response-content-encoding", "gzip"},
			{"response-content-language", "en"},
			{"response-content-type", "text/plain"},
			{"response-expires", "Thu, 01 Dec 2094 16:00:00 GMT"},
		} {
			query := fmt.Sprintf("part&partNumber=1&uploadId=%v&%v=%v", uploadId, param.name, url.QueryEscape(param.value))
			resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetUnsupportedQueryParamErr(param.name, param.value)); err != nil {
				return fmt.Errorf("%v=%v: %w", param.name, param.value, err)
			}
		}

		// a query parameter that means nothing to GetPart is ignored
		_, err = completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v&response-foo=bar&max-parts=1", uploadId)
		resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected the response status to be %v, instead got %v", http.StatusOK, resp.StatusCode)
		}

		return nil
	})
}

func GetPart_invalid_range(s *S3Conf) error {
	testName := "GetPart_invalid_range"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v", uploadId)

		// unlike GetObject, GetPart doesn't ignore a range it can't parse
		for _, rng := range []string{
			"bytes=5-2",
			"bytes=0-1,3-4",
			"bytes=abc",
			"bytes=",
			"bytes=-",
			"bytes=a-b",
			"bytes=0-9,",
			"bytes=+0-9",
			"bytes= 0-9",
			"bytes=0 - 9",
			"bytes 0-9",
			"BYTES=0-9",
			"bites=0-9",
			"0-9",
			"bytes=99999999999999999999-",
			"bytes=0-99999999999999999999",
		} {
			resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{"Range": rng})
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(s3err.InvalidArgRange, rng)); err != nil {
				return fmt.Errorf("range %q: %w", rng, err)
			}
		}

		return nil
	})
}

func GetPart_invalid_checksum_mode(s *S3Conf) error {
	testName := "GetPart_invalid_checksum_mode"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v", uploadId)

		for _, mode := range []string{"DISABLED", "invalid", "true"} {
			resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{"X-Amz-Checksum-Mode": mode})
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumMode, mode)); err != nil {
				return fmt.Errorf("checksum mode %q: %w", mode, err)
			}
		}

		return nil
	})
}

// GetPart_validation_order checks which error is reported for a request
// with more than one thing wrong
func GetPart_validation_order(s *S3Conf) error {
	testName := "GetPart_validation_order"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		unknownUpload := uuid.NewString()

		for i, test := range []struct {
			query    string
			headers  map[string]string
			expected s3err.S3Error
		}{
			// a missing parameter, then the part number
			{
				query:    "part&partNumber=1",
				headers:  map[string]string{"If-Match": "etag"},
				expected: s3err.GetMissingQueryParamErr("uploadId"),
			},
			{
				query:    "part&partNumber=0&uploadId=" + unknownUpload,
				headers:  map[string]string{"If-Match": "etag"},
				expected: s3err.GetInvalidArgumentErr(s3err.InvalidArgPartNumber, "0"),
			},
			// then an unsupported header, and an unsupported query parameter
			{
				query:    "part&partNumber=1&versionId=abc&uploadId=" + unknownUpload,
				headers:  map[string]string{"If-Match": "etag", "Range": "invalid"},
				expected: s3err.GetUnsupportedHeaderErr("if-match", "etag"),
			},
			{
				query:    "part&partNumber=1&versionId=abc&uploadId=" + unknownUpload,
				headers:  map[string]string{"Range": "invalid", "X-Amz-Checksum-Mode": "invalid"},
				expected: s3err.GetUnsupportedQueryParamErr("versionId", "abc"),
			},
			// then the range, and the checksum mode
			{
				query:    "part&partNumber=1&uploadId=" + unknownUpload,
				headers:  map[string]string{"Range": "invalid", "X-Amz-Checksum-Mode": "invalid"},
				expected: s3err.GetInvalidArgumentErr(s3err.InvalidArgRange, "invalid"),
			},
			{
				query:    "part&partNumber=1&uploadId=" + unknownUpload,
				headers:  map[string]string{"X-Amz-Checksum-Mode": "invalid"},
				expected: s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumMode, "invalid"),
			},
			// the upload is looked up after the request is validated
			{
				query:    "part&partNumber=1&uploadId=" + unknownUpload,
				headers:  map[string]string{"Range": "bytes=100-"},
				expected: s3err.GetNoSuchPartUploadErr(unknownUpload),
			},
		} {
			resp, err := sendGetPartRequest(s, bucket, obj, test.query, test.headers)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, test.expected); err != nil {
				return fmt.Errorf("test case %v: %w", i+1, err)
			}
		}

		return nil
	})
}

func GetPart_non_existing_bucket(s *S3Conf) error {
	testName := "GetPart_non_existing_bucket"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		_, _, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        getPtr("my-obj"),
			UploadId:   getPtr(uuid.NewString()),
			PartNumber: getPtr(int32(1)),
		})
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket))
	})
}

func GetPart_non_existing_upload(s *S3Conf) error {
	testName := "GetPart_non_existing_upload"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		// an object that no multipart upload wrote
		_, err := putObjects(s3client, []string{obj, "victim-dir/1"}, bucket)
		if err != nil {
			return err
		}

		for _, uploadId := range []string{
			uuid.NewString(),
			"invalid upload id",
			"",
			// a posix upload directory is three levels below its bucket:
			// this names the directory holding "victim-dir/1" as an upload
			"../../../victim-dir",
		} {
			query := fmt.Sprintf("part&partNumber=1&uploadId=%v", url.QueryEscape(uploadId))
			resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetNoSuchPartUploadErr(uploadId)); err != nil {
				return fmt.Errorf("upload id %q: %w", uploadId, err)
			}
		}

		return nil
	})
}

func GetPart_incorrect_object_key(s *S3Conf) error {
	testName := "GetPart_incorrect_object_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "dir/my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		for _, key := range []string{"dir/my-ob", "dir/my-obj2", "dir", "my-obj"} {
			_, _, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &key,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(1)),
			})
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)); err != nil {
				return fmt.Errorf("key %q: %w", key, err)
			}
		}

		return nil
	})
}

func GetPart_aborted_upload(s *S3Conf) error {
	testName := "GetPart_aborted_upload"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: &uploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		_, _, err = getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload))
	})
}

func GetPart_non_existing_part(s *S3Conf) error {
	testName := "GetPart_non_existing_part"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}

		// part 3 is uploaded, part 2 is the gap before it
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(3)),
			Body:       bytes.NewReader([]byte("part 3")),
		})
		cancel()
		if err != nil {
			return err
		}

		for _, partNumber := range []int32{2, 4, 10000} {
			query := fmt.Sprintf("part&partNumber=%v&uploadId=%v", partNumber, uploadId)
			// the part is looked up before the range is checked against it
			resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{"Range": "bytes=5000-"})
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetNoSuchPartErr(uploadId, partNumber)); err != nil {
				return fmt.Errorf("part %v: %w", partNumber, err)
			}
		}

		return nil
	})
}

func GetPart_success(s *S3Conf) error {
	testName := "GetPart_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "dir/my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, 1000, 1})
		if err != nil {
			return err
		}

		for i, part := range parts {
			var resp *http.Response
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: part.PartNumber,
			}, withRawResponse(&resp))
			if err != nil {
				return err
			}
			if err := checkPart(out, body, part, data[i], types.MultipartUploadStatusInProgress); err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("expected the response status to be %v, instead got %v", http.StatusOK, resp.StatusCode)
			}
			// a part has none of the object's properties
			for _, header := range []string{"Content-Type", "Last-Modified", "x-amz-version-id", "x-amz-checksum-crc64nvme"} {
				if value := resp.Header.Get(header); value != "" {
					return fmt.Errorf("expected no %v header, instead got %q", header, value)
				}
			}
		}

		return nil
	})
}

func GetPart_overwritten_part(s *S3Conf) error {
	testName := "GetPart_overwritten_part"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
		if err != nil {
			return err
		}

		data := []byte("the part uploaded again")
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
			Body:       bytes.NewReader(data),
		})
		cancel()
		if err != nil {
			return err
		}
		if getString(res.ETag) == getString(parts[0].ETag) {
			return fmt.Errorf("expected the part uploaded again to have another ETag")
		}

		out, body, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return err
		}
		part := types.Part{ETag: res.ETag, PartNumber: getPtr(int32(1))}
		return checkPart(out, body, part, data, types.MultipartUploadStatusInProgress)
	})
}

func GetPart_empty_part(s *S3Conf) error {
	testName := "GetPart_empty_part"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{0})
		if err != nil {
			return err
		}
		input := func() *s3.GetPartInput {
			return &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(1)),
			}
		}

		out, body, err := getPart(s3client, input())
		if err != nil {
			return err
		}
		if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusInProgress); err != nil {
			return err
		}

		// no byte of an empty part can be addressed
		for _, rng := range []string{"bytes=0-0", "bytes=0-", "bytes=0-9"} {
			in := input()
			in.Range = &rng
			_, _, err := getPart(s3client, in)
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidRange)); err != nil {
				return fmt.Errorf("range %v: %w", rng, err)
			}
		}

		// but the last bytes of it are the whole empty part
		in := input()
		in.Range = getPtr("bytes=-5")
		out, body, err = getPart(s3client, in)
		if err != nil {
			return err
		}
		return checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusInProgress)
	})
}

func GetPart_range(s *S3Conf) error {
	testName := "GetPart_range"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		const size = 1000
		// the range is of the second part, not of the bytes before it
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{100, size})
		if err != nil {
			return err
		}

		for _, test := range []struct {
			rng          string
			start, end   int64
			contentRange string
		}{
			{"bytes=0-9", 0, 9, "bytes 0-9/1000"},
			{"bytes=0-0", 0, 0, "bytes 0-0/1000"},
			{"bytes=10-", 10, 999, "bytes 10-999/1000"},
			{"bytes=999-", 999, 999, "bytes 999-999/1000"},
			{"bytes=999-999", 999, 999, "bytes 999-999/1000"},
			{"bytes=-5", 995, 999, "bytes 995-999/1000"},
			{"bytes=00-09", 0, 9, "bytes 0-9/1000"},
			// a range reaching past the part ends with the part
			{"bytes=990-5000", 990, 999, "bytes 990-999/1000"},
			{"bytes=-5000", 0, 999, "bytes 0-999/1000"},
			// a range of the whole part is still a range
			{"bytes=0-", 0, 999, "bytes 0-999/1000"},
			{"bytes=0-999", 0, 999, "bytes 0-999/1000"},
			{"bytes=-1000", 0, 999, "bytes 0-999/1000"},
		} {
			var resp *http.Response
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(2)),
				Range:      &test.rng,
			}, withRawResponse(&resp))
			if err != nil {
				return fmt.Errorf("range %v: %w", test.rng, err)
			}

			if resp.StatusCode != http.StatusPartialContent {
				return fmt.Errorf("range %v: expected the response status to be %v, instead got %v", test.rng, http.StatusPartialContent, resp.StatusCode)
			}
			if !isSameData(body, data[1][test.start:test.end+1]) {
				return fmt.Errorf("range %v: the data differs from the range of the part", test.rng)
			}
			if getString(out.ContentRange) != test.contentRange {
				return fmt.Errorf("range %v: expected the content range to be %v, instead got %v", test.rng, test.contentRange, getString(out.ContentRange))
			}
			if out.ContentLength == nil || *out.ContentLength != test.end-test.start+1 {
				return fmt.Errorf("range %v: expected the content length to be %v, instead got %v", test.rng, test.end-test.start+1, out.ContentLength)
			}
			// the ETag is the one of the part, not of the range
			if getString(out.ETag) != getString(parts[1].ETag) {
				return fmt.Errorf("range %v: expected the ETag to be %v, instead got %v", test.rng, getString(parts[1].ETag), getString(out.ETag))
			}
		}

		return nil
	})
}

func GetPart_unsatisfiable_range(s *S3Conf) error {
	testName := "GetPart_unsatisfiable_range"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		const size = 1000
		// the object would be large enough for these ranges, the part isn't
		uploadId, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{size, minPartSize})
		if err != nil {
			return err
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v", uploadId)

		for _, rng := range []string{"bytes=1000-", "bytes=1000-2000", "bytes=5000-", "bytes=-0"} {
			resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{"Range": rng})
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidRangeErr(rng, size)); err != nil {
				return fmt.Errorf("range %v: %w", rng, err)
			}
		}

		return nil
	})
}

func GetPart_checksum_mode(s *S3Conf) error {
	testName := "GetPart_checksum_mode"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		// the upload has no checksum algorithm: its part has the crc64nvme
		// it was uploaded with all the same
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		data := make([]byte, 1000)
		rand.Read(data)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:            &bucket,
			Key:               &obj,
			UploadId:          mp.UploadId,
			PartNumber:        getPtr(int32(1)),
			Body:              bytes.NewReader(data),
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
		})
		cancel()
		if err != nil {
			return err
		}
		expected := getString(res.ChecksumCRC64NVME)
		if expected == "" {
			return fmt.Errorf("expected UploadPart to return the crc64nvme of the part")
		}
		query := fmt.Sprintf("part&partNumber=1&uploadId=%v", *mp.UploadId)

		for _, test := range []struct {
			mode     string
			rng      string
			checksum string
		}{
			{mode: "", checksum: ""},
			{mode: "ENABLED", checksum: expected},
			// the mode isn't case sensitive
			{mode: "enabled", checksum: expected},
			{mode: "Enabled", checksum: expected},
			// the checksum is of the whole part: a range of all of it has
			// it, a range of less doesn't
			{mode: "ENABLED", rng: "bytes=0-999", checksum: expected},
			{mode: "ENABLED", rng: "bytes=0-", checksum: expected},
			{mode: "ENABLED", rng: "bytes=0-998", checksum: ""},
			{mode: "ENABLED", rng: "bytes=1-", checksum: ""},
		} {
			headers := map[string]string{}
			if test.mode != "" {
				headers["X-Amz-Checksum-Mode"] = test.mode
			}
			if test.rng != "" {
				headers["Range"] = test.rng
			}

			resp, err := sendGetPartRequest(s, bucket, obj, query, headers)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}

			status := http.StatusOK
			if test.rng != "" {
				status = http.StatusPartialContent
			}
			if resp.StatusCode != status {
				return fmt.Errorf("mode %q, range %q: expected the response status to be %v, instead got %v: %s", test.mode, test.rng, status, resp.StatusCode, body)
			}
			if got := resp.Header.Get("x-amz-checksum-crc64nvme"); got != test.checksum {
				return fmt.Errorf("mode %q, range %q: expected the crc64nvme to be %q, instead got %q", test.mode, test.rng, test.checksum, got)
			}
			// the checksum type is the one of an object, a part has none
			if got := resp.Header.Get("x-amz-checksum-type"); got != "" {
				return fmt.Errorf("mode %q, range %q: expected no checksum type, instead got %q", test.mode, test.rng, got)
			}
		}

		return nil
	})
}

func GetPart_with_checksums(s *S3Conf) error {
	testName := "GetPart_with_checksums"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for i, test := range []struct {
			algo types.ChecksumAlgorithm
			t    types.ChecksumType
		}{
			{types.ChecksumAlgorithmCrc32, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmCrc32, types.ChecksumTypeFullObject},
			{types.ChecksumAlgorithmCrc32c, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmCrc32c, types.ChecksumTypeFullObject},
			{types.ChecksumAlgorithmSha1, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmSha256, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmSha512, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmCrc64nvme, types.ChecksumTypeFullObject},
			{types.ChecksumAlgorithmXxhash64, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmXxhash3, types.ChecksumTypeComposite},
			{types.ChecksumAlgorithmXxhash128, types.ChecksumTypeComposite},
		} {
			obj := fmt.Sprintf("obj-%v", i)
			uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, 1000},
				withChecksum(test.algo), withChecksumType(test.t))
			if err != nil {
				return fmt.Errorf("%v %v: %w", test.algo, test.t, err)
			}

			// checkChecksums reads both parts: a part of an upload in
			// progress always has its checksum, a part of a completed one
			// only when its object's checksum is made of its parts'
			checkChecksums := func(status types.MultipartUploadStatus, expect bool) error {
				for j, part := range parts {
					input := &s3.GetPartInput{
						Bucket:       &bucket,
						Key:          &obj,
						UploadId:     &uploadId,
						PartNumber:   part.PartNumber,
						ChecksumMode: types.ChecksumModeEnabled,
					}
					out, body, err := getPart(s3client, input)
					if err != nil {
						return err
					}
					if err := checkPart(out, body, part, data[j], status); err != nil {
						return err
					}

					expected := ""
					if expect {
						expected = getString(getPartChecksum(part, test.algo))
					}
					if got := getString(getGetPartChecksum(out, test.algo)); got != expected {
						return fmt.Errorf("part %v: expected the checksum to be %q, instead got %q", j+1, expected, got)
					}

					// no checksum without the checksum mode
					input.ChecksumMode = ""
					out, _, err = getPart(s3client, input)
					if err != nil {
						return err
					}
					if got := getString(getGetPartChecksum(out, test.algo)); got != "" {
						return fmt.Errorf("part %v: expected no checksum without the checksum mode, instead got %q", j+1, got)
					}

					// nor for a range of the part
					input.ChecksumMode = types.ChecksumModeEnabled
					input.Range = getPtr("bytes=0-9")
					out, _, err = getPart(s3client, input)
					if err != nil {
						return err
					}
					if got := getString(getGetPartChecksum(out, test.algo)); got != "" {
						return fmt.Errorf("part %v: expected no checksum for a range, instead got %q", j+1, got)
					}
				}
				return nil
			}

			if err := checkChecksums(types.MultipartUploadStatusInProgress, true); err != nil {
				return fmt.Errorf("%v %v, in progress: %w", test.algo, test.t, err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:       &bucket,
				Key:          &obj,
				UploadId:     &uploadId,
				ChecksumType: test.t,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{completedPartFromPart(parts[0]), completedPartFromPart(parts[1])},
				},
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%v %v: %w", test.algo, test.t, err)
			}

			if err := checkChecksums(types.MultipartUploadStatusCompleted, test.t == types.ChecksumTypeComposite); err != nil {
				return fmt.Errorf("%v %v, completed: %w", test.algo, test.t, err)
			}
		}

		return nil
	})
}

func GetPart_presigned_url(s *S3Conf) error {
	testName := "GetPart_presigned_url"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
		if err != nil {
			return err
		}

		req, err := createPresignedReq(http.MethodGet, s.endpoint,
			fmt.Sprintf("%v/%v?part&partNumber=1&uploadId=%v", bucket, obj, uploadId),
			s.awsID, s.awsSecret, s.awsRegion, time.Now(), map[string]string{"Range": "bytes=0-99"})
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}

		if resp.StatusCode != http.StatusPartialContent {
			return fmt.Errorf("expected the response status to be %v, instead got %v: %s", http.StatusPartialContent, resp.StatusCode, body)
		}
		if !isSameData(body, data[0][:100]) {
			return fmt.Errorf("the data differs from the range of the part")
		}
		if got := resp.Header.Get("ETag"); got != getString(parts[0].ETag) {
			return fmt.Errorf("expected the ETag to be %v, instead got %v", getString(parts[0].ETag), got)
		}
		if got := resp.Header.Get("x-amz-multipart-upload-status"); got != string(types.MultipartUploadStatusInProgress) {
			return fmt.Errorf("expected the upload status to be %v, instead got %q", types.MultipartUploadStatusInProgress, got)
		}

		return nil
	})
}

func GetPart_completed_success(s *S3Conf) error {
	testName := "GetPart_completed_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "dir/my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, minPartSize, 1000})
		if err != nil {
			return err
		}

		res, err := completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}

		for i, part := range parts {
			var resp *http.Response
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: part.PartNumber,
			}, withRawResponse(&resp))
			if err != nil {
				return err
			}
			// a part keeps the ETag it was uploaded with
			if err := checkPart(out, body, part, data[i], types.MultipartUploadStatusCompleted); err != nil {
				return err
			}
			if getString(out.ETag) == getString(res.ETag) {
				return fmt.Errorf("part %v: expected the ETag of the part, instead got the one of the object", i+1)
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("expected the response status to be %v, instead got %v", http.StatusOK, resp.StatusCode)
			}
			for _, header := range []string{"Content-Type", "Last-Modified", "x-amz-mp-parts-count"} {
				if value := resp.Header.Get(header); value != "" {
					return fmt.Errorf("expected no %v header, instead got %q", header, value)
				}
			}
		}

		for _, partNumber := range []int32{4, 5, 10000} {
			query := fmt.Sprintf("part&partNumber=%v&uploadId=%v", partNumber, uploadId)
			resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetNoSuchPartErr(uploadId, partNumber)); err != nil {
				return fmt.Errorf("part %v: %w", partNumber, err)
			}
		}

		// the upload is gone for the actions that work on uploads in progress
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: &uploadId,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)); err != nil {
			return err
		}

		// and the key doesn't make another upload's part the completed one's
		_, _, err = getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        getPtr("dir/my-obj2"),
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload))
	})
}

// GetPart_completed_part_left_out checks that a part that was uploaded, but
// isn't one of the parts its upload was completed with, is gone
func GetPart_completed_part_left_out(s *S3Conf) error {
	testName := "GetPart_completed_part_left_out"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, 1000, 500})
		if err != nil {
			return err
		}

		// the part can be read until the upload is completed without it
		out, body, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: parts[2].PartNumber,
		})
		if err != nil {
			return err
		}
		if err := checkPart(out, body, parts[2], data[2], types.MultipartUploadStatusInProgress); err != nil {
			return err
		}

		_, err = completeMp(s3client, bucket, obj, uploadId, parts[:2])
		if err != nil {
			return err
		}

		query := fmt.Sprintf("part&partNumber=3&uploadId=%v", uploadId)
		resp, err := sendGetPartRequest(s, bucket, obj, query, nil)
		if err != nil {
			return err
		}
		if err := checkHTTPResponseApiErr(resp, s3err.GetNoSuchPartErr(uploadId, 3)); err != nil {
			return err
		}

		for i, part := range parts[:2] {
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: part.PartNumber,
			})
			if err != nil {
				return err
			}
			if err := checkPart(out, body, part, data[i], types.MultipartUploadStatusCompleted); err != nil {
				return err
			}
		}

		return nil
	})
}

func GetPart_completed_range(s *S3Conf) error {
	testName := "GetPart_completed_range"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		const size = 1000
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, size})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}

		// the ranges are of the second part, which starts at 5MiB in the object
		for _, test := range []struct {
			rng          string
			start, end   int64
			contentRange string
		}{
			{"bytes=0-9", 0, 9, "bytes 0-9/1000"},
			{"bytes=10-", 10, 999, "bytes 10-999/1000"},
			{"bytes=-5", 995, 999, "bytes 995-999/1000"},
			{"bytes=990-5000", 990, 999, "bytes 990-999/1000"},
			{"bytes=0-", 0, 999, "bytes 0-999/1000"},
		} {
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(2)),
				Range:      &test.rng,
			})
			if err != nil {
				return fmt.Errorf("range %v: %w", test.rng, err)
			}
			if !isSameData(body, data[1][test.start:test.end+1]) {
				return fmt.Errorf("range %v: the data differs from the range of the part", test.rng)
			}
			if getString(out.ContentRange) != test.contentRange {
				return fmt.Errorf("range %v: expected the content range to be %v, instead got %v", test.rng, test.contentRange, getString(out.ContentRange))
			}
			if getString(out.ETag) != getString(parts[1].ETag) {
				return fmt.Errorf("range %v: expected the ETag to be %v, instead got %v", test.rng, getString(parts[1].ETag), getString(out.ETag))
			}
			if out.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
				return fmt.Errorf("range %v: expected the upload status to be %v, instead got %v", test.rng, types.MultipartUploadStatusCompleted, out.MultipartUploadStatus)
			}
		}

		// the first part ends where it ends, however much object follows it
		out, body, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
			Range:      getPtr(fmt.Sprintf("bytes=%v-", minPartSize-10)),
		})
		if err != nil {
			return err
		}
		if !isSameData(body, data[0][minPartSize-10:]) {
			return fmt.Errorf("the data differs from the end of the first part")
		}
		expected := fmt.Sprintf("bytes %v-%v/%v", minPartSize-10, minPartSize-1, minPartSize)
		if getString(out.ContentRange) != expected {
			return fmt.Errorf("expected the content range to be %v, instead got %v", expected, getString(out.ContentRange))
		}

		query := fmt.Sprintf("part&partNumber=2&uploadId=%v", uploadId)
		for _, rng := range []string{"bytes=1000-", "bytes=-0"} {
			resp, err := sendGetPartRequest(s, bucket, obj, query, map[string]string{"Range": rng})
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidRangeErr(rng, size)); err != nil {
				return fmt.Errorf("range %v: %w", rng, err)
			}
		}

		return nil
	})
}

func GetPart_completed_non_consecutive_parts(s *S3Conf) error {
	testName := "GetPart_completed_non_consecutive_parts"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			obj         string
			partNumbers []int32
		}{
			// a part number is skipped, or the first one is
			{"skipped-part", []int32{1, 3}},
			{"skipped-first-part", []int32{2, 3}},
		} {
			mp, err := createMp(s3client, bucket, test.obj)
			if err != nil {
				return err
			}

			parts := make([]types.Part, 0, len(test.partNumbers))
			for i, partNumber := range test.partNumbers {
				// only the last part may be smaller than the minimum
				size := minPartSize
				if i == len(test.partNumbers)-1 {
					size = 1000
				}
				ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
				out, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:     &bucket,
					Key:        &test.obj,
					UploadId:   mp.UploadId,
					PartNumber: &partNumber,
					Body:       bytes.NewReader(make([]byte, size)),
				})
				cancel()
				if err != nil {
					return err
				}
				parts = append(parts, types.Part{ETag: out.ETag, PartNumber: &partNumber})
			}

			_, err = completeMp(s3client, bucket, test.obj, *mp.UploadId, parts)
			if err != nil {
				return err
			}

			// none of the parts can be read, uploaded or not
			for partNumber := int32(1); partNumber <= 4; partNumber++ {
				_, _, err := getPart(s3client, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &test.obj,
					UploadId:   mp.UploadId,
					PartNumber: &partNumber,
				})
				if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrGetPartNonConsecutiveParts)); err != nil {
					return fmt.Errorf("%v, part %v: %w", test.obj, partNumber, err)
				}
			}

			// the object itself is read as any other
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.GetObject(ctx, &s3.GetObjectInput{
				Bucket:     &bucket,
				Key:        &test.obj,
				PartNumber: getPtr(int32(1)),
			})
			cancel()
			if err != nil {
				return fmt.Errorf("%v: %w", test.obj, err)
			}
			out.Body.Close()
		}

		return nil
	})
}

func GetPart_completed_replaced_object(s *S3Conf) error {
	testName := "GetPart_completed_replaced_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		input := func(obj, uploadId string) *s3.GetPartInput {
			return &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(1)),
			}
		}
		complete := func(obj string) (string, error) {
			uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
			if err != nil {
				return "", err
			}
			_, err = completeMp(s3client, bucket, obj, uploadId, parts)
			if err != nil {
				return "", err
			}
			_, _, err = getPart(s3client, input(obj, uploadId))
			return uploadId, err
		}

		// the upload is gone with the object it wrote: once the object is
		// written again, by a PutObject
		replaced, err := complete("replaced")
		if err != nil {
			return err
		}
		_, err = putObjects(s3client, []string{"replaced"}, bucket)
		if err != nil {
			return err
		}
		_, _, err = getPart(s3client, input("replaced", replaced))
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)); err != nil {
			return fmt.Errorf("replaced object: %w", err)
		}

		// or by another multipart upload, which is then the one to read
		first, err := complete("completed-again")
		if err != nil {
			return err
		}
		second, err := complete("completed-again")
		if err != nil {
			return err
		}
		_, _, err = getPart(s3client, input("completed-again", first))
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)); err != nil {
			return fmt.Errorf("object of another upload: %w", err)
		}
		_, _, err = getPart(s3client, input("completed-again", second))
		if err != nil {
			return fmt.Errorf("object of another upload: %w", err)
		}

		// and once the object is deleted
		deleted, err := complete("deleted")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    getPtr("deleted"),
		})
		cancel()
		if err != nil {
			return err
		}
		_, _, err = getPart(s3client, input("deleted", deleted))
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)); err != nil {
			return fmt.Errorf("deleted object: %w", err)
		}

		return nil
	})
}

// GetPart_completed_copied_object checks that a copy of an object written by
// a multipart upload isn't read as a part of that upload: the upload is of
// the key it was completed as only
func GetPart_completed_copied_object(s *S3Conf) error {
	testName := "GetPart_completed_copied_object"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		src, dst := "source", "copy"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, src, []int64{1000})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, src, uploadId, parts)
		if err != nil {
			return err
		}

		// the copy takes the metadata of its source
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:            &bucket,
			Key:               &dst,
			CopySource:        getPtr(fmt.Sprintf("%v/%v", bucket, src)),
			MetadataDirective: types.MetadataDirectiveCopy,
		})
		cancel()
		if err != nil {
			return err
		}

		_, _, err = getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &dst,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload)); err != nil {
			return fmt.Errorf("copy: %w", err)
		}

		// the source is still the object of the upload
		out, body, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &src,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return fmt.Errorf("source: %w", err)
		}
		return checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusCompleted)
	})
}

// GetPart_completed_with_upload_in_progress checks that a completed upload
// and one in progress for the same key are each read by their own upload ID
func GetPart_completed_with_upload_in_progress(s *S3Conf) error {
	testName := "GetPart_completed_with_upload_in_progress"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		completedId, completedParts, completedData, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, obj, completedId, completedParts)
		if err != nil {
			return err
		}

		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{500})
		if err != nil {
			return err
		}

		out, body, err := getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &completedId,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return err
		}
		if err := checkPart(out, body, completedParts[0], completedData[0], types.MultipartUploadStatusCompleted); err != nil {
			return err
		}

		out, body, err = getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return err
		}
		if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusInProgress); err != nil {
			return err
		}

		// aborting the one in progress leaves the completed one as it is
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: &uploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		out, body, err = getPart(s3client, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &completedId,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return err
		}
		return checkPart(out, body, completedParts[0], completedData[0], types.MultipartUploadStatusCompleted)
	})
}

func GetPart_versioning_version_id(s *S3Conf) error {
	testName := "GetPart_versioning_version_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
		if err != nil {
			return err
		}
		input := &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		}

		res, err := completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}
		if getString(res.VersionId) == "" {
			return fmt.Errorf("expected the completed upload to have a version ID")
		}

		// checkVersion reads the part of the version the upload was completed as
		checkVersion := func() error {
			out, body, err := getPart(s3client, input)
			if err != nil {
				return err
			}
			if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusCompleted); err != nil {
				return err
			}
			if getString(out.VersionId) != *res.VersionId {
				return fmt.Errorf("expected the version ID to be %v, instead got %v", *res.VersionId, getString(out.VersionId))
			}
			return nil
		}
		if err := checkVersion(); err != nil {
			return err
		}

		// the version stays readable under a newer version of the object
		_, err = putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		if err := checkVersion(); err != nil {
			return fmt.Errorf("noncurrent version: %w", err)
		}

		// and under a delete marker
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}
		if err := checkVersion(); err != nil {
			return fmt.Errorf("version under a delete marker: %w", err)
		}

		// until the version itself is deleted
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &obj,
			VersionId: res.VersionId,
		})
		cancel()
		if err != nil {
			return err
		}
		_, _, err = getPart(s3client, input)
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload))
	}, withVersioning(types.BucketVersioningStatusEnabled))
}

func GetPart_versioning_null_version(s *S3Conf) error {
	testName := "GetPart_versioning_null_version"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{1000})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}
		input := &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        &obj,
			UploadId:   &uploadId,
			PartNumber: getPtr(int32(1)),
		}

		// an upload completed while versioning is suspended is the null version
		checkNullVersion := func() error {
			out, body, err := getPart(s3client, input)
			if err != nil {
				return err
			}
			if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusCompleted); err != nil {
				return err
			}
			if getString(out.VersionId) != "null" {
				return fmt.Errorf("expected the version ID to be null, instead got %q", getString(out.VersionId))
			}
			return nil
		}
		if err := checkNullVersion(); err != nil {
			return err
		}

		// which a version written after versioning is enabled doesn't replace
		if err := putBucketVersioningStatus(s3client, bucket, types.BucketVersioningStatusEnabled); err != nil {
			return err
		}
		_, err = putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		if err := checkNullVersion(); err != nil {
			return fmt.Errorf("null version under a newer version: %w", err)
		}

		// but an object written with versioning suspended does
		if err := putBucketVersioningStatus(s3client, bucket, types.BucketVersioningStatusSuspended); err != nil {
			return err
		}
		_, err = putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		_, _, err = getPart(s3client, input)
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchPartUpload))
	}, withVersioning(types.BucketVersioningStatusSuspended))
}

func GetPart_access_denied(s *S3Conf) error {
	testName := "GetPart_access_denied"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		inProgress, _, _, err := uploadPartsWithData(s3client, bucket, "in-progress", []int64{100})
		if err != nil {
			return err
		}
		completed, parts, _, err := uploadPartsWithData(s3client, bucket, "completed", []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, "completed", completed, parts)
		if err != nil {
			return err
		}

		for _, test := range []struct {
			obj        string
			uploadId   string
			partNumber int32
			rng        *string
		}{
			{obj: "in-progress", uploadId: inProgress, partNumber: 1},
			{obj: "completed", uploadId: completed, partNumber: 1},
			// what the part is, or whether there is one, isn't told either
			{obj: "in-progress", uploadId: inProgress, partNumber: 2},
			{obj: "completed", uploadId: completed, partNumber: 2},
			{obj: "in-progress", uploadId: inProgress, partNumber: 1, rng: getPtr("bytes=5000-")},
			{obj: "completed", uploadId: completed, partNumber: 1, rng: getPtr("bytes=5000-")},
		} {
			_, _, err := getPart(userClient, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &test.obj,
				UploadId:   &test.uploadId,
				PartNumber: &test.partNumber,
				Range:      test.rng,
			})
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
				return fmt.Errorf("%v, part %v: %w", test.obj, test.partNumber, err)
			}
		}

		return nil
	})
}

// GetPart_non_existing_upload_access checks that only a caller allowed to
// read the object is told that an upload doesn't exist
func GetPart_non_existing_upload_access(s *S3Conf) error {
	testName := "GetPart_non_existing_upload_access"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		obj := "my-obj"
		aborted, _, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: &aborted,
		})
		cancel()
		if err != nil {
			return err
		}

		getParts := func(expected s3err.APIError) error {
			for _, uploadId := range []string{aborted, uuid.NewString(), "invalid upload id"} {
				_, _, err := getPart(userClient, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &obj,
					UploadId:   &uploadId,
					PartNumber: getPtr(int32(1)),
				})
				if err := checkApiErr(err, expected); err != nil {
					return fmt.Errorf("upload id %q: %w", uploadId, err)
				}
			}
			return nil
		}

		accessDenied := s3err.GetAPIError(s3err.ErrAccessDenied)
		noSuchUpload := s3err.GetAPIError(s3err.ErrNoSuchPartUpload)

		if err := getParts(accessDenied); err != nil {
			return fmt.Errorf("no policy: %w", err)
		}

		resource := fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket)
		for _, test := range []struct {
			actions  string
			expected s3err.APIError
		}{
			{`"s3:GetIncompleteUpload"`, accessDenied},
			{`["s3:ListMultipartUploadParts","s3:AbortMultipartUpload","s3:PutObject"]`, accessDenied},
			// either action that reads an object will do
			{`"s3:GetObject"`, noSuchUpload},
			{`"s3:GetObjectVersion"`, noSuchUpload},
		} {
			policy := genPolicyDoc("Allow", fmt.Sprintf(`"%s"`, testuser.access), test.actions, resource)
			if err := putBucketPolicy(s3client, bucket, policy); err != nil {
				return err
			}
			if err := getParts(test.expected); err != nil {
				return fmt.Errorf("%v: %w", test.actions, err)
			}
		}

		return nil
	})
}

// GetPart_policy_actions checks the actions a part is read with: the one to
// read the object, and another one to read an upload that isn't completed
func GetPart_policy_actions(s *S3Conf) error {
	testName := "GetPart_policy_actions"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		inProgress, _, _, err := uploadPartsWithData(s3client, bucket, "in-progress", []int64{100})
		if err != nil {
			return err
		}
		completed, parts, _, err := uploadPartsWithData(s3client, bucket, "completed", []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, "completed", completed, parts)
		if err != nil {
			return err
		}

		resource := fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket)
		for _, test := range []struct {
			actions         string
			inProgressAllow bool
			completedAllow  bool
		}{
			{actions: `"s3:GetObject"`, completedAllow: true},
			{actions: `"s3:GetIncompleteUpload"`},
			{actions: `"s3:GetObjectVersion"`},
			{actions: `["s3:GetObjectVersion","s3:GetIncompleteUpload"]`},
			// listing the parts of an upload isn't reading them
			{actions: `["s3:GetObject","s3:ListMultipartUploadParts","s3:AbortMultipartUpload","s3:PutObject"]`, completedAllow: true},
			{actions: `["s3:GetObject","s3:GetIncompleteUpload"]`, inProgressAllow: true, completedAllow: true},
			{actions: `"s3:Get*"`, inProgressAllow: true, completedAllow: true},
			{actions: `"s3:*"`, inProgressAllow: true, completedAllow: true},
		} {
			policy := genPolicyDoc("Allow", fmt.Sprintf(`"%s"`, testuser.access), test.actions, resource)
			if err := putBucketPolicy(s3client, bucket, policy); err != nil {
				return err
			}

			for _, upload := range []struct {
				obj      string
				uploadId string
				allow    bool
			}{
				{"in-progress", inProgress, test.inProgressAllow},
				{"completed", completed, test.completedAllow},
			} {
				_, _, err := getPart(userClient, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &upload.obj,
					UploadId:   &upload.uploadId,
					PartNumber: getPtr(int32(1)),
				})
				if upload.allow {
					if err != nil {
						return fmt.Errorf("%v, %v upload: %w", test.actions, upload.obj, err)
					}
					continue
				}
				if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
					return fmt.Errorf("%v, %v upload: %w", test.actions, upload.obj, err)
				}
			}
		}

		return nil
	})
}

func GetPart_policy_explicit_deny(s *S3Conf) error {
	testName := "GetPart_policy_explicit_deny"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		inProgress, _, _, err := uploadPartsWithData(s3client, bucket, "in-progress", []int64{100})
		if err != nil {
			return err
		}
		completed, parts, _, err := uploadPartsWithData(s3client, bucket, "completed", []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, "completed", completed, parts)
		if err != nil {
			return err
		}

		principal := fmt.Sprintf(`"%s"`, testuser.access)
		resource := fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket)
		statement := func(effect, action string) string {
			return fmt.Sprintf(`{"Effect": "%s", "Principal": %s, "Action": "%s", "Resource": %s}`, effect, principal, action, resource)
		}

		for _, test := range []struct {
			deny            string
			inProgressAllow bool
			completedAllow  bool
		}{
			// a denied s3:GetIncompleteUpload only keeps the uploads in
			// progress from being read
			{deny: "s3:GetIncompleteUpload", completedAllow: true},
			{deny: "s3:GetObject"},
			// neither upload has a version
			{deny: "s3:GetObjectVersion", inProgressAllow: true, completedAllow: true},
		} {
			policy := fmt.Sprintf(`{"Statement": [%s, %s]}`, statement("Allow", "s3:*"), statement("Deny", test.deny))
			if err := putBucketPolicy(s3client, bucket, policy); err != nil {
				return err
			}

			for _, upload := range []struct {
				obj      string
				uploadId string
				allow    bool
			}{
				{"in-progress", inProgress, test.inProgressAllow},
				{"completed", completed, test.completedAllow},
			} {
				_, _, err := getPart(userClient, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &upload.obj,
					UploadId:   &upload.uploadId,
					PartNumber: getPtr(int32(1)),
				})
				if upload.allow {
					if err != nil {
						return fmt.Errorf("deny %v, %v upload: %w", test.deny, upload.obj, err)
					}
					continue
				}
				// the denial names the action that was denied
				expected := s3err.GetExplicitDenyAccessErr(testuser.access, test.deny,
					fmt.Sprintf("arn:aws:s3:::%s/%s", bucket, upload.obj), "a resource-based policy")
				if err := checkApiErr(err, expected); err != nil {
					return fmt.Errorf("deny %v, %v upload: %w", test.deny, upload.obj, err)
				}
			}
		}

		return nil
	})
}

// GetPart_policy_versioning_actions checks that a part of an upload
// completed as a version of its object is read with s3:GetObjectVersion
func GetPart_policy_versioning_actions(s *S3Conf) error {
	testName := "GetPart_policy_versioning_actions"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, obj, uploadId, parts)
		if err != nil {
			return err
		}

		resource := fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket)
		for _, test := range []struct {
			actions string
			allow   bool
		}{
			{actions: `"s3:GetObject"`},
			{actions: `["s3:GetObject","s3:GetIncompleteUpload"]`},
			{actions: `"s3:GetObjectVersion"`, allow: true},
		} {
			policy := genPolicyDoc("Allow", fmt.Sprintf(`"%s"`, testuser.access), test.actions, resource)
			if err := putBucketPolicy(s3client, bucket, policy); err != nil {
				return err
			}

			_, _, err := getPart(userClient, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: getPtr(int32(1)),
			})
			if test.allow {
				if err != nil {
					return fmt.Errorf("%v: %w", test.actions, err)
				}
				continue
			}
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
				return fmt.Errorf("%v: %w", test.actions, err)
			}
		}

		return nil
	}, withVersioning(types.BucketVersioningStatusEnabled))
}

// GetPart_acl_read_grant checks that a READ grant, which reads objects,
// reads the parts of completed uploads only
func GetPart_acl_read_grant(s *S3Conf) error {
	testName := "GetPart_acl_read_grant"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		inProgress, _, _, err := uploadPartsWithData(s3client, bucket, "in-progress", []int64{100})
		if err != nil {
			return err
		}
		completed, parts, data, err := uploadPartsWithData(s3client, bucket, "completed", []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(s3client, bucket, "completed", completed, parts)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.PutBucketAcl(ctx, &s3.PutBucketAclInput{
			Bucket:    &bucket,
			GrantRead: &testuser.access,
		})
		cancel()
		if err != nil {
			return err
		}

		out, body, err := getPart(userClient, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        getPtr("completed"),
			UploadId:   &completed,
			PartNumber: getPtr(int32(1)),
		})
		if err != nil {
			return fmt.Errorf("completed upload: %w", err)
		}
		if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusCompleted); err != nil {
			return err
		}

		_, _, err = getPart(userClient, &s3.GetPartInput{
			Bucket:     &bucket,
			Key:        getPtr("in-progress"),
			UploadId:   &inProgress,
			PartNumber: getPtr(int32(1)),
		})
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return fmt.Errorf("upload in progress: %w", err)
		}

		return nil
	}, withOwnership(types.ObjectOwnershipBucketOwnerPreferred))
}

// GetPart_anonymous_access checks that an anonymous request, which is
// authorized before its upload is looked up, needs every action a part can
// be read with
func GetPart_anonymous_access(s *S3Conf) error {
	testName := "GetPart_anonymous_access"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		rootClient := s.GetClient()
		inProgress, _, _, err := uploadPartsWithData(rootClient, bucket, "in-progress", []int64{100})
		if err != nil {
			return err
		}
		completed, parts, _, err := uploadPartsWithData(rootClient, bucket, "completed", []int64{100})
		if err != nil {
			return err
		}
		_, err = completeMp(rootClient, bucket, "completed", completed, parts)
		if err != nil {
			return err
		}

		getParts := func(allow bool) error {
			for _, upload := range []struct {
				obj      string
				uploadId string
			}{
				{"in-progress", inProgress},
				{"completed", completed},
			} {
				_, _, err := getPart(s3client, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &upload.obj,
					UploadId:   &upload.uploadId,
					PartNumber: getPtr(int32(1)),
				})
				if allow {
					if err != nil {
						return fmt.Errorf("%v upload: %w", upload.obj, err)
					}
					continue
				}
				if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
					return fmt.Errorf("%v upload: %w", upload.obj, err)
				}
			}
			return nil
		}

		if err := getParts(false); err != nil {
			return fmt.Errorf("private bucket: %w", err)
		}

		resource := fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket)
		for _, test := range []struct {
			actions string
			allow   bool
		}{
			{actions: `"s3:GetObject"`},
			{actions: `["s3:GetObject","s3:GetObjectVersion"]`},
			{actions: `["s3:GetObject","s3:GetIncompleteUpload"]`},
			{actions: `["s3:GetObject","s3:GetObjectVersion","s3:GetIncompleteUpload"]`, allow: true},
		} {
			policy := genPolicyDoc("Allow", `"*"`, test.actions, resource)
			if err := putBucketPolicy(rootClient, bucket, policy); err != nil {
				return err
			}
			if err := getParts(test.allow); err != nil {
				return fmt.Errorf("public %v: %w", test.actions, err)
			}
		}

		// a public READ grant doesn't make the parts public
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = rootClient.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: &bucket})
		cancel()
		if err != nil {
			return err
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = rootClient.PutBucketAcl(ctx, &s3.PutBucketAclInput{
			Bucket: &bucket,
			ACL:    types.BucketCannedACLPublicRead,
		})
		cancel()
		if err != nil {
			return err
		}
		if err := getParts(false); err != nil {
			return fmt.Errorf("public-read acl: %w", err)
		}

		return nil
	}, withAnonymousClient(), withOwnership(types.ObjectOwnershipBucketOwnerPreferred))
}

func GetPart_data_integrity_etag(s *S3Conf) error {
	testName := "GetPart_data_integrity_etag"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, 1000})
		if err != nil {
			return err
		}

		// the parts keep their checksum ETag through the completion
		for _, status := range []types.MultipartUploadStatus{
			types.MultipartUploadStatusInProgress,
			types.MultipartUploadStatusCompleted,
		} {
			if status == types.MultipartUploadStatusCompleted {
				_, err := completeMp(s3client, bucket, obj, uploadId, parts)
				if err != nil {
					return err
				}
			}

			for i, part := range parts {
				out, body, err := getPart(s3client, &s3.GetPartInput{
					Bucket:     &bucket,
					Key:        &obj,
					UploadId:   &uploadId,
					PartNumber: part.PartNumber,
				})
				if err != nil {
					return err
				}
				if err := checkPart(out, body, part, data[i], status); err != nil {
					return err
				}
			}
		}

		return nil
	})
}

// GetPart_race_upload_part reads a part while it's uploaded again and again.
// Every read is one upload of the part as a whole.
func GetPart_race_upload_part(s *S3Conf) error {
	testName := "GetPart_race_upload_part"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		const size = 256 * 1024
		// each upload of the part is of a single byte value, so that a body
		// made of two uploads shows
		partData := func(fill byte) []byte {
			return bytes.Repeat([]byte{fill}, size)
		}

		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		uploadPart := func(fill byte) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err := s3client.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   mp.UploadId,
				PartNumber: getPtr(int32(1)),
				Body:       bytes.NewReader(partData(fill)),
			})
			return err
		}
		if err := uploadPart(0); err != nil {
			return err
		}

		stop := make(chan struct{})
		var writers sync.WaitGroup
		writeErrs := make([]error, 3)
		for w := range writeErrs {
			writers.Add(1)
			go func() {
				defer writers.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					if err := uploadPart(byte(w*80 + i%80)); err != nil {
						writeErrs[w] = err
						return
					}
				}
			}()
		}

		readErr := raceWorkers(6, 20, func(_, _ int) error {
			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   mp.UploadId,
				PartNumber: getPtr(int32(1)),
			})
			if err != nil {
				return err
			}
			if out.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
				return fmt.Errorf("expected the upload status to be %v, instead got %v", types.MultipartUploadStatusInProgress, out.MultipartUploadStatus)
			}
			if len(body) != size || !isSameData(body, partData(body[0])) {
				return fmt.Errorf("the part read is not one upload of it as a whole: %v bytes", len(body))
			}
			return nil
		})

		close(stop)
		writers.Wait()
		for _, err := range writeErrs {
			if err != nil {
				return fmt.Errorf("upload part: %w", err)
			}
		}

		return readErr
	})
}

// GetPart_race_complete reads the parts of uploads while they are
// completed. A part reads the same from the upload and from the object it
// becomes, and there is no moment the upload is gone in between.
func GetPart_race_complete(s *S3Conf) error {
	testName := "GetPart_race_complete"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for i := range 5 {
			obj := fmt.Sprintf("obj-%v", i)
			uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj, []int64{minPartSize, 1000})
			if err != nil {
				return err
			}

			start := make(chan struct{})
			var readers sync.WaitGroup
			readErrs := make([]error, 6)
			for r := range readErrs {
				readers.Add(1)
				go func() {
					defer readers.Done()
					<-start
					for n := range 10 {
						part := (r + n) % len(parts)
						var out *s3.GetPartOutput
						var body []byte
						var err error
						// a read that comes right between the upload and its
						// object is told to come back
						for range 50 {
							out, body, err = getPart(s3client, &s3.GetPartInput{
								Bucket:     &bucket,
								Key:        &obj,
								UploadId:   &uploadId,
								PartNumber: parts[part].PartNumber,
							})
							if checkApiErr(err, s3err.GetAPIError(s3err.ErrSlowDown)) != nil {
								break
							}
							time.Sleep(20 * time.Millisecond)
						}
						if err != nil {
							readErrs[r] = err
							return
						}
						if err := checkPart(out, body, parts[part], data[part], out.MultipartUploadStatus); err != nil {
							readErrs[r] = err
							return
						}
					}
				}()
			}

			close(start)
			_, err = completeMp(s3client, bucket, obj, uploadId, parts)
			readers.Wait()
			if err != nil {
				return err
			}
			for _, err := range readErrs {
				if err != nil {
					return fmt.Errorf("get part during the completion: %w", err)
				}
			}

			out, body, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: parts[0].PartNumber,
			})
			if err != nil {
				return err
			}
			if err := checkPart(out, body, parts[0], data[0], types.MultipartUploadStatusCompleted); err != nil {
				return err
			}
		}

		return nil
	})
}

func GetPart_sse(s *S3Conf) error {
	testName := "GetPart_sse"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return forEachSSE(s, func(e objectSSE) error {
			if e == sseC {
				// GetPart doesn't support it
				return nil
			}
			obj := "my-obj"
			uploadId, parts, data, err := uploadPartsWithData(s3client, bucket, obj,
				[]int64{5 << 20, 100_000}, withSSE(e))
			if err != nil {
				return err
			}

			checkParts := func() error {
				for i, part := range parts {
					input := &s3.GetPartInput{
						Bucket:     &bucket,
						Key:        &obj,
						UploadId:   &uploadId,
						PartNumber: part.PartNumber,
					}
					e.apply(input)
					out, body, err := getPart(s3client, input)
					if err != nil {
						return err
					}
					if err := e.check(out); err != nil {
						return err
					}
					if aws.ToInt64(out.ContentLength) != *part.Size {
						return fmt.Errorf("part %v: expected the length to be %v, instead got %v",
							*part.PartNumber, *part.Size, aws.ToInt64(out.ContentLength))
					}
					if !bytes.Equal(body, data[i]) {
						return fmt.Errorf("part %v: the data differs from the uploaded data", *part.PartNumber)
					}
				}
				return nil
			}

			if err := checkParts(); err != nil {
				return fmt.Errorf("before the completion: %w", err)
			}
			if _, err := completeMp(s3client, bucket, obj, uploadId, parts); err != nil {
				return err
			}
			if err := checkParts(); err != nil {
				return fmt.Errorf("after the completion: %w", err)
			}
			return nil
		})
	})
}

func GetPart_sse_c_not_supported(s *S3Conf) error {
	testName := "GetPart_sse_c_not_supported"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100}, withSSE(sseC))
		if err != nil {
			return err
		}
		check := func() error {
			_, _, err := getPart(s3client, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: parts[0].PartNumber,
			})
			return checkApiErr(err, s3err.GetAPIError(s3err.ErrSSECNotSupported))
		}

		if err := check(); err != nil {
			return fmt.Errorf("before the completion: %w", err)
		}
		if _, err := completeMp(s3client, bucket, obj, uploadId, parts); err != nil {
			return err
		}
		if err := check(); err != nil {
			return fmt.Errorf("after the completion: %w", err)
		}
		return nil
	})
}

func GetPart_sse_unsupported_headers(s *S3Conf) error {
	testName := "GetPart_sse_unsupported_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100})
		if err != nil {
			return err
		}
		return checkUnsupportedSSEHeaders(checkApiErr, func(ctx context.Context, opts ...func(*s3.Options)) error {
			_, err := s3client.GetPart(ctx, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &obj,
				UploadId:   &uploadId,
				PartNumber: parts[0].PartNumber,
			}, opts...)
			return err
		})
	})
}
