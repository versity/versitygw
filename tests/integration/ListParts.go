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
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func ListParts_incorrect_uploadId(s *S3Conf) error {
	testName := "ListParts_incorrect_uploadId"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      getPtr("my-obj"),
			UploadId: getPtr("invalid uploadId"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)); err != nil {
			return err
		}

		return nil
	})
}

func ListParts_upload_id_path_traversal(s *S3Conf) error {
	testName := "ListParts_upload_id_path_traversal"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"victim-dir/1"}, bucket)
		if err != nil {
			return err
		}

		// A posix upload directory is three levels below its bucket, so
		// the upload ID names the directory holding "victim-dir/1", which
		// would be listed as part 1.
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      getPtr("my-obj"),
			UploadId: getPtr("../../../victim-dir"),
		})
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload))
	})
}

func ListParts_malformed_upload_id(s *S3Conf) error {
	testName := "ListParts_malformed_upload_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// A part number marker that isn't an integer is reported ahead of a
		// malformed upload ID, a negative one or negative max parts after it.
		for i, test := range []struct {
			input       *s3.ListPartsInput
			expectedErr s3err.S3Error
		}{
			{
				&s3.ListPartsInput{PartNumberMarker: getPtr("invalid")},
				s3err.GetInvalidArgMaxLimiter("part-number-marker", "invalid"),
			},
			{
				&s3.ListPartsInput{PartNumberMarker: getPtr("-14")},
				s3err.GetAPIError(s3err.ErrNoSuchUpload),
			},
			{
				&s3.ListPartsInput{MaxParts: getPtr(int32(-3))},
				s3err.GetAPIError(s3err.ErrNoSuchUpload),
			},
		} {
			test.input.Bucket = &bucket
			test.input.Key = getPtr("my-obj")
			test.input.UploadId = getPtr("../invalid-upload")

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.ListParts(ctx, test.input)
			cancel()
			if err := checkApiErr(err, test.expectedErr); err != nil {
				return fmt.Errorf("test case %d: %w", i+1, err)
			}
		}

		return nil
	})
}

func ListParts_incorrect_object_key(s *S3Conf) error {
	testName := "ListParts_incorrect_object_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      getPtr("incorrect-object-key"),
			UploadId: out.UploadId,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchUpload)); err != nil {
			return err
		}

		return nil
	})
}

func ListParts_invalid_max_parts(s *S3Conf) error {
	testName := "ListParts_invalid_max_parts"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		invMaxParts := int32(-3)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: out.UploadId,
			MaxParts: &invMaxParts,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetInvalidArgNegativeMaxLimiter("max-parts", fmt.Sprint(invMaxParts))); err != nil {
			return err
		}

		return nil
	})
}

func ListParts_invalid_part_number_marker(s *S3Conf) error {
	testName := "ListParts_invalid_part_number_marker"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		listparts := func(partNumberMarker string) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:           &bucket,
				Key:              &obj,
				UploadId:         out.UploadId,
				PartNumberMarker: &partNumberMarker,
			})
			cancel()
			return err
		}

		// invalid part number marker
		partNumberMarker := "invalid"
		err = listparts(partNumberMarker)
		if err := checkApiErr(err, s3err.GetInvalidArgMaxLimiter("part-number-marker", partNumberMarker)); err != nil {
			return err
		}
		// out of in range part number marker
		partNumberMarker = "2736457823532448723"
		err = listparts(partNumberMarker)
		if err := checkApiErr(err, s3err.GetInvalidArgMaxLimiter("part-number-marker", partNumberMarker)); err != nil {
			return err
		}
		// negative part number marker
		partNumberMarker = "-14"
		err = listparts(partNumberMarker)
		if err := checkApiErr(err, s3err.GetInvalidArgNegativeMaxLimiter("part-number-marker", partNumberMarker)); err != nil {
			return err
		}

		return nil
	})
}

func ListParts_default_max_parts(s *S3Conf) error {
	testName := "ListParts_default_max_parts"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: out.UploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.MaxParts == nil {
			return fmt.Errorf("unexpected nil max-parts")
		}
		if *res.MaxParts != 1000 {
			return fmt.Errorf("expected max parts to be 1000, instead got %v",
				*res.MaxParts)
		}

		return nil
	})
}

func ListParts_exceeding_max_parts(s *S3Conf) error {
	testName := "ListParts_exceeding_max_parts"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			UploadId: mp.UploadId,
			Key:      &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.MaxParts == nil {
			return fmt.Errorf("unexpected nil max-parts")
		}
		if *res.MaxParts != 1000 {
			return fmt.Errorf("expected max-parts to be %v, instead got %v",
				1000, *res.MaxParts)
		}

		return nil
	})
}

func ListParts_zero_max_parts(s *S3Conf) error {
	testName := "ListParts_zero_max_parts"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		_, _, err = uploadParts(s3client, 100, 2, bucket, obj, *out.UploadId)
		if err != nil {
			return err
		}

		for _, tc := range []struct {
			marker     *string
			wantMarker string
		}{
			{marker: nil, wantMarker: "0"},
			{marker: getPtr("1"), wantMarker: "1"},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:           &bucket,
				Key:              &obj,
				UploadId:         out.UploadId,
				MaxParts:         getPtr(int32(0)),
				PartNumberMarker: tc.marker,
			})
			cancel()
			if err != nil {
				return err
			}

			if len(res.Parts) != 0 {
				return fmt.Errorf("marker %v: expected 0 parts, instead got %v", tc.wantMarker, len(res.Parts))
			}
			if res.IsTruncated == nil {
				return fmt.Errorf("marker %v: unexpected nil is-truncated", tc.wantMarker)
			}
			if *res.IsTruncated {
				return fmt.Errorf("marker %v: expected is-truncated to be false", tc.wantMarker)
			}
			if res.MaxParts == nil {
				return fmt.Errorf("marker %v: unexpected nil max-parts", tc.wantMarker)
			}
			if *res.MaxParts != 0 {
				return fmt.Errorf("marker %v: expected max-parts to be 0, instead got %v", tc.wantMarker, *res.MaxParts)
			}
			if getString(res.NextPartNumberMarker) != "0" {
				return fmt.Errorf("marker %v: expected next part number marker to be 0, instead got %v",
					tc.wantMarker, getString(res.NextPartNumberMarker))
			}
			if getString(res.PartNumberMarker) != tc.wantMarker {
				return fmt.Errorf("marker %v: expected part number marker to be %v, instead got %v",
					tc.wantMarker, tc.wantMarker, getString(res.PartNumberMarker))
			}
		}

		return nil
	})
}

func ListParts_truncated(s *S3Conf) error {
	testName := "ListParts_truncated"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		parts, _, err := uploadParts(s3client, 25*1024*1024, 5, bucket, obj, *out.UploadId)
		if err != nil {
			return err
		}

		maxParts := int32(3)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: out.UploadId,
			MaxParts: &maxParts,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.IsTruncated == nil {
			return fmt.Errorf("unexpected nil is-truncated")
		}
		if res.MaxParts == nil {
			return fmt.Errorf("unexpected nil max-parts")
		}
		if !*res.IsTruncated {
			return fmt.Errorf("expected the result to be truncated")
		}
		if *res.MaxParts != maxParts {
			return fmt.Errorf("expected max-parts to be %v, instead got %v",
				maxParts, *res.MaxParts)
		}
		if getString(res.NextPartNumberMarker) != fmt.Sprint(*parts[2].PartNumber) {
			return fmt.Errorf("expected next part number marker to be %v, instead got %v",
				fmt.Sprint(*parts[2].PartNumber), getString(res.NextPartNumberMarker))
		}
		if !compareParts(parts[:3], res.Parts) {
			return fmt.Errorf("expected the parts data to be %v, instead got %v",
				parts[:3], res.Parts)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res2, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:           &bucket,
			Key:              &obj,
			UploadId:         out.UploadId,
			PartNumberMarker: res.NextPartNumberMarker,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(res2.PartNumberMarker) != getString(res.NextPartNumberMarker) {
			return fmt.Errorf("expected part number marker to be %v, instead got %v",
				getString(res.NextPartNumberMarker), getString(res2.PartNumberMarker))
		}
		if !compareParts(parts[3:], res2.Parts) {
			return fmt.Errorf("expected the parts data to be %v, instead got %v",
				parts[3:], res2.Parts)
		}

		return nil
	})
}

func ListParts_with_checksums(s *S3Conf) error {
	testName := "ListParts_with_checksums"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"

		for i, algo := range types.ChecksumAlgorithmCrc32.Values() {
			mp, err := createMp(s3client, bucket, obj, withChecksum(algo))
			if err != nil {
				return err
			}

			parts, _, err := uploadParts(s3client, int64((i+1)*5*1024*1024), int64(i+1), bucket, obj, *mp.UploadId, withChecksum(algo))
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &obj,
				UploadId: mp.UploadId,
			})
			cancel()
			if err != nil {
				return err
			}

			if !compareParts(parts, res.Parts) {
				return fmt.Errorf("expected the mp parts to be %v, instead got %v",
					parts, res.Parts)
			}
		}

		return nil
	})
}

func ListParts_null_checksums(s *S3Conf) error {
	testName := "ListParts_null_checksums"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		_, _, err = uploadParts(s3client, 20*1024*1024, 3, bucket, obj, *mp.UploadId)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: mp.UploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.ChecksumType != types.ChecksumType("null") {
			return fmt.Errorf("expected the checksum type to be null, instead got %v", res.ChecksumType)
		}
		if res.ChecksumAlgorithm != types.ChecksumAlgorithm("null") {
			return fmt.Errorf("expected the checksum algorithm to be null, instead got %v", res.ChecksumAlgorithm)
		}

		return nil
	})
}

func ListParts_success(s *S3Conf) error {
	testName := "ListParts_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		out, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}

		parts, _, err := uploadParts(s3client, 5*1024*1024, 5, bucket, obj, *out.UploadId)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListParts(ctx, &s3.ListPartsInput{
			Bucket:   &bucket,
			Key:      &obj,
			UploadId: out.UploadId,
		})
		cancel()
		if err != nil {
			return err
		}

		if res.StorageClass != types.StorageClassStandard {
			return fmt.Errorf("expected the storage class to be %v, instead got %v",
				types.StorageClassStandard, res.StorageClass)
		}
		if ok := compareParts(parts, res.Parts); !ok {
			return fmt.Errorf("expected parts %+v, instead got %+v", parts, res.Parts)
		}

		return nil
	})
}

// The listed sizes are those of the uploaded parts, not of what is stored.
func ListParts_sse(s *S3Conf) error {
	testName := "ListParts_sse"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return forEachSSE(s, func(e objectSSE) error {
			obj := "my-obj"
			uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, sseObjectSizes, withSSE(e))
			if err != nil {
				return err
			}

			input := &s3.ListPartsInput{
				Bucket:   &bucket,
				Key:      &obj,
				UploadId: &uploadId,
			}
			e.apply(input)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.ListParts(ctx, input)
			cancel()
			if err != nil {
				return err
			}
			if !compareParts(parts, out.Parts) {
				return fmt.Errorf("expected the parts to be %+v, instead got %+v", parts, out.Parts)
			}
			return nil
		})
	})
}

func ListParts_sse_c_checksum_key(s *S3Conf) error {
	testName := "ListParts_sse_c_checksum_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		for _, test := range []struct {
			upload   objectSSE
			checksum types.ChecksumAlgorithm
			sse      objectSSE
			err      s3err.ErrorCode
		}{
			// the key is only needed for the checksums of the parts
			{sseC, "", objectSSE{}, s3err.ErrNone},
			{sseC, "", sseCOtherKey, s3err.ErrNone},
			{sseC, types.ChecksumAlgorithmCrc32, objectSSE{}, s3err.ErrSSECListPartsKeyRequired},
			{sseC, types.ChecksumAlgorithmCrc32, sseCOtherKey, s3err.ErrSSECKeyMismatch},
			{sseC, types.ChecksumAlgorithmCrc32, sseC, s3err.ErrNone},
			// an upload without a customer key takes none for them
			{sseS3, "", sseC, s3err.ErrNone},
			{sseS3, types.ChecksumAlgorithmCrc32, sseC, s3err.ErrSSECListPartsKeyRequired},
		} {
			uploadId, parts, _, err := uploadPartsWithData(s3client, bucket, obj, []int64{100},
				withSSE(test.upload), withChecksum(test.checksum))
			if err != nil {
				return err
			}

			input := &s3.ListPartsInput{Bucket: &bucket, Key: &obj, UploadId: &uploadId}
			test.sse.apply(input)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.ListParts(ctx, input)
			cancel()
			if test.err != s3err.ErrNone {
				if err := checkApiErr(err, s3err.GetAPIError(test.err)); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			if !compareParts(parts, out.Parts) {
				return fmt.Errorf("expected the parts to be %+v, instead got %+v", parts, out.Parts)
			}
		}
		return nil
	})
}

func ListParts_sse_unsupported_headers(s *S3Conf) error {
	testName := "ListParts_sse_unsupported_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		return checkUnsupportedSSEHeaders(checkApiErr, func(ctx context.Context, opts ...func(*s3.Options)) error {
			_, err := s3client.ListParts(ctx, &s3.ListPartsInput{Bucket: &bucket, Key: &obj, UploadId: mp.UploadId}, opts...)
			return err
		})
	})
}

func ListParts_sse_c_invalid_headers(s *S3Conf) error {
	testName := "ListParts_sse_c_invalid_headers"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		mp, err := createMp(s3client, bucket, obj)
		if err != nil {
			return err
		}
		for i, tc := range sseCInvalidCases() {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.ListParts(ctx, &s3.ListPartsInput{
				Bucket:               &bucket,
				Key:                  &obj,
				UploadId:             mp.UploadId,
				SSECustomerAlgorithm: tc.algorithm,
				SSECustomerKey:       tc.key,
				SSECustomerKeyMD5:    tc.keyMD5,
			})
			cancel()
			if err := checkApiErr(err, tc.err); err != nil {
				return fmt.Errorf("test case %d: %w", i+1, err)
			}
		}
		return nil
	})
}
