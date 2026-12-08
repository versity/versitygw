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
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func PutBucketTagging_non_existing_bucket(s *S3Conf) error {
	testName := "PutBucketTagging_non_existing_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  getPtr(getBucketName()),
			Tagging: &types.Tagging{TagSet: []types.Tag{}},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)); err != nil {
			return err
		}

		return nil
	})
}

func PutBucketTagging_long_tags(s *S3Conf) error {
	testName := "PutBucketTagging_long_tags"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagging := types.Tagging{TagSet: []types.Tag{{Key: getPtr(genRandString(200)), Value: getPtr("val")}}}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  &bucket,
			Tagging: &tagging})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidTagKey)); err != nil {
			return err
		}

		tagging = types.Tagging{TagSet: []types.Tag{{Key: getPtr("key"), Value: getPtr(genRandString(300))}}}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  &bucket,
			Tagging: &tagging})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidTagValue)); err != nil {
			return err
		}

		return nil
	})
}

// overLimitTags returns 51 bucket tags, the last one with the given key
func overLimitTags(key string) []types.Tag {
	tags := make([]types.Tag, 0, 51)
	for i := range 50 {
		tags = append(tags, types.Tag{Key: getPtr(fmt.Sprintf("key-%v", i)), Value: getPtr("value")})
	}

	return append(tags, types.Tag{Key: &key, Value: getPtr("value")})
}

func PutBucketTagging_invalid_tags(s *S3Conf) error {
	testName := "PutBucketTagging_invalid_tags"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for i, test := range []struct {
			tags []types.Tag
			err  s3err.APIError
		}{
			// invalid tag key tests
			{[]types.Tag{{Key: getPtr("user!name"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{[]types.Tag{{Key: getPtr("foo#bar"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{[]types.Tag{
				{Key: getPtr("validkey"), Value: getPtr("validvalue")},
				{Key: getPtr("data%20"), Value: getPtr("value")},
			}, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{[]types.Tag{
				{Key: getPtr("abcd"), Value: getPtr("xyz123")},
				{Key: getPtr("a*b"), Value: getPtr("value")},
			}, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			// invalid tag value tests
			{[]types.Tag{
				{Key: getPtr("hello"), Value: getPtr("world")},
				{Key: getPtr("key"), Value: getPtr("name?test")},
			}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{[]types.Tag{
				{Key: getPtr("foo"), Value: getPtr("bar")},
				{Key: getPtr("key"), Value: getPtr("`path")},
			}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{[]types.Tag{{Key: getPtr("valid"), Value: getPtr("comma,separated")}}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{[]types.Tag{{Key: getPtr("valid"), Value: getPtr("semicolon;test")}}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{[]types.Tag{{Key: getPtr("valid"), Value: getPtr("(parentheses)")}}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			// reserved prefix tests
			{[]types.Tag{{Key: getPtr("aws:x"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketSystemTag)},
			{[]types.Tag{{Key: getPtr("AWS:x"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			{[]types.Tag{{Key: getPtr("Aws:x"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			// the whole tag set is validated before the prefix
			{[]types.Tag{{Key: getPtr("aws:x"), Value: getPtr("v!")}}, s3err.GetAPIError(s3err.ErrInvalidTagValue)},
			{[]types.Tag{{Key: getPtr("aws:x"), Value: getPtr("value")}, {Key: getPtr("k!"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			// the mixed-case prefix is checked tag by tag
			{[]types.Tag{{Key: getPtr("AWS:x"), Value: getPtr("value")}, {Key: getPtr("k!"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			{[]types.Tag{{Key: getPtr("AWS:x"), Value: getPtr("value")}, {Key: getPtr("k"), Value: getPtr("v!")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			{[]types.Tag{{Key: getPtr("AWS:x"), Value: getPtr("value")}, {Key: getPtr("AWS:x"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			{[]types.Tag{{Key: getPtr("aws:x"), Value: getPtr("value")}, {Key: getPtr("AWS:y"), Value: getPtr("value")}}, s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
			// both prefix checks precede the tag count limit
			{overLimitTags("aws:x"), s3err.GetAPIError(s3err.ErrBucketSystemTag)},
			{overLimitTags("AWS:x"), s3err.GetAPIError(s3err.ErrBucketTagKeyAWSPrefix)},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
				Bucket: &bucket,
				Tagging: &types.Tagging{
					TagSet: test.tags,
				},
			})
			cancel()
			if err == nil {
				return fmt.Errorf("test %v failed: expected err %w, instead got nil", i+1, test.err)
			}

			if err := checkApiErr(err, test.err); err != nil {
				return fmt.Errorf("test %v failed: %w", i+1, err)
			}
		}

		return nil
	})
}

func PutBucketTagging_duplicate_keys(s *S3Conf) error {
	testName := "PutBucketTagging_duplicate_keys"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagging := types.Tagging{
			TagSet: []types.Tag{
				{Key: getPtr("key"), Value: getPtr("value")},
				{Key: getPtr("key"), Value: getPtr("value-1")},
				{Key: getPtr("key-1"), Value: getPtr("value-2")},
				{Key: getPtr("key-2"), Value: getPtr("value-3")},
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  &bucket,
			Tagging: &tagging,
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrDuplicateTagKey)); err != nil {
			return err
		}

		return nil
	})
}

func PutBucketTagging_tag_count_limit(s *S3Conf) error {
	testName := "PutBucketTagging_tag_count_limit"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagSet := []types.Tag{}

		for i := range 51 {
			tagSet = append(tagSet, types.Tag{
				Key:   getPtr(fmt.Sprintf("key-%v", i)),
				Value: getPtr(genRandString(10)),
			})
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket: &bucket,
			Tagging: &types.Tagging{
				TagSet: tagSet,
			},
		})
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrBucketTaggingLimited))
	})
}

func PutBucketTagging_invalid_tag_error_fields(s *S3Conf) error {
	testName := "PutBucketTagging_invalid_tag_error_fields"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		var overLimit strings.Builder
		for i := range 50 {
			fmt.Fprintf(&overLimit, "<Tag><Key>key-%v</Key><Value>value</Value></Tag>", i)
		}
		overLimit.WriteString("<Tag><Key></Key><Value>value</Value></Tag>")

		for i, test := range []struct {
			tagSet string
			err    s3err.S3Error
		}{
			// an empty key is reported in an empty TagKey element
			{"<Tag><Key></Key><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, "", "")},
			{"<Tag><Key/><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, "", "")},
			{"<Tag><Key>key</Key><Value>value</Value></Tag><Tag><Key></Key><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, "", "")},
			{"<Tag><Key>key!</Key><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, "key!", "")},
			{"<Tag><Key>key</Key><Value>value!</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrInvalidTagValue, "key", "value!")},
			{"<Tag><Key>key</Key><Value>a</Value></Tag><Tag><Key>key</Key><Value>b</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrDuplicateTagKey, "key", "")},
			{"<Tag><Key>aws:x</Key><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrBucketSystemTag, "aws:x", "")},
			{"<Tag><Key>AWS:x</Key><Value>value</Value></Tag>", s3err.GetInvalidTagErr(s3err.ErrBucketTagKeyAWSPrefix, "AWS:x", "")},
			// the tags are validated before the tag count
			{overLimit.String(), s3err.GetInvalidTagErr(s3err.ErrInvalidTagKey, "", "")},
			// a missing Key or Value element fails ahead of any tag check
			{"<Tag><Value>value</Value></Tag>", s3err.GetAPIError(s3err.ErrMalformedXML)},
			{"<Tag><Key>key</Key></Tag>", s3err.GetAPIError(s3err.ErrMalformedXML)},
			{"<Tag><Key>key!</Key><Value>value</Value></Tag><Tag><Value>value</Value></Tag>", s3err.GetAPIError(s3err.ErrMalformedXML)},
		} {
			body := []byte(`<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet>` + test.tagSet + `</TagSet></Tagging>`)
			sum := md5.Sum(body)

			req, err := createSignedReq(http.MethodPut, s.endpoint, fmt.Sprintf("%v?tagging=", bucket), s.awsID, s.awsSecret, "s3", s.awsRegion, "", body, time.Now(), map[string]string{
				"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
			})
			if err != nil {
				return fmt.Errorf("test %v: err signing the request: %w", i+1, err)
			}

			resp, err := s.httpClient.Do(req)
			if err != nil {
				return fmt.Errorf("test %v: err sending request: %w", i+1, err)
			}

			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("test %v failed: %w", i+1, err)
			}
		}

		return nil
	})
}

func PutBucketTagging_multibyte_tags(s *S3Conf) error {
	testName := "PutBucketTagging_multibyte_tags"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// the length limits count UTF-16 code units: one for "é"
		// and "中", two for "𝐀", which is outside the BMP
		for i, test := range []struct {
			key   string
			value string
			err   s3err.S3Error
		}{
			{strings.Repeat("é", 128), strings.Repeat("中", 256), nil},
			{strings.Repeat("𝐀", 64), strings.Repeat("𝐀", 128), nil},
			{strings.Repeat("é", 129), "value", s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{strings.Repeat("𝐀", 65), "value", s3err.GetAPIError(s3err.ErrInvalidTagKey)},
			{"key", strings.Repeat("𝐀", 129), s3err.GetAPIError(s3err.ErrInvalidTagValue)},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
				Bucket: &bucket,
				Tagging: &types.Tagging{
					TagSet: []types.Tag{{Key: &test.key, Value: &test.value}},
				},
			})
			cancel()
			if test.err == nil {
				if err != nil {
					return fmt.Errorf("test %v failed: %w", i+1, err)
				}
				continue
			}

			if err := checkApiErr(err, test.err); err != nil {
				return fmt.Errorf("test %v failed: %w", i+1, err)
			}
		}

		return nil
	})
}

func PutBucketTagging_success(s *S3Conf) error {
	testName := "PutBucketTagging_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagging := types.Tagging{TagSet: []types.Tag{{Key: getPtr("key1"), Value: getPtr("val2")}, {Key: getPtr("key2"), Value: getPtr("val2")}}}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{
			Bucket:  &bucket,
			Tagging: &tagging})
		cancel()
		if err != nil {
			return err
		}

		return nil
	})
}

func PutBucketTagging_success_status(s *S3Conf) error {
	testName := "PutBucketTagging_success_status"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		tagging := s3response.Tagging{
			TagSet: s3response.TagSet{
				Tags: []s3response.Tag{
					{
						Key:   "key",
						Value: "value",
					},
				},
			},
		}

		taggingParsed, err := xml.Marshal(tagging)
		if err != nil {
			return fmt.Errorf("err parsing tagging: %w", err)
		}

		hasher := md5.New()
		_, err = hasher.Write(taggingParsed)
		if err != nil {
			return err
		}

		sum := hasher.Sum(nil)
		md5Sum := base64.StdEncoding.EncodeToString(sum)

		req, err := createSignedReq(http.MethodPut, s.endpoint, fmt.Sprintf("%v?tagging=", bucket), s.awsID, s.awsSecret, "s3", s.awsRegion, "", taggingParsed, time.Now(), map[string]string{
			"Content-Md5": md5Sum,
		})
		if err != nil {
			return fmt.Errorf("err signing the request: %w", err)
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("err sending request: %w", err)
		}

		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("expected the response status code to be %v, instad got %v", http.StatusNoContent, resp.StatusCode)
		}

		return nil
	})
}

func PutBucketTagging_body_size_limit(s *S3Conf) error {
	testName := "PutBucketTagging_body_size_limit"
	return actionHandler(s, testName, func(_ *s3.Client, bucket string) error {
		return checkRequestBodyLimit(s, bucket, requestBodyLimit{
			method: http.MethodPut,
			query:  "tagging",
			limit:  163840,
		})
	})
}
