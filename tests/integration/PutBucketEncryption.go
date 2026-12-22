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
	"fmt"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func PutBucketEncryption_non_existing_bucket(s *S3Conf) error {
	testName := "PutBucketEncryption_non_existing_bucket"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		err := putBucketEncryption(s3client, bucket, defaultEncryptionRule())
		return checkApiErr(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket))
	})
}

func PutBucketEncryption_empty_body(s *S3Conf) error {
	testName := "PutBucketEncryption_empty_body"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		resp, err := sendPutBucketEncryption(s, bucket, "")
		if err != nil {
			return err
		}
		return checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrMissingRequestBody))
	})
}

func PutBucketEncryption_malformed_body(s *S3Conf) error {
	testName := "PutBucketEncryption_malformed_body"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		aes256 := `<Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule>`

		for _, body := range []string{
			`not xml`,
			`<EncryptionConfiguration>` + aes256 + `</EncryptionConfiguration>`,
			`<ServerSideEncryptionConfiguration></ServerSideEncryptionConfiguration>`,
			`<ServerSideEncryptionConfiguration>` + aes256 + aes256 + `</ServerSideEncryptionConfiguration>`,
			`<ServerSideEncryptionConfiguration>` + aes256 + `<Extra/></ServerSideEncryptionConfiguration>`,
			`<ServerSideEncryptionConfiguration><Rule><Extra>1</Extra></Rule></ServerSideEncryptionConfiguration>`,
			`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		} {
			resp, err := sendPutBucketEncryption(s, bucket, body)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrMalformedXML)); err != nil {
				return fmt.Errorf("%s: %w", body, err)
			}
		}

		return checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
	})
}

func PutBucketEncryption_invalid_algorithm(s *S3Conf) error {
	testName := "PutBucketEncryption_invalid_algorithm"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, algo := range []types.ServerSideEncryption{"aes256", "AES128", "aws:KMS", types.ServerSideEncryptionAwsFsx} {
			err := putBucketEncryption(s3client, bucket, encryptionRule(algo, "", false, types.EncryptionTypeNone))
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMalformedXML)); err != nil {
				return fmt.Errorf("%q: %w", algo, err)
			}
		}
		return nil
	})
}

func PutBucketEncryption_invalid_kms_key_id(s *S3Conf) error {
	testName := "PutBucketEncryption_invalid_kms_key_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			algo  types.ServerSideEncryption
			keyID string
			code  s3err.InvalidArgErrorCode
		}{
			{types.ServerSideEncryptionAes256, "my-key", s3err.InvalidArgKMSKeyNotApplicable},
			{types.ServerSideEncryptionAes256, "", s3err.InvalidArgKMSKeyNotApplicable},
			{types.ServerSideEncryptionAwsKms, "", s3err.InvalidArgEmptyKMSKey},
			{types.ServerSideEncryptionAwsKmsDsse, "", s3err.InvalidArgEmptyKMSKey},
		} {
			resp, err := sendPutBucketEncryption(s, bucket, fmt.Sprintf(
				`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>%s</SSEAlgorithm><KMSMasterKeyID>%s</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
				test.algo, test.keyID))
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(test.code, "")); err != nil {
				return fmt.Errorf("%v with key %q: %w", test.algo, test.keyID, err)
			}
		}
		return nil
	})
}

func PutBucketEncryption_invalid_blocked_encryption_types(s *S3Conf) error {
	testName := "PutBucketEncryption_invalid_blocked_encryption_types"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			blocked []string
			err     s3err.S3Error
		}{
			{nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyBlockedEncryptionTypes, "")},
			{[]string{"SSE-S3"}, s3err.GetAPIError(s3err.ErrMalformedXML)},
			{[]string{"sse-c"}, s3err.GetAPIError(s3err.ErrMalformedXML)},
			{[]string{"NONE", "SSE-C"}, s3err.GetInvalidArgumentErr(s3err.InvalidArgBlockedEncryptionTypeNone, "")},
			{[]string{"SSE-C", "NONE"}, s3err.GetInvalidArgumentErr(s3err.InvalidArgBlockedEncryptionTypeNone, "")},
			{[]string{"NONE", "NONE"}, s3err.GetInvalidArgumentErr(s3err.InvalidArgBlockedEncryptionTypeNone, "")},
			{[]string{"SSE-C", "SSE-C"}, s3err.GetInvalidArgDuplicateBlockedEncryptionType("SSE-C")},
		} {
			var blocked strings.Builder
			for _, encryptionType := range test.blocked {
				fmt.Fprintf(&blocked, "<EncryptionType>%s</EncryptionType>", encryptionType)
			}
			resp, err := sendPutBucketEncryption(s, bucket, fmt.Sprintf(
				`<ServerSideEncryptionConfiguration><Rule><BlockedEncryptionTypes>%s</BlockedEncryptionTypes></Rule></ServerSideEncryptionConfiguration>`,
				blocked.String()))
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("%q: %w", test.blocked, err)
			}
		}
		return nil
	})
}

func PutBucketEncryption_fills_in_defaults(s *S3Conf) error {
	testName := "PutBucketEncryption_fills_in_defaults"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, test := range []struct {
			name     string
			rule     types.ServerSideEncryptionRule
			expected types.ServerSideEncryptionRule
		}{
			{
				name: "algorithm only",
				rule: types.ServerSideEncryptionRule{
					ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
						SSEAlgorithm: types.ServerSideEncryptionAwsKms,
					},
				},
				expected: encryptionRule(types.ServerSideEncryptionAwsKms, "", false, types.EncryptionTypeNone),
			},
			{
				name:     "bucket key only",
				rule:     types.ServerSideEncryptionRule{BucketKeyEnabled: getPtr(true)},
				expected: encryptionRule(types.ServerSideEncryptionAes256, "", true, types.EncryptionTypeNone),
			},
			{
				name: "blocked types only",
				rule: types.ServerSideEncryptionRule{
					BlockedEncryptionTypes: &types.BlockedEncryptionTypes{
						EncryptionType: []types.EncryptionType{types.EncryptionTypeSseC},
					},
				},
				expected: encryptionRule(types.ServerSideEncryptionAes256, "", false, types.EncryptionTypeSseC),
			},
			{
				name:     "empty rule",
				expected: defaultEncryptionRule(),
			},
		} {
			if err := putBucketEncryption(s3client, bucket, test.rule); err != nil {
				return fmt.Errorf("%v: %w", test.name, err)
			}
			if err := checkBucketEncryption(s3client, bucket, test.expected); err != nil {
				return fmt.Errorf("%v: %w", test.name, err)
			}
		}
		return nil
	})
}

func PutBucketEncryption_success(s *S3Conf) error {
	testName := "PutBucketEncryption_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		arn := "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

		for _, rule := range []types.ServerSideEncryptionRule{
			encryptionRule(types.ServerSideEncryptionAes256, "", false, types.EncryptionTypeSseC),
			encryptionRule(types.ServerSideEncryptionAes256, "", true, types.EncryptionTypeNone),
			encryptionRule(types.ServerSideEncryptionAwsKms, "", false, types.EncryptionTypeNone),
			encryptionRule(types.ServerSideEncryptionAwsKms, "alias/my-key", true, types.EncryptionTypeSseC),
			encryptionRule(types.ServerSideEncryptionAwsKms, arn, true, types.EncryptionTypeNone),
			encryptionRule(types.ServerSideEncryptionAwsKmsDsse, arn, false, types.EncryptionTypeSseC),
		} {
			if err := putBucketEncryption(s3client, bucket, rule); err != nil {
				return fmt.Errorf("%v: %w", sprintEncryptionRules(rule), err)
			}
			if err := checkBucketEncryption(s3client, bucket, rule); err != nil {
				return err
			}
		}
		return nil
	})
}

func PutBucketEncryption_access_control(s *S3Conf) error {
	testName := "PutBucketEncryption_access_control"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)
		rule := encryptionRule(types.ServerSideEncryptionAes256, "", false, types.EncryptionTypeSseC)

		err := putBucketEncryption(userClient, bucket, rule)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return err
		}

		// the one action covers both setting and removing the configuration
		policy := genPolicyDoc("Allow", fmt.Sprintf(`["%s"]`, testuser.access),
			`"s3:PutEncryptionConfiguration"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket))
		if err := putBucketPolicy(s3client, bucket, policy); err != nil {
			return err
		}
		if err := putBucketEncryption(userClient, bucket, rule); err != nil {
			return err
		}
		if err := checkBucketEncryption(s3client, bucket, rule); err != nil {
			return err
		}
		if err := deleteBucketEncryption(userClient, bucket); err != nil {
			return err
		}
		return checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
	})
}

func PutBucketEncryption_anonymous(s *S3Conf) error {
	testName := "PutBucketEncryption_anonymous"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		req, err := http.NewRequest(http.MethodPut, s.endpoint+"/"+bucket+"?encryption=", nil)
		if err != nil {
			return err
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		return checkHTTPResponseApiErr(resp, s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousPutBucketEncryption, ""))
	})
}

func PutBucketEncryption_body_size_limit(s *S3Conf) error {
	testName := "PutBucketEncryption_body_size_limit"
	return actionHandler(s, testName, func(_ *s3.Client, bucket string) error {
		return checkRequestBodyLimit(s, bucket, requestBodyLimit{
			method: http.MethodPut,
			query:  "encryption",
			limit:  2097152,
		})
	})
}
