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

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
)

func DeleteBucketEncryption_non_existing_bucket(s *S3Conf) error {
	testName := "DeleteBucketEncryption_non_existing_bucket"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		err := deleteBucketEncryption(s3client, bucket)
		return checkApiErr(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket))
	})
}

func DeleteBucketEncryption_unset_configuration(s *S3Conf) error {
	testName := "DeleteBucketEncryption_unset_configuration"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return deleteBucketEncryption(s3client, bucket)
	})
}

func DeleteBucketEncryption_resets_to_default(s *S3Conf) error {
	testName := "DeleteBucketEncryption_resets_to_default"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		err := putBucketEncryption(s3client, bucket,
			encryptionRule(types.ServerSideEncryptionAwsKms, "my-key", true, types.EncryptionTypeSseC))
		if err != nil {
			return err
		}
		if err := deleteBucketEncryption(s3client, bucket); err != nil {
			return err
		}
		return checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
	})
}

// Deleting the configuration needs the permission that putting it does.
func DeleteBucketEncryption_access_control(s *S3Conf) error {
	testName := "DeleteBucketEncryption_access_control"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)
		kmsRule := encryptionRule(types.ServerSideEncryptionAwsKms, "my-key", true, types.EncryptionTypeNone)
		if err := putBucketEncryption(s3client, bucket, kmsRule); err != nil {
			return err
		}

		for _, action := range []string{"", "s3:GetEncryptionConfiguration"} {
			if action != "" {
				policy := genPolicyDoc("Allow", fmt.Sprintf(`["%s"]`, testuser.access),
					fmt.Sprintf("%q", action), fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket))
				if err := putBucketPolicy(s3client, bucket, policy); err != nil {
					return err
				}
			}
			err := deleteBucketEncryption(userClient, bucket)
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
				return fmt.Errorf("user allowed %q: %w", action, err)
			}
			if err := checkBucketEncryption(s3client, bucket, kmsRule); err != nil {
				return err
			}
		}

		policy := genPolicyDoc("Allow", fmt.Sprintf(`["%s"]`, testuser.access),
			`"s3:PutEncryptionConfiguration"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket))
		if err := putBucketPolicy(s3client, bucket, policy); err != nil {
			return err
		}
		if err := deleteBucketEncryption(userClient, bucket); err != nil {
			return err
		}
		return checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
	})
}
