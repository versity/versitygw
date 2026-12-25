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
	"github.com/versity/versitygw/s3err"
)

func GetBucketEncryption_non_existing_bucket(s *S3Conf) error {
	testName := "GetBucketEncryption_non_existing_bucket"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		err := checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
		return checkApiErr(err, s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket))
	})
}

func GetBucketEncryption_default_configuration(s *S3Conf) error {
	testName := "GetBucketEncryption_default_configuration"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return checkBucketEncryption(s3client, bucket, defaultEncryptionRule())
	})
}

func GetBucketEncryption_access_control(s *S3Conf) error {
	testName := "GetBucketEncryption_access_control"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}
		userClient := s.getUserClient(testuser)

		err := checkBucketEncryption(userClient, bucket, defaultEncryptionRule())
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return err
		}

		policy := genPolicyDoc("Allow", fmt.Sprintf(`["%s"]`, testuser.access),
			`"s3:GetEncryptionConfiguration"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket))
		if err := putBucketPolicy(s3client, bucket, policy); err != nil {
			return err
		}
		if err := checkBucketEncryption(userClient, bucket, defaultEncryptionRule()); err != nil {
			return err
		}

		err = deleteBucketEncryption(userClient, bucket)
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied))
	})
}
