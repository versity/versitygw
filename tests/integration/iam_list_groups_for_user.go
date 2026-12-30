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

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/versity/versitygw/iamapi/iamerr"
)

func IAMListGroupsForUser_missing_user_name(s *S3Conf) error {
	testName := "IAMListGroupsForUser_missing_user_name"
	return checkIAMListMissingName(s, testName, "ListGroupsForUser", "userName")
}

func IAMListGroupsForUser_non_existing_user(s *S3Conf) error {
	testName := "IAMListGroupsForUser_non_existing_user"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		userName := "non-existing-" + genRandString(16)
		_, err := listIAMGroupsForUser(client, &iam.ListGroupsForUserInput{UserName: &userName})
		return checkIAMApiErr(err, iamerr.NoSuchEntityUser(userName))
	})
}

func IAMListGroupsForUser_invalid_max_items(s *S3Conf) error {
	testName := "IAMListGroupsForUser_invalid_max_items"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		userName, _, cleanup, err := newTargetUser(client)
		if err != nil {
			return err
		}
		defer cleanup()

		_, err = listIAMGroupsForUser(client, &iam.ListGroupsForUserInput{
			UserName: &userName, MaxItems: aws.Int32(1001),
		})
		return checkIAMApiErr(err, iamerr.GetAPIError(iamerr.ErrMaxItemsTooHigh))
	})
}

func IAMListGroupsForUser_empty_result(s *S3Conf) error {
	testName := "IAMListGroupsForUser_empty_result"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		userName, _, cleanup, err := newTargetUser(client)
		if err != nil {
			return err
		}
		defer cleanup()

		out, err := listIAMGroupsForUser(client, &iam.ListGroupsForUserInput{UserName: &userName})
		if err != nil {
			return err
		}
		if len(out.Groups) != 0 || out.IsTruncated || out.Marker != nil {
			return fmt.Errorf("expected a single empty page of Groups, got %+v", out)
		}
		return nil
	})
}
