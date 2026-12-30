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

func IAMListAttachedRolePolicies_missing_role_name(s *S3Conf) error {
	testName := "IAMListAttachedRolePolicies_missing_role_name"
	return checkIAMListMissingName(s, testName, "ListAttachedRolePolicies", "roleName")
}

func IAMListAttachedRolePolicies_non_existing_role(s *S3Conf) error {
	testName := "IAMListAttachedRolePolicies_non_existing_role"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		roleName := "non-existing-" + genRandString(16)
		_, err := listIAMAttachedRolePolicies(client, &iam.ListAttachedRolePoliciesInput{RoleName: &roleName})
		return checkIAMApiErr(err, iamerr.NoSuchEntityRole(roleName))
	})
}

func IAMListAttachedRolePolicies_invalid_max_items(s *S3Conf) error {
	testName := "IAMListAttachedRolePolicies_invalid_max_items"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		roleName, _, cleanup, err := newTargetRole(client)
		if err != nil {
			return err
		}
		defer cleanup()

		_, err = listIAMAttachedRolePolicies(client, &iam.ListAttachedRolePoliciesInput{
			RoleName: &roleName, MaxItems: aws.Int32(1001),
		})
		return checkIAMApiErr(err, iamerr.GetAPIError(iamerr.ErrMaxItemsTooHigh))
	})
}

func IAMListAttachedRolePolicies_invalid_path_prefix(s *S3Conf) error {
	testName := "IAMListAttachedRolePolicies_invalid_path_prefix"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		roleName, _, cleanup, err := newTargetRole(client)
		if err != nil {
			return err
		}
		defer cleanup()

		for _, prefix := range []string{"", "/abc", "//", "/a!b/", "/a:b/"} {
			_, err := listIAMAttachedRolePolicies(client, &iam.ListAttachedRolePoliciesInput{
				RoleName: &roleName, PathPrefix: aws.String(prefix),
			})
			if err := checkIAMApiErr(err, iamerr.GetAPIError(iamerr.ErrInvalidPathPrefix)); err != nil {
				return fmt.Errorf("PathPrefix %q: %w", prefix, err)
			}
		}
		return nil
	})
}

func IAMListAttachedRolePolicies_empty_result(s *S3Conf) error {
	testName := "IAMListAttachedRolePolicies_empty_result"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		roleName, _, cleanup, err := newTargetRole(client)
		if err != nil {
			return err
		}
		defer cleanup()

		out, err := listIAMAttachedRolePolicies(client, &iam.ListAttachedRolePoliciesInput{RoleName: &roleName})
		if err != nil {
			return err
		}
		if len(out.AttachedPolicies) != 0 || out.IsTruncated || out.Marker != nil {
			return fmt.Errorf("expected a single empty page of AttachedPolicies, got %+v", out)
		}
		return nil
	})
}
