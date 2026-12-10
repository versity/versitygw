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
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func IAM_user_access_denied(s *S3Conf) error {
	testName := "IAM_user_access_denied"
	runF(testName)

	testuser := getUser("user")
	err := createUsers(s, []user{testuser})
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	out, err := execCommand(s.getAdminCommand("-a", testuser.access, "-s", testuser.secret, "-er", s.endpoint, "delete-user", "-a", "random_access")...)
	if err == nil {
		failF("%v: expected cmd error", testName)
		return fmt.Errorf("%v: expected cmd error", testName)
	}
	if !strings.Contains(string(out), s3err.GetAPIError(s3err.ErrAdminAccessDenied).Code) {
		failF("%v: expected response error message to be %v, instead got %s",
			testName, s3err.GetAPIError(s3err.ErrAdminAccessDenied).Error(), out)
		return fmt.Errorf("%v: expected response error message to be %v, instead got %s",
			testName, s3err.GetAPIError(s3err.ErrAdminAccessDenied).Error(), out)
	}

	passF(testName)

	return nil
}

func IAM_userplus_access_denied(s *S3Conf) error {
	testName := "IAM_userplus_access_denied"
	runF(testName)

	testuser := getUser("userplus")
	err := createUsers(s, []user{testuser})
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	out, err := execCommand(s.getAdminCommand("-a", testuser.access, "-s", testuser.secret, "-er", s.endpoint, "delete-user", "-a", "random_access")...)
	if err == nil {
		failF("%v: expected cmd error", testName)
		return fmt.Errorf("%v: expected cmd error", testName)
	}
	if !strings.Contains(string(out), s3err.GetAPIError(s3err.ErrAdminAccessDenied).Code) {
		failF("%v: expected response error message to be %v, instead got %s",
			testName, s3err.GetAPIError(s3err.ErrAdminAccessDenied).Error(), out)
		return fmt.Errorf("%v: expected response error message to be %v, instead got %s",
			testName, s3err.GetAPIError(s3err.ErrAdminAccessDenied).Error(), out)
	}

	passF(testName)

	return nil
}

func IAM_userplus_CreateBucket(s *S3Conf) error {
	testName := "IAM_userplus_CreateBucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("userplus")
		err := createUsers(s, []user{testuser})
		if err != nil {
			return err
		}

		cfg := *s
		cfg.awsID = testuser.access
		cfg.awsSecret = testuser.secret

		bckt := getBucketName()
		err = setup(&cfg, bckt)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &bckt})
		cancel()
		if err != nil {
			return err
		}

		err = teardown(&cfg, bckt)
		if err != nil {
			return err
		}

		return nil
	})
}

func IAM_admin_ChangeBucketOwner(s *S3Conf) error {
	testName := "IAM_admin_ChangeBucketOwner"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser, adminuser := getUser("user"), getUser("admin")
		err := createUsers(s, []user{adminuser, testuser})
		if err != nil {
			return err
		}

		err = changeBucketsOwner(s, []string{bucket}, testuser.access)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		resp, err := s3client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: &bucket})
		cancel()
		if err != nil {
			return err
		}

		if getString(resp.Owner.ID) != testuser.access {
			return fmt.Errorf("expected the bucket owner to be %v, instead got %v",
				testuser.access, getString(resp.Owner.ID))
		}

		return nil
	})
}

func IAM_ChangeBucketOwner_back_to_root(s *S3Conf) error {
	testName := "IAM_ChangeBucketOwner_back_to_root"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}

		// Change the bucket ownership to a random user
		if err := changeBucketsOwner(s, []string{bucket}, testuser.access); err != nil {
			return err
		}

		// Change the bucket ownership back to the root user
		if err := changeBucketsOwner(s, []string{bucket}, s.awsID); err != nil {
			return err
		}

		return nil
	})
}

func IAM_ListBuckets(s *S3Conf) error {
	testName := "IAM_ListBuckets"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return listBuckets(s)
	})
}

// IAM_ListUsers checks that list-users returns a created account with its
// role and IDs, and no account without an access key.
func IAM_ListUsers(s *S3Conf) error {
	testName := "IAM_ListUsers"
	return actionHandlerNoSetup(s, testName, func(_ *s3.Client, _ string) (err error) {
		usr := getUser("userplus")
		out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint,
			"create-user", "-a", usr.access, "-s", usr.secret, "-r", usr.role,
			"--user-id", "1001", "--group-id", "2001", "--project-id", "3001")...)
		if err != nil {
			return fmt.Errorf("create user: %w: %s", err, out)
		}
		if strings.Contains(string(out), adminErrorPrefix) {
			return fmt.Errorf("failed to create user account: %s", out)
		}
		defer func() {
			out, delErr := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "delete-user", "-a", usr.access)...)
			if delErr == nil && strings.Contains(string(out), adminErrorPrefix) {
				delErr = errors.New(string(out))
			}
			if delErr != nil {
				err = errors.Join(err, fmt.Errorf("delete user: %w", delErr))
			}
		}()

		req, err := createSignedReq(http.MethodPatch, s.endpoint, "list-users", s.awsID, s.awsSecret,
			"s3", s.awsRegion, "", nil, time.Now(), nil)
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
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected the response status code to be %v, instead got %v: %s",
				http.StatusOK, resp.StatusCode, body)
		}

		var result auth.ListUserAccountsResult
		if err := xml.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("parse list-users response: %w", err)
		}

		var found bool
		for _, acc := range result.Accounts {
			if acc.Access == "" {
				return fmt.Errorf("list-users returned an account without an access key: %v", acc)
			}
			if acc.Access != usr.access {
				continue
			}
			found = true
			if acc.Role != auth.RoleUserPlus || acc.UserID != 1001 || acc.GroupID != 2001 || acc.ProjectID != 3001 {
				return fmt.Errorf("expected user %v to have role %v and user/group/project IDs 1001/2001/3001, instead got %v/%v/%v/%v",
					usr.access, auth.RoleUserPlus, acc.Role, acc.UserID, acc.GroupID, acc.ProjectID)
			}
		}
		if !found {
			return fmt.Errorf("expected list-users to return user %v", usr.access)
		}

		return nil
	})
}

func IAM_CreateBucket_empty_owner_header(s *S3Conf) error {
	testName := "IAM_CreateBucket_empty_owner_header"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		req, err := createSignedReq(
			http.MethodPatch,
			s.endpoint,
			fmt.Sprintf("%s/create", bucket),
			s.awsID,
			s.awsSecret,
			"s3",
			s.awsRegion,
			"",
			nil,
			time.Now(),
			nil,
		)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		return checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrAdminEmptyBucketOwnerHeader))
	})
}

func IAM_CreateBucket_non_existing_user(s *S3Conf) error {
	testName := "IAM_CreateBucket_non_existing_user"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		req, err := createSignedReq(
			http.MethodPatch,
			s.endpoint,
			fmt.Sprintf("%s/create", bucket),
			s.awsID,
			s.awsSecret,
			"s3",
			s.awsRegion,
			"",
			nil,
			time.Now(),
			map[string]string{
				"x-vgw-owner": "non-existing-user",
			},
		)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		return checkHTTPResponseApiErr(resp, s3err.GetAPIError(s3err.ErrAdminUserNotFound))
	})
}

func IAM_CreateBucket_success(s *S3Conf) error {
	testName := "IAM_CreateBucket_success"
	return actionHandlerNoSetup(s, testName, func(s3client *s3.Client, bucket string) error {
		tagSet := []types.Tag{
			{Key: getPtr("key"), Value: getPtr("value")},
		}
		body, err := xml.Marshal(s3response.CreateBucketConfiguration{
			TagSet: tagSet,
		})
		if err != nil {
			return err
		}

		testUser1, testUser2 := getUser("user"), getUser("user")
		err = createUsers(s, []user{testUser1, testUser2})
		if err != nil {
			return err
		}

		req, err := createSignedReq(
			http.MethodPatch,
			s.endpoint,
			fmt.Sprintf("%s/create", bucket),
			s.awsID,
			s.awsSecret,
			"s3",
			s.awsRegion,
			"",
			body,
			time.Now(),
			map[string]string{
				"x-amz-bucket-object-lock-enabled": "true",
				"x-amz-object-ownership":           string(types.ObjectOwnershipBucketOwnerPreferred),
				"x-amz-grant-read":                 testUser2.access,
				"x-vgw-owner":                      testUser1.access,
			},
		)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		if resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("expected the response status code to be %v, instead got %v", http.StatusCreated, resp.StatusCode)
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		tagging, err := s3client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if !areTagsSame(tagSet, tagging.TagSet) {
			return fmt.Errorf("expected the bucket tagging to be %v, instead got %v", tagSet, tagging.TagSet)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		ownership, err := s3client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		var ownershipControls types.ObjectOwnership
		if ownership.OwnershipControls != nil && len(ownership.OwnershipControls.Rules) == 1 {
			ownershipControls = ownership.OwnershipControls.Rules[0].ObjectOwnership
		}

		if ownershipControls != types.ObjectOwnershipBucketOwnerPreferred {
			return fmt.Errorf("expected the bucket ownership controls to be %s, instaed got %s", types.ObjectOwnershipBucketOwnerPreferred, ownershipControls)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		acl, err := s3client.GetBucketAcl(ctx, &s3.GetBucketAclInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if getString(acl.Owner.ID) != testUser1.access {
			return fmt.Errorf("expected the bucket owner to be %v, instead got %v", testUser1.access, getString(acl.Owner.ID))
		}

		// the grant header replaces the acl, so the owner gets no FULL_CONTROL grant
		if len(acl.Grants) != 1 {
			return fmt.Errorf("expected the length of acl grants to be 1, instead got %v", len(acl.Grants))
		}

		grant := acl.Grants[0]
		if getString(grant.Grantee.ID) != testUser2.access {
			return fmt.Errorf("expected the grantee ID to be %v, instaed got %v", testUser2.access, getString(grant.Grantee.ID))
		}
		if grant.Permission != types.PermissionRead {
			return fmt.Errorf("expected the %v user permission to be %s, instead got %s", testUser2.access, types.PermissionRead, grant.Permission)
		}

		// unlike on AWS, the owner keeps full access without its own grant
		ownerClient := s.getUserClient(testUser1)

		obj := "my-obj"
		_, err = putObjects(ownerClient, []string{obj}, bucket)
		if err != nil {
			return fmt.Errorf("owner PutObject: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		objs, err := ownerClient.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("owner ListObjectsV2: %w", err)
		}
		if len(objs.Contents) != 1 || getString(objs.Contents[0].Key) != obj {
			return fmt.Errorf("expected the owner to list only the object %v, instead got %v", obj, objs.Contents)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = ownerClient.GetBucketAcl(ctx, &s3.GetBucketAclInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("owner GetBucketAcl: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = ownerClient.PutBucketAcl(ctx, &s3.PutBucketAclInput{
			Bucket:    &bucket,
			GrantRead: &testUser2.access,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("owner PutBucketAcl: %w", err)
		}

		return teardown(s, bucket)
	})
}

// IAM_concurrent_user_updates creates and deletes users in parallel, so
// that an IAM service losing concurrent updates fails the test.
func IAM_concurrent_user_updates(s *S3Conf) error {
	testName := "IAM_concurrent_user_updates"
	return actionHandlerNoSetup(s, testName, func(_ *s3.Client, _ string) error {
		const count = 50
		users := make([]user, count)
		for i := range users {
			users[i] = getUser("user")
		}

		// parallel runs f for every user and joins the errors
		parallel := func(f func(usr user) error) error {
			var wg sync.WaitGroup
			errs := make([]error, count)
			for i, usr := range users {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs[i] = f(usr)
				}()
			}
			wg.Wait()
			return errors.Join(errs...)
		}

		err := parallel(func(usr user) error {
			return createUsers(s, []user{usr})
		})
		if err != nil {
			return err
		}

		// every user must exist and authenticate
		for _, usr := range users {
			cfg := *s
			cfg.awsID = usr.access
			cfg.awsSecret = usr.secret
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := cfg.GetClient().ListBuckets(ctx, &s3.ListBucketsInput{})
			cancel()
			if err != nil {
				return fmt.Errorf("user %v: %w", usr.access, err)
			}
		}

		err = parallel(func(usr user) error {
			out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "delete-user", "-a", usr.access)...)
			if err != nil {
				return fmt.Errorf("delete user %v: %w: %s", usr.access, err, out)
			}
			if strings.Contains(string(out), adminErrorPrefix) {
				return fmt.Errorf("failed to delete user %v: %s", usr.access, out)
			}
			return nil
		})
		if err != nil {
			return err
		}

		// no deleted user may be left
		out, err := execCommand(s.getAdminCommand("-a", s.awsID, "-s", s.awsSecret, "-er", s.endpoint, "list-users")...)
		if err != nil {
			return fmt.Errorf("list users: %w: %s", err, out)
		}
		for _, usr := range users {
			if strings.Contains(string(out), usr.access) {
				return fmt.Errorf("user %v still exists after delete", usr.access)
			}
		}

		return nil
	})
}
