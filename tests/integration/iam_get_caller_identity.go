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
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/versity/versitygw/iamapi/iamerr"
)

// getCallerIdentity calls GetCallerIdentity through a real STS SDK client
// configured with access/secret.
func getCallerIdentity(cfg S3Conf, access, secret string) (*sts.GetCallerIdentityOutput, error) {
	cfg.awsID = access
	cfg.awsSecret = secret
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	return cfg.GetSTSClient().GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
}

func IAMGetCallerIdentity_root_success(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_root_success"
	return iamActionHandler(s, testName, func(_ *iam.Client) error {
		out, err := getCallerIdentity(*s, s.awsID, s.awsSecret)
		if err != nil {
			return err
		}
		wantArn := "arn:aws:iam::000000000000:root"
		if aws.ToString(out.Arn) != wantArn {
			return fmt.Errorf("expected Arn %q, instead got %q", wantArn, aws.ToString(out.Arn))
		}
		if aws.ToString(out.UserId) != "000000000000" {
			return fmt.Errorf("expected UserId %q, instead got %q", "000000000000", aws.ToString(out.UserId))
		}
		if aws.ToString(out.Account) != "000000000000" {
			return fmt.Errorf("expected Account %q, instead got %q", "000000000000", aws.ToString(out.Account))
		}
		return nil
	})
}

func IAMGetCallerIdentity_user_success(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_user_success"
	return iamActionHandler(s, testName, func(client *iam.Client) (err error) {
		userName := newIAMUserName()
		createOut, err := createIAMUser(client, &iam.CreateUserInput{UserName: &userName})
		if err != nil {
			return err
		}
		defer func() {
			if delErr := deleteIAMUserAndAccessKeys(client, userName); delErr != nil {
				err = fmt.Errorf("%w (also: delete user: %v)", err, delErr)
			}
		}()
		userArn := aws.ToString(createOut.User.Arn)
		userID := aws.ToString(createOut.User.UserId)

		keyOut, err := createIAMAccessKey(client, &iam.CreateAccessKeyInput{UserName: &userName})
		if err != nil {
			return err
		}

		out, err := getCallerIdentity(*s, aws.ToString(keyOut.AccessKey.AccessKeyId), aws.ToString(keyOut.AccessKey.SecretAccessKey))
		if err != nil {
			return err
		}
		if aws.ToString(out.Arn) != userArn {
			return fmt.Errorf("expected Arn %q, instead got %q", userArn, aws.ToString(out.Arn))
		}
		if aws.ToString(out.UserId) != userID {
			return fmt.Errorf("expected UserId %q, instead got %q", userID, aws.ToString(out.UserId))
		}
		if aws.ToString(out.Account) != "000000000000" {
			return fmt.Errorf("expected Account %q, instead got %q", "000000000000", aws.ToString(out.Account))
		}
		return nil
	})
}

func IAMGetCallerIdentity_unknown_access_key(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_unknown_access_key"
	return iamActionHandler(s, testName, func(_ *iam.Client) error {
		_, err := getCallerIdentity(*s, "AKIAuNKNOWNACCESSKEYID", "does-not-matter")
		return checkIAMApiErr(err, iamerr.GetAPIError(iamerr.ErrInvalidClientTokenID))
	})
}

// IAMGetCallerIdentity_session_of_deleted_role verifies a session stops
// authenticating once its role is deleted, as on AWS: even GetCallerIdentity,
// which needs no permission at all, answers InvalidClientTokenId, and so does
// every IAM action. The credential is rejected before its signature is
// checked, so a wrong secret gets the same answer. Recreating the role under
// the same name does not bring the session back, while a fresh session of
// the new role works.
func IAMGetCallerIdentity_session_of_deleted_role(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_session_of_deleted_role"
	return iamActionHandler(s, testName, func(root *iam.Client) error {
		user, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()

		trust := trustAllowingAWS(user.arn)
		roleName, roleArn, cleanupRole, err := newAssumableRole(root, trust)
		if err != nil {
			return err
		}
		defer cleanupRole()

		out, err := assumeRoleAs(user, &sts.AssumeRoleInput{RoleArn: aws.String(roleArn)})
		if err != nil {
			return err
		}
		stale := roleSession(s, roleName, out)

		getCallerIdentityAs := func(secret string) (*sts.GetCallerIdentityOutput, error) {
			return getCallerIdentityWithSessionCreds(stale.conf, stale.conf.awsID, secret, stale.sessionToken)
		}
		listRolesAs := func(secret string) error {
			cfg := stale.conf.iamConfig()
			cfg.Credentials = credentials.NewStaticCredentialsProvider(stale.conf.awsID, secret, stale.sessionToken)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err := iam.NewFromConfig(cfg).ListRoles(ctx, &iam.ListRolesInput{})
			return err
		}

		identity, err := getCallerIdentityAs(stale.conf.awsSecret)
		if err != nil {
			return fmt.Errorf("while the role exists: %w", err)
		}
		if got := aws.ToString(identity.Arn); got != stale.arn {
			return fmt.Errorf("while the role exists: Arn = %q, want %q", got, stale.arn)
		}

		invalid := iamerr.GetAPIError(iamerr.ErrInvalidClientTokenID)
		wantRejected := func(when string) error {
			for name, secret := range map[string]string{"right secret": stale.conf.awsSecret, "wrong secret": "not-the-session-secret"} {
				_, err := getCallerIdentityAs(secret)
				if err := checkIAMApiErr(err, invalid); err != nil {
					return fmt.Errorf("%s: GetCallerIdentity with the %s: %w", when, name, err)
				}
				if err := checkIAMApiErr(listRolesAs(secret), invalid); err != nil {
					return fmt.Errorf("%s: ListRoles with the %s: %w", when, name, err)
				}
			}
			return nil
		}

		if err := deleteIAMRole(root, roleName); err != nil {
			return err
		}
		if err := wantRejected("after the role was deleted"); err != nil {
			return err
		}

		if _, err := createIAMRole(root, &iam.CreateRoleInput{RoleName: aws.String(roleName), AssumeRolePolicyDocument: aws.String(trust)}); err != nil {
			return err
		}
		if err := wantRejected("after the role was recreated"); err != nil {
			return err
		}

		out, err = assumeRoleAs(user, &sts.AssumeRoleInput{RoleArn: aws.String(roleArn), RoleSessionName: aws.String("fresh")})
		if err != nil {
			return fmt.Errorf("assume the recreated role: %w", err)
		}
		fresh := roleSession(s, roleName, out)
		if _, err := getCallerIdentityWithSessionCreds(fresh.conf, fresh.conf.awsID, fresh.conf.awsSecret, fresh.sessionToken); err != nil {
			return fmt.Errorf("expected a session of the recreated role to authenticate: %w", err)
		}
		return nil
	})
}

func IAMGetCallerIdentity_no_auth(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_no_auth"
	runF(testName)

	body := []byte(url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}.Encode())
	req, err := http.NewRequest(http.MethodPost, s.endpoint+"/", bytes.NewReader(body))
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}
	if err := checkSTSApiErr(resp, iamerr.GetAPIError(iamerr.ErrMissingAuthenticationToken)); err != nil {
		failF("%v: %v", testName, err)
		return fmt.Errorf("%v: %w", testName, err)
	}

	passF(testName)
	return nil
}

func IAMGetCallerIdentity_wrong_version_is_invalid_action(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_wrong_version_is_invalid_action"
	cfg := &authConfig{
		testName: testName,
		method:   http.MethodPost,
		service:  "sts",
		region:   iamAuthRegion,
		body:     []byte(url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2010-05-08"}}.Encode()),
		date:     time.Now().UTC(),
		headers:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	}
	return authHandler(s, cfg, func(req *http.Request) error {
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		return checkSTSApiErr(resp, iamerr.InvalidAction("GetCallerIdentity", "2010-05-08"))
	})
}

// IAMGetCallerIdentity_incorrect_service_scope confirms the shared sigv4
// auth pipeline reports the STS-specific service name ("sts", not "iam")
// when GetCallerIdentity is signed with a Credential scoped to the wrong
// service.
func IAMGetCallerIdentity_incorrect_service_scope(s *S3Conf) error {
	testName := "IAMGetCallerIdentity_incorrect_service_scope"
	cfg := &authConfig{
		testName: testName,
		method:   http.MethodPost,
		service:  "iam", // wrong: GetCallerIdentity expects "sts"
		region:   iamAuthRegion,
		body:     []byte(url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}.Encode()),
		date:     time.Now().UTC(),
		headers:  map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
	}
	return authHandler(s, cfg, func(req *http.Request) error {
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		return checkSTSApiErr(resp, iamerr.IncorrectServiceScope("sts"))
	})
}
