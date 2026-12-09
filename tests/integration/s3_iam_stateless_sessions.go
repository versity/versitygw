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
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/versity/versitygw/internal/sessiontoken"
	"github.com/versity/versitygw/s3err"
)

// s3IAMStatelessActionHandler is s3IAMActionHandler for a test of stateless
// sessions on the S3 gateway: it skips the test unless the IAM service
// issues them, and hands the test the service's session token keys. The
// gateway itself holds no key, in either mode.
func s3IAMStatelessActionHandler(s *S3Conf, testName string, handler func(root *iam.Client, keys *sessiontoken.Keyring, bucket string) error) error {
	if !s.statelessSessions() {
		skipF("%v: %v", testName, statelessSessionSkipReason)
		return nil
	}
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		keys, err := s.sessionTokenKeys()
		if err != nil {
			return err
		}
		return handler(root, keys, bucket)
	})
}

// s3SessionRequests sends the three kinds of S3 request a session's
// credentials can sign, with access, secret and token as the credentials: a
// GetObject of "obj" signed in its header, the same presigned, and a POST
// upload of "posted". It returns the outcome of each.
type s3SessionRequests struct {
	header    error
	presigned *http.Response
	post      *http.Response
}

func sendS3SessionRequests(s *S3Conf, bucket, access, secret, token string) (*s3SessionRequests, error) {
	client := s3ClientWithSessionCreds(s, access, secret, token)
	var out s3SessionRequests

	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	resp, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
	cancel()
	if err == nil {
		resp.Body.Close()
	}
	out.header = err

	ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
	presigned, err := s3.NewPresignClient(client).PresignGetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
	cancel()
	if err != nil {
		return nil, fmt.Errorf("presign: %w", err)
	}
	if out.presigned, err = sendPresigned(s, presigned.Method, presigned.URL); err != nil {
		return nil, err
	}

	post := PostRequestConfig{bucket: bucket, key: "posted", s3Conf: s, access: access, secret: secret, fileContent: []byte("data")}
	if token != "" {
		post.extraFields = map[string]string{"x-amz-security-token": token}
		post.policyConditions = []any{map[string]string{"x-amz-security-token": token}}
	}
	if out.post, err = sendPostObject(post); err != nil {
		out.presigned.Body.Close()
		return nil, err
	}
	return &out, nil
}

// requireS3SessionAllowed checks that all three kinds of request succeed
// with principal's credentials.
func requireS3SessionAllowed(s *S3Conf, bucket string, principal *s3IAMPrincipal) error {
	out, err := sendS3SessionRequests(s, bucket, principal.conf.awsID, principal.conf.awsSecret, principal.sessionToken)
	if err != nil {
		return err
	}
	defer out.presigned.Body.Close()
	if out.header != nil {
		out.post.Body.Close()
		return fmt.Errorf("GetObject: %w", out.header)
	}
	if out.presigned.StatusCode != http.StatusOK {
		out.post.Body.Close()
		body, _ := io.ReadAll(out.presigned.Body)
		return fmt.Errorf("presigned GetObject: expected status 200, got %d: %s", out.presigned.StatusCode, body)
	}
	if err := checkPostObjectSuccess(out.post); err != nil {
		return fmt.Errorf("POST upload: %w", err)
	}
	return nil
}

// requireS3SessionRefused checks that all three kinds of request are
// refused with want when signed with access, secret and token.
func requireS3SessionRefused(s *S3Conf, bucket, access, secret, token string, want s3err.S3Error) error {
	out, err := sendS3SessionRequests(s, bucket, access, secret, token)
	if err != nil {
		return err
	}
	if err := checkApiErr(out.header, want); err != nil {
		out.presigned.Body.Close()
		out.post.Body.Close()
		return fmt.Errorf("GetObject: %w", err)
	}
	if err := checkHTTPResponseApiErr(out.presigned, want); err != nil {
		out.post.Body.Close()
		return fmt.Errorf("presigned GetObject: %w", err)
	}
	if err := checkHTTPResponseApiErr(out.post, want); err != nil {
		return fmt.Errorf("POST upload: %w", err)
	}
	return nil
}

// newStatelessS3Role creates a user and a role it may assume, with a policy
// allowing every S3 action on bucket, and puts the object "obj" in bucket.
func newStatelessS3Role(root *iam.Client, s *S3Conf, bucket string) (*s3IAMPrincipal, *iamRoleRef, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
	cancel()
	if err != nil {
		return nil, nil, nil, err
	}

	caller, cleanupCaller, err := newS3IAMUser(root, s, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	role, cleanupRole, err := newStatelessTestRole(root, caller, policyDoc(accessStatement{
		Effect: "Allow", Action: "s3:*",
		Resource: []string{bucketArn(bucket), objectsArn(bucket)},
	}))
	if err != nil {
		cleanupCaller()
		return nil, nil, nil, err
	}
	return caller, role, func() { cleanupRole(); cleanupCaller() }, nil
}

// S3IAMStatelessSession_header_presigned_and_post verifies a stateless
// session works on the S3 gateway however its request is signed: in the
// header, in a presigned URL and in a POST form. The gateway hands the
// sealed token to the IAM service as it hands it any session token, and so
// does a session chained from it.
func S3IAMStatelessSession_header_presigned_and_post(s *S3Conf) error {
	testName := "S3IAMStatelessSession_header_presigned_and_post"
	return s3IAMStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring, bucket string) error {
		caller, role, cleanup, err := newStatelessS3Role(root, s, bucket)
		if err != nil {
			return err
		}
		defer cleanup()
		// The role may assume itself, for the chained session below.
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName: aws.String(role.name), PolicyName: aws.String("assume"),
			PolicyDocument: aws.String(policyDoc(accessStatement{Effect: "Allow", Action: actSTSAssumeRole, Resource: role.arn})),
		}); err != nil {
			return err
		}
		if _, err := root.UpdateAssumeRolePolicy(context.Background(), &iam.UpdateAssumeRolePolicyInput{
			RoleName:       aws.String(role.name),
			PolicyDocument: aws.String(trustAllowingAWS([]string{caller.arn, accountArn()})),
		}); err != nil {
			return err
		}

		out, err := assumeRoleAs(caller, &sts.AssumeRoleInput{RoleArn: aws.String(role.arn)})
		if err != nil {
			return err
		}
		session := roleSession(s, role.name, out)
		if !strings.HasPrefix(session.sessionToken, sessiontoken.Prefix) {
			return fmt.Errorf("expected a sealed session token starting with %q, instead got %q", sessiontoken.Prefix, session.sessionToken)
		}
		if err := requireS3SessionAllowed(s, bucket, session); err != nil {
			return fmt.Errorf("session: %w", err)
		}

		// A session padded to the largest token there is.
		out, err = assumeRoleAs(caller, &sts.AssumeRoleInput{RoleArn: aws.String(role.arn), MinimumSessionTokenSize: aws.Int32(maxSessionTokenSize)})
		if err != nil {
			return err
		}
		padded := roleSession(s, role.name, out)
		if len(padded.sessionToken) != maxSessionTokenSize || !strings.HasPrefix(padded.sessionToken, sessiontoken.Prefix) {
			return fmt.Errorf("expected a sealed session token of %d bytes, instead got %d bytes", maxSessionTokenSize, len(padded.sessionToken))
		}
		if err := requireS3SessionAllowed(s, bucket, padded); err != nil {
			return fmt.Errorf("padded session: %w", err)
		}

		// A session the first one assumed.
		out, err = assumeRoleAs(session, &sts.AssumeRoleInput{RoleArn: aws.String(role.arn), RoleSessionName: aws.String("chained")})
		if err != nil {
			return fmt.Errorf("chained AssumeRole: %w", err)
		}
		chained := roleSession(s, role.name, out)
		if !strings.HasPrefix(chained.sessionToken, sessiontoken.Prefix) {
			return fmt.Errorf("expected the chained session to have a sealed session token, instead got %q", chained.sessionToken)
		}
		if err := requireS3SessionAllowed(s, bucket, chained); err != nil {
			return fmt.Errorf("chained session: %w", err)
		}
		return nil
	})
}

// S3IAMStatelessSession_expired_token verifies S3 answers a sealed token
// that has expired with ExpiredToken, as AWS S3 does: on a header-signed, a
// presigned and a POST request alike, before the signature is checked, with
// whatever access key the request names, however long ago the session
// expired and although its role is gone. A session is refused from the
// second its token says it expires.
func S3IAMStatelessSession_expired_token(s *S3Conf) error {
	testName := "S3IAMStatelessSession_expired_token"
	return s3IAMStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring, bucket string) error {
		_, role, cleanup, err := newStatelessS3Role(root, s, bucket)
		if err != nil {
			return err
		}
		defer cleanup()

		now := time.Now().UTC()
		expired, err := sealedSessionOf(s, keys, role, now.Add(-time.Hour), now.Add(-time.Minute))
		if err != nil {
			return err
		}
		longExpired, err := sealedSessionOf(s, keys, role, now.Add(-14*time.Hour), now.Add(-13*time.Hour))
		if err != nil {
			return err
		}
		gone := &iamRoleRef{name: newIAMRoleName(), id: "AROA" + strings.ToUpper(genRandString(17))}
		gone.arn = roleArnFor(gone.name)
		roleDeleted, err := sealedSessionOf(s, keys, gone, now.Add(-time.Hour), now.Add(-time.Minute))
		if err != nil {
			return err
		}

		cases := []struct {
			name                  string
			access, secret, token string
		}{
			{"its own credentials", expired.conf.awsID, expired.conf.awsSecret, expired.sessionToken},
			{"a wrong secret", expired.conf.awsID, "not-the-session-secret", expired.sessionToken},
			{"another temporary access key", "ASIA" + strings.ToUpper(genRandString(16)), expired.conf.awsSecret, expired.sessionToken},
			{"expired 13 hours ago", longExpired.conf.awsID, longExpired.conf.awsSecret, longExpired.sessionToken},
			{"a role that no longer exists", roleDeleted.conf.awsID, roleDeleted.conf.awsSecret, roleDeleted.sessionToken},
		}
		for _, tc := range cases {
			if err := requireS3SessionRefused(s, bucket, tc.access, tc.secret, tc.token, s3err.GetExpiredTokenErr(tc.token)); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}

		// A session sealed to expire in a few seconds works until then.
		expiration := time.Now().UTC().Truncate(time.Second).Add(4 * time.Second)
		brief, err := sealedSessionOf(s, keys, role, now, expiration)
		if err != nil {
			return err
		}
		if err := requireS3SessionAllowed(s, bucket, brief); err != nil {
			return fmt.Errorf("before the session expires: %w", err)
		}
		time.Sleep(time.Until(expiration) + 500*time.Millisecond)
		if err := requireS3SessionRefused(s, bucket, brief.conf.awsID, brief.conf.awsSecret, brief.sessionToken, s3err.GetExpiredTokenErr(brief.sessionToken)); err != nil {
			return fmt.Errorf("after the session expired: %w", err)
		}
		return nil
	})
}

// S3IAMStatelessSession_token_must_be_sealed_by_the_service verifies S3
// tells apart a token that is not one of the IAM service's, which is
// InvalidToken, from a valid token presented with an access key that is not
// its own, which is an access key that does not exist, as AWS S3 does. A
// token sealed with a key the service does not hold is not a token,
// whatever role and expiry it claims.
func S3IAMStatelessSession_token_must_be_sealed_by_the_service(s *S3Conf) error {
	testName := "S3IAMStatelessSession_token_must_be_sealed_by_the_service"
	return s3IAMStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring, bucket string) error {
		caller, role, cleanup, err := newStatelessS3Role(root, s, bucket)
		if err != nil {
			return err
		}
		defer cleanup()

		assume := func() (*s3IAMPrincipal, error) {
			out, err := assumeRoleAs(caller, &sts.AssumeRoleInput{RoleArn: aws.String(role.arn), RoleSessionName: aws.String("s-" + genRandString(8))})
			if err != nil {
				return nil, err
			}
			return roleSession(s, role.name, out), nil
		}
		session, err := assume()
		if err != nil {
			return err
		}
		other, err := assume()
		if err != nil {
			return err
		}
		if err := requireS3SessionAllowed(s, bucket, session); err != nil {
			return fmt.Errorf("the session's own token: %w", err)
		}

		foreignKeys, err := foreignSessionTokenKeys()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		forged, err := sealedSessionOf(s, foreignKeys, role, now, now.Add(12*time.Hour))
		if err != nil {
			return err
		}
		forgedExpired, err := sealedSessionOf(s, foreignKeys, role, now.Add(-time.Hour), now.Add(-time.Minute))
		if err != nil {
			return err
		}

		access, secret, token := session.conf.awsID, session.conf.awsSecret, session.sessionToken
		neverIssued := "ASIA" + strings.ToUpper(genRandString(16))
		invalidToken := s3err.GetAPIError(s3err.ErrInvalidToken)
		cases := []struct {
			name                  string
			access, secret, token string
			want                  s3err.S3Error
		}{
			{"a changed token", access, secret, changedSessionToken(token), invalidToken},
			{"a token cut short", access, secret, token[:len(token)-8], invalidToken},
			{"a token with a character added", access, secret, token + "A", invalidToken},
			{"the marker alone", access, secret, sessiontoken.Prefix, invalidToken},
			{"a token relabelled as another format version", access, secret, "vgw2." + strings.TrimPrefix(token, sessiontoken.Prefix), invalidToken},
			{"a changed token with an access key that was never issued", neverIssued, secret, changedSessionToken(token), invalidToken},
			{"a token sealed with a key the service does not hold", forged.conf.awsID, forged.conf.awsSecret, forged.sessionToken, invalidToken},
			{"an expired token sealed with a key the service does not hold", forgedExpired.conf.awsID, forgedExpired.conf.awsSecret, forgedExpired.sessionToken, invalidToken},
			{"a user's access key with a session's token", caller.conf.awsID, caller.conf.awsSecret, token, invalidToken},
			// The token is valid, and is another access key's.
			{"another session's token", access, secret, other.sessionToken, s3err.GetInvalidAccessKeyIdErr(access)},
			{"an access key that was never issued", neverIssued, secret, token, s3err.GetInvalidAccessKeyIdErr(neverIssued)},
			{"no token", access, secret, "", s3err.GetInvalidAccessKeyIdErr(access)},
			// A token that is not sealed can only be a stored session's, and
			// the access key of a stateless session names none.
			{"a token without its marker", access, secret, strings.TrimPrefix(token, sessiontoken.Prefix), s3err.GetInvalidAccessKeyIdErr(access)},
		}
		for _, tc := range cases {
			if err := requireS3SessionRefused(s, bucket, tc.access, tc.secret, tc.token, tc.want); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}

		// None of that touched the session.
		if err := requireS3SessionAllowed(s, bucket, session); err != nil {
			return fmt.Errorf("the session's own token, afterwards: %w", err)
		}
		return nil
	})
}
