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
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/storage"
	iamtypes "github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
)

// The tests in this file and in s3_iam_stateless_sessions.go cover what is
// particular to stateless sessions: the token that carries the session, the
// errors only such a token allows, and the cap that does not apply. They run
// when the tests are told that the IAM service issues stateless sessions
// (--iam-session-token-keys), and are skipped otherwise.
//
// Everything else about a session is the same for both kinds, and is covered
// by running the whole iam and s3-iam groups against a service in each mode.

// IAMStatelessSession_token_carries_the_session verifies what AssumeRole
// returns when the service issues stateless sessions: a sealed token, which
// the service's key opens to exactly the session the response describes,
// session policy included, and which authenticates on STS and IAM.
func IAMStatelessSession_token_carries_the_session(s *S3Conf) error {
	testName := "IAMStatelessSession_token_carries_the_session"
	return iamStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring) error {
		caller, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()

		roleName := newIAMRoleName()
		createOut, err := createIAMRole(root, &iam.CreateRoleInput{
			RoleName:                 aws.String(roleName),
			Path:                     aws.String("/team/sub/"),
			AssumeRolePolicyDocument: aws.String(trustAllowingAWS(caller.arn)),
		})
		if err != nil {
			return err
		}
		defer deleteIAMRoleAndPolicies(root, roleName)
		roleArn := aws.ToString(createOut.Role.Arn)
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName: aws.String(roleName), PolicyName: aws.String("p"),
			PolicyDocument: aws.String(policyDoc(accessStatement{Effect: "Allow", Action: "iam:GetRole", Resource: "*"})),
		}); err != nil {
			return err
		}

		sessionPolicy := policyDoc(accessStatement{Effect: "Allow", Action: []string{"iam:GetRole", "s3:GetObject"}, Resource: "*"})
		assume := func(sessionName string, minSize int32) (*sts.AssumeRoleOutput, error) {
			input := &sts.AssumeRoleInput{
				RoleArn:         aws.String(roleArn),
				RoleSessionName: aws.String(sessionName),
				DurationSeconds: aws.Int32(900),
				Policy:          aws.String(sessionPolicy),
			}
			if minSize > 0 {
				input.MinimumSessionTokenSize = aws.Int32(minSize)
			}
			return assumeRoleAs(caller, input)
		}
		checkToken := func(out *sts.AssumeRoleOutput, sessionName string) error {
			token := aws.ToString(out.Credentials.SessionToken)
			if !strings.HasPrefix(token, sessiontoken.Prefix) {
				return fmt.Errorf("expected a sealed session token starting with %q, instead got %q", sessiontoken.Prefix, token)
			}
			if len(token) > maxSessionTokenSize {
				return fmt.Errorf("expected a session token of at most %d bytes, instead got %d", maxSessionTokenSize, len(token))
			}
			if err := checkAssumeRoleTokenSizes(out); err != nil {
				return err
			}

			session, err := keys.Open(token)
			if err != nil {
				return fmt.Errorf("open the session token with the service's keys: %w", err)
			}
			expiration := aws.ToTime(out.Credentials.Expiration)
			want := iamtypes.Session{
				AccessKeyId:     aws.ToString(out.Credentials.AccessKeyId),
				SecretAccessKey: aws.ToString(out.Credentials.SecretAccessKey),
				SessionToken:    token,
				RoleArn:         roleArn,
				RoleName:        roleName,
				RoleID:          aws.ToString(createOut.Role.RoleId),
				RoleSessionName: sessionName,
				CreateDate:      expiration.Add(-900 * time.Second).UTC(),
				Expiration:      expiration.UTC(),
				Policy:          sessionPolicy,
			}
			if *session != want {
				return fmt.Errorf("expected the session token to carry %+v, instead got %+v", want, *session)
			}
			return nil
		}

		first, err := assume("first", 0)
		if err != nil {
			return err
		}
		if err := checkToken(first, "first"); err != nil {
			return err
		}

		// Two sessions never share credentials or a token.
		second, err := assume("first", 0)
		if err != nil {
			return err
		}
		if err := checkToken(second, "first"); err != nil {
			return err
		}
		if aws.ToString(first.Credentials.SessionToken) == aws.ToString(second.Credentials.SessionToken) ||
			aws.ToString(first.Credentials.AccessKeyId) == aws.ToString(second.Credentials.AccessKeyId) {
			return fmt.Errorf("expected two sessions to differ in access key and session token")
		}

		// Padding changes the size of the token and nothing it carries.
		padded, err := assume("padded", 2001)
		if err != nil {
			return err
		}
		if n := len(aws.ToString(padded.Credentials.SessionToken)); n != 2004 {
			return fmt.Errorf("expected a 2004-byte session token for MinimumSessionTokenSize 2001, instead got %d bytes", n)
		}
		if err := checkToken(padded, "padded"); err != nil {
			return err
		}

		for name, out := range map[string]*sts.AssumeRoleOutput{"first": first, "padded": padded} {
			session := roleSession(s, roleName, out)
			identity, err := getCallerIdentityAs(s, session)
			if err != nil {
				return fmt.Errorf("GetCallerIdentity with the %s session: %w", name, err)
			}
			if got, want := aws.ToString(identity.Arn), assumedRoleArnFor(roleName, name); got != want {
				return fmt.Errorf("expected GetCallerIdentity to report %q, instead got %q", want, got)
			}
			if err := getRoleAs(session, roleName); err != nil {
				return fmt.Errorf("expected iam:GetRole with the %s session to be allowed: %w", name, err)
			}
		}
		return nil
	})
}

// IAMStatelessSession_not_capped verifies a role can have more stateless
// sessions at once than a store lets it have stored ones: there is no
// record to count, and every one of them resolves.
func IAMStatelessSession_not_capped(s *S3Conf) error {
	testName := "IAMStatelessSession_not_capped"
	return iamStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring) error {
		caller, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		role, cleanupRole, err := newStatelessTestRole(root, caller, "")
		if err != nil {
			return err
		}
		defer cleanupRole()

		const workers = 8
		total := storage.MaxActiveSessionsPerRole + 5
		sessions := make([]*s3IAMPrincipal, total)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				for i := w; i < total; i += workers {
					out, err := assumeRoleAs(caller, &sts.AssumeRoleInput{
						RoleArn:         aws.String(role.arn),
						RoleSessionName: aws.String(fmt.Sprintf("session-%d", i)),
					})
					if err != nil {
						errs[w] = fmt.Errorf("session %d of %d: %w", i+1, total, err)
						return
					}
					sessions[i] = roleSession(s, role.name, out)
				}
			})
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				return err
			}
		}

		// The earliest and the latest are both live.
		for _, i := range []int{0, total / 2, total - 1} {
			if !strings.HasPrefix(sessions[i].sessionToken, sessiontoken.Prefix) {
				return fmt.Errorf("expected session %d to have a sealed session token", i+1)
			}
			if _, err := getCallerIdentityAs(s, sessions[i]); err != nil {
				return fmt.Errorf("GetCallerIdentity with session %d of %d: %w", i+1, total, err)
			}
		}
		return nil
	})
}

// IAMStatelessSession_expired_token verifies STS and IAM answer a sealed
// token that has expired with ExpiredToken, as AWS does: before the
// signature is checked, with whatever access key the request names,
// however long ago the session expired and although its role is gone. A
// session is refused from the second its token says it expires.
func IAMStatelessSession_expired_token(s *S3Conf) error {
	testName := "IAMStatelessSession_expired_token"
	return iamStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring) error {
		caller, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		role, cleanupRole, err := newStatelessTestRole(root, caller, policyDoc(accessStatement{Effect: "Allow", Action: "iam:GetRole", Resource: "*"}))
		if err != nil {
			return err
		}
		defer cleanupRole()

		now := time.Now().UTC()
		expired, err := sealedSessionOf(s, keys, role, now.Add(-time.Hour), now.Add(-time.Minute))
		if err != nil {
			return err
		}
		// A stored session is forgotten an hour after it expires. A sealed
		// one is recognised for as long as its key is loaded.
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

		wantExpired := iamerr.GetAPIError(iamerr.ErrExpiredToken)
		cases := []struct {
			name      string
			principal *s3IAMPrincipal
		}{
			{"its own credentials", expired},
			{"a wrong secret", withCredentials(expired, expired.conf.awsID, "not-the-session-secret", expired.sessionToken)},
			{"another temporary access key", withCredentials(expired, "ASIA"+strings.ToUpper(genRandString(16)), expired.conf.awsSecret, expired.sessionToken)},
			{"expired 13 hours ago", longExpired},
			{"a role that no longer exists", roleDeleted},
		}
		for _, tc := range cases {
			_, err := getCallerIdentityAs(s, tc.principal)
			if err := checkIAMApiErr(err, wantExpired); err != nil {
				return fmt.Errorf("sts GetCallerIdentity with %s: %w", tc.name, err)
			}
			if err := checkIAMApiErr(getRoleAs(tc.principal, role.name), wantExpired); err != nil {
				return fmt.Errorf("iam GetRole with %s: %w", tc.name, err)
			}
			_, err = assumeRoleAs(tc.principal, &sts.AssumeRoleInput{RoleArn: aws.String(role.arn)})
			if err := checkIAMApiErr(err, wantExpired); err != nil {
				return fmt.Errorf("sts AssumeRole with %s: %w", tc.name, err)
			}
		}

		// A session sealed to expire in a few seconds works until then.
		expiration := time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
		brief, err := sealedSessionOf(s, keys, role, now, expiration)
		if err != nil {
			return err
		}
		if _, err := getCallerIdentityAs(s, brief); err != nil {
			return fmt.Errorf("GetCallerIdentity before the session expires: %w", err)
		}
		if err := getRoleAs(brief, role.name); err != nil {
			return fmt.Errorf("iam GetRole before the session expires: %w", err)
		}
		time.Sleep(time.Until(expiration) + 500*time.Millisecond)
		_, err = getCallerIdentityAs(s, brief)
		if err := checkIAMApiErr(err, wantExpired); err != nil {
			return fmt.Errorf("GetCallerIdentity after the session expired: %w", err)
		}
		return nil
	})
}

// IAMStatelessSession_token_must_be_sealed_by_the_service verifies a token
// is only as good as the key that sealed it: changed, cut short or
// relabelled it is not a token, and neither is one sealed with a key the
// service does not hold, whatever it claims. A token that is one is bound
// to its own access key.
func IAMStatelessSession_token_must_be_sealed_by_the_service(s *S3Conf) error {
	testName := "IAMStatelessSession_token_must_be_sealed_by_the_service"
	return iamStatelessActionHandler(s, testName, func(root *iam.Client, keys *sessiontoken.Keyring) error {
		caller, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		role, cleanupRole, err := newStatelessTestRole(root, caller, policyDoc(accessStatement{Effect: "Allow", Action: "iam:GetRole", Resource: "*"}))
		if err != nil {
			return err
		}
		defer cleanupRole()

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
		if _, err := getCallerIdentityAs(s, session); err != nil {
			return fmt.Errorf("GetCallerIdentity with the session's own token: %w", err)
		}

		// Anyone can seal a token that names a real role and a far-off
		// expiry. Without one of the service's keys it is worth nothing.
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

		token := session.sessionToken
		withToken := func(token string) *s3IAMPrincipal {
			return withCredentials(session, session.conf.awsID, session.conf.awsSecret, token)
		}
		cases := []struct {
			name      string
			principal *s3IAMPrincipal
		}{
			{"a changed token", withToken(changedSessionToken(token))},
			{"a token cut short", withToken(token[:len(token)-8])},
			{"a token with a character added", withToken(token + "A")},
			{"the marker alone", withToken(sessiontoken.Prefix)},
			{"a token relabelled as another format version", withToken("vgw2." + strings.TrimPrefix(token, sessiontoken.Prefix))},
			{"a token without its marker", withToken(strings.TrimPrefix(token, sessiontoken.Prefix))},
			{"no token", withToken("")},
			{"a token sealed with a key the service does not hold", forged},
			{"an expired token sealed with a key the service does not hold", forgedExpired},
			// The token is valid, and is another access key's.
			{"another session's token", withToken(other.sessionToken)},
			{"an access key that was never issued", withCredentials(session, "ASIA"+strings.ToUpper(genRandString(16)), session.conf.awsSecret, token)},
			{"a user's access key with a session's token", withCredentials(session, caller.conf.awsID, caller.conf.awsSecret, token)},
		}
		wantInvalid := iamerr.GetAPIError(iamerr.ErrInvalidClientTokenID)
		for _, tc := range cases {
			_, err := getCallerIdentityAs(s, tc.principal)
			if err := checkIAMApiErr(err, wantInvalid); err != nil {
				return fmt.Errorf("sts GetCallerIdentity with %s: %w", tc.name, err)
			}
			if err := checkIAMApiErr(getRoleAs(tc.principal, role.name), wantInvalid); err != nil {
				return fmt.Errorf("iam GetRole with %s: %w", tc.name, err)
			}
		}

		// None of that touched the session.
		if _, err := getCallerIdentityAs(s, session); err != nil {
			return fmt.Errorf("GetCallerIdentity with the session's own token, afterwards: %w", err)
		}
		return nil
	})
}
