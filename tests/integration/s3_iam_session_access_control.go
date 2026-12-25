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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/versity/versitygw/internal/sessiontoken"
	"github.com/versity/versitygw/s3err"
)

// S3IAMSession_role_policy_allows verifies a session inherits the assumed
// role's inline policies, and that they are sufficient on their own with no
// bucket policy in play.
func S3IAMSession_role_policy_allows(s *S3Conf) error {
	testName := "S3IAMSession_role_policy_allows"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected PutObject to be allowed by the role policy: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by the role policy: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket})
		cancel()
		if err != nil {
			return fmt.Errorf("expected ListObjects to be allowed by the role policy: %w", err)
		}
		return nil
	})
}

// S3IAMSession_role_without_policy_denied verifies a session with no role
// policy and no bucket policy is denied, and that the denial names the
// assumed-role session ARN rather than the temporary access key.
func S3IAMSession_role_without_policy_denied(s *S3Conf) error {
	testName := "S3IAMSession_role_without_policy_denied"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_role_policy_explicit_deny_wins verifies an explicit Deny in
// the role's own policy overrides its Allow, exactly as for a long-term
// user.
func S3IAMSession_role_policy_explicit_deny_wins(s *S3Conf) error {
	testName := "S3IAMSession_role_policy_explicit_deny_wins"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(
				accessStatement{Effect: "Allow", Action: "s3:*", Resource: objectsArn(bucket)},
				accessStatement{Effect: "Deny", Action: actS3GetObject, Resource: objectsArn(bucket)},
			),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected PutObject to still be allowed: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantExplicitIdentityDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_role_policy_resource_scoped verifies a role policy's Resource
// pattern scopes what the session may touch.
func S3IAMSession_role_policy_resource_scoped(s *S3Conf) error {
	testName := "S3IAMSession_role_policy_resource_scoped"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*", Resource: objectArn(bucket, "allowed/*"),
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("allowed/obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected the in-scope key to be allowed: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("denied/obj")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "denied/obj")))
	})
}

// S3IAMSession_session_policy_narrows_role verifies a session policy
// restricts what the role would otherwise permit — the primary reason to
// pass one.
func S3IAMSession_session_policy_narrows_role(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_narrows_role"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, policyDoc(accessStatement{
			Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket),
		}))
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by both layers: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("other")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "other")))
	})
}

// S3IAMSession_session_policy_cannot_widen_role verifies a session policy
// can only ever subtract: granting more than the role has does not add
// anything.
func S3IAMSession_session_policy_cannot_widen_role(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_cannot_widen_role"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket),
			}),
		}, policyDoc(accessStatement{
			Effect: "Allow", Action: "s3:*", Resource: "*",
		}))
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by both layers: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("other")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "other")))
	})
}

// S3IAMSession_session_policy_explicit_deny_overrides_role verifies an
// explicit Deny in the session policy beats the role's Allow.
func S3IAMSession_session_policy_explicit_deny_overrides_role(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_explicit_deny_overrides_role"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, policyDoc(
			accessStatement{Effect: "Allow", Action: "s3:*", Resource: "*"},
			accessStatement{Effect: "Deny", Action: actS3GetObject, Resource: objectsArn(bucket)},
		))
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantExplicitIdentityDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_role_policy_deny_overrides_session_allow verifies the reverse
// direction: an explicit Deny in the role's policy is not escapable by a
// permissive session policy.
func S3IAMSession_role_policy_deny_overrides_session_allow(s *S3Conf) error {
	testName := "S3IAMSession_role_policy_deny_overrides_session_allow"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(
				accessStatement{Effect: "Allow", Action: "s3:*", Resource: objectsArn(bucket)},
				accessStatement{Effect: "Deny", Action: actS3GetObject, Resource: objectsArn(bucket)},
			),
		}, policyDoc(accessStatement{Effect: "Allow", Action: "s3:*", Resource: "*"}))
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantExplicitIdentityDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_session_policy_without_role_policy_denied verifies a session
// policy alone grants nothing: with the role carrying no policy and no
// bucket policy in play, there is nothing for it to narrow.
func S3IAMSession_session_policy_without_role_policy_denied(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_without_role_policy_denied"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, nil,
			policyDoc(accessStatement{Effect: "Allow", Action: "s3:*", Resource: "*"}))
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_session_policy_scopes_to_prefix verifies a session policy can
// confine a session to one prefix of a bucket its role has full access to:
// the way a catalog vends credentials for one table. The session policy has
// the shape such catalogs generate, with s3:ListBucket conditioned on
// s3:prefix.
func S3IAMSession_session_policy_scopes_to_prefix(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_scopes_to_prefix"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		const (
			table   = "warehouse/sales/orders"
			sibling = "warehouse/sales/customers"
		)
		for _, key := range []string{table + "/data/a", sibling + "/data/b", "elsewhere/c"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: aws.String(key)})
			cancel()
			if err != nil {
				return err
			}
		}

		tableObjects := bucketArn(bucket) + "/" + table + "/*"
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, policyDoc(
			accessStatement{Effect: "Allow", Action: []string{actS3PutObject, actS3DeleteObject}, Resource: tableObjects},
			accessStatement{Effect: "Allow", Action: actS3ListBucket, Resource: bucketArn(bucket), Condition: cond("StringLike", "s3:prefix", table+"/*")},
			accessStatement{Effect: "Allow", Action: "s3:GetBucketLocation", Resource: bucketArn(bucket)},
			accessStatement{Effect: "Allow", Action: []string{actS3GetObject, "s3:GetObjectVersion"}, Resource: tableObjects},
		))
		if err != nil {
			return err
		}
		defer cleanup()

		allowed := []struct {
			name string
			call func(ctx context.Context) error
		}{
			{"writing into the table", func(ctx context.Context) error {
				_, err := session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: aws.String(table + "/data/new")})
				return err
			}},
			{"reading from the table", func(ctx context.Context) error {
				_, err := session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: aws.String(table + "/data/a")})
				return err
			}},
			{"listing the table", func(ctx context.Context) error {
				_, err := session.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: aws.String(table + "/")})
				return err
			}},
			{"getting the bucket location", func(ctx context.Context) error {
				_, err := session.client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &bucket})
				return err
			}},
			{"deleting from the table", func(ctx context.Context) error {
				_, err := session.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: aws.String(table + "/data/new")})
				return err
			}},
		}
		for _, tc := range allowed {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			err := tc.call(ctx)
			cancel()
			if err != nil {
				return fmt.Errorf("%s: expected the request to be allowed: %w", tc.name, err)
			}
		}

		// The role allows every one of these. Only the session policy
		// refuses them.
		denied := []struct {
			name     string
			call     func(ctx context.Context) error
			action   string
			resource string
		}{
			{"writing into the sibling table", func(ctx context.Context) error {
				_, err := session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: aws.String(sibling + "/data/new")})
				return err
			}, actS3PutObject, objectArn(bucket, sibling+"/data/new")},
			{"reading from the sibling table", func(ctx context.Context) error {
				_, err := session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: aws.String(sibling + "/data/b")})
				return err
			}, actS3GetObject, objectArn(bucket, sibling+"/data/b")},
			{"deleting from the sibling table", func(ctx context.Context) error {
				_, err := session.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: aws.String(sibling + "/data/b")})
				return err
			}, actS3DeleteObject, objectArn(bucket, sibling+"/data/b")},
			{"listing the sibling table", func(ctx context.Context) error {
				_, err := session.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: aws.String(sibling + "/")})
				return err
			}, actS3ListBucket, bucketArn(bucket)},
			{"listing the whole bucket", func(ctx context.Context) error {
				_, err := session.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket})
				return err
			}, actS3ListBucket, bucketArn(bucket)},
			{"writing outside the warehouse", func(ctx context.Context) error {
				_, err := session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: aws.String("elsewhere/new")})
				return err
			}, actS3PutObject, objectArn(bucket, "elsewhere/new")},
		}
		for _, tc := range denied {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			err := tc.call(ctx)
			cancel()
			if err := checkApiErr(err, wantImplicitDeny(session.arn, tc.action, tc.resource)); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}
		return nil
	})
}

// S3IAMSession_bucket_policy_allows_without_role_policy verifies the bucket
// policy is independently sufficient for a session too, exactly as it is for
// a long-term user.
//
// The policy names the session's role ARN, which is how a bucket policy
// names every session of a role: no wildcard is allowed inside a principal
// ARN, so the role ARN is the only form that covers sessions the policy was
// written before. Naming one specific session is
// S3IAMSession_bucket_policy_names_one_session.
func S3IAMSession_bucket_policy_allows_without_role_policy(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_allows_without_role_policy"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: roleArnFor(session.name), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by the bucket policy: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("other")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "other")))
	})
}

// S3IAMSession_session_policy_filters_bucket_policy_grant is the property
// that distinguishes a session policy from an ordinary identity policy: it
// filters *everything* the session can do, including permissions that came
// from the bucket policy rather than from the role.
//
// Verified against real AWS with a role carrying no identity policy at all,
// a bucket policy granting it both s3:GetObject and s3:PutObject, and a
// session policy allowing only s3:GetObject — the Get succeeds and the Put
// is denied.
func S3IAMSession_session_policy_filters_bucket_policy_grant(s *S3Conf) error {
	testName := "S3IAMSession_session_policy_filters_bucket_policy_grant"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}
		session, cleanup, err := newRoleSession(root, s, nil,
			policyDoc(accessStatement{Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket)}))
		if err != nil {
			return err
		}
		defer cleanup()

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: roleArnFor(session.name),
			Action: []string{actS3GetObject, actS3PutObject}, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by the bucket policy within the session policy: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("other")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "other")))
	})
}

// S3IAMSession_bucket_policy_deny_overrides_role_allow verifies a
// bucket-policy Deny beats the role's Allow for a session, and reports the
// resource-based-policy message.
func S3IAMSession_bucket_policy_deny_overrides_role_allow(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_deny_overrides_role_allow"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{Effect: "Allow", Action: "s3:*", Resource: objectsArn(bucket)}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Deny", Principal: roleArnFor(session.name), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		// A session is named by its assumed-role ARN in a denial message,
		// which is what real S3 reports too.
		return checkApiErr(err, wantExplicitResourceDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_missing_and_wrong_security_token verifies the two ways a
// session credential can be presented wrongly, each with the error real S3
// returns for it.
func S3IAMSession_missing_and_wrong_security_token(s *S3Conf) error {
	testName := "S3IAMSession_missing_and_wrong_security_token"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{Effect: "Allow", Action: "s3:*", Resource: objectsArn(bucket)}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		// No token at all: with nothing to resolve the temporary access key
		// against, it simply does not name any identity.
		noToken := s3ClientWithSessionCreds(s, session.conf.awsID, session.conf.awsSecret, "")
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = noToken.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err := checkApiErr(err, s3err.GetInvalidAccessKeyIdErr(session.conf.awsID)); err != nil {
			return fmt.Errorf("missing security token: %w", err)
		}

		// A token that doesn't match the session it names. For a stored
		// session, any token but its own is such a token. A stateless
		// session has no record to compare a token with: a token that is
		// not sealed is looked up as a stored session's, and the access key
		// names none.
		wantWrongToken := s3err.S3Error(s3err.GetAPIError(s3err.ErrInvalidToken))
		if sessiontoken.IsSealed(session.sessionToken) {
			wantWrongToken = s3err.GetInvalidAccessKeyIdErr(session.conf.awsID)
		}
		wrongToken := s3ClientWithSessionCreds(s, session.conf.awsID, session.conf.awsSecret, "not-the-real-session-token")
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = wrongToken.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err := checkApiErr(err, wantWrongToken); err != nil {
			return fmt.Errorf("wrong security token: %w", err)
		}

		// A token shaped like a sealed one, which no key of the IAM service
		// sealed, is not a token whichever kind the session is.
		for _, token := range []string{sessiontoken.Prefix + "bm90LWEtc2VhbGVkLXNlc3Npb24tdG9rZW4", "not.the.real.session.token"} {
			notSealed := s3ClientWithSessionCreds(s, session.conf.awsID, session.conf.awsSecret, token)
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = notSealed.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidToken)); err != nil {
				return fmt.Errorf("security token %q: %w", token, err)
			}
		}
		return nil
	})
}

// S3IAMSession_presigned_url_with_session_credentials verifies a presigned
// URL signed with temporary credentials works: the security token rides in
// the query string, where it is part of the signed canonical request.
func S3IAMSession_presigned_url_with_session_credentials(s *S3Conf) error {
	testName := "S3IAMSession_presigned_url_with_session_credentials"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket)}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		presigned, err := s3.NewPresignClient(session.client).PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket, Key: aws.String("obj"),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("presign: %w", err)
		}
		if !strings.Contains(presigned.URL, "X-Amz-Security-Token") {
			return fmt.Errorf("expected the presigned URL to carry X-Amz-Security-Token")
		}

		req, err := http.NewRequest(presigned.Method, presigned.URL, nil)
		if err != nil {
			return err
		}
		req.Header = presigned.SignedHeader

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("expected the presigned request to succeed, got status %d", resp.StatusCode)
		}
		return nil
	})
}

// S3IAMSession_padded_session_token verifies a session whose token
// MinimumSessionTokenSize padded to the 4096-byte maximum authenticates on
// S3 like any other, with the token in the X-Amz-Security-Token header and
// in a presigned URL, and that the same token cut short does not.
func S3IAMSession_padded_session_token(s *S3Conf) error {
	testName := "S3IAMSession_padded_session_token"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		out, err := assumeRoleAs(session.assumedBy, &sts.AssumeRoleInput{
			RoleArn:                 aws.String(roleArnFor(session.name)),
			RoleSessionName:         aws.String("padded-" + genRandString(8)),
			MinimumSessionTokenSize: aws.Int32(4096),
		})
		if err != nil {
			return fmt.Errorf("AssumeRole with MinimumSessionTokenSize 4096: %w", err)
		}
		if n := len(aws.ToString(out.Credentials.SessionToken)); n != 4096 {
			return fmt.Errorf("expected a 4096-byte session token, instead got %d bytes", n)
		}
		padded := roleSession(s, session.name, out)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = padded.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected PutObject with the padded token to succeed: %w", err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = padded.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject with the padded token to succeed: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		presigned, err := s3.NewPresignClient(padded.client).PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket, Key: aws.String("obj"),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("presign: %w", err)
		}
		req, err := http.NewRequest(presigned.Method, presigned.URL, nil)
		if err != nil {
			return err
		}
		req.Header = presigned.SignedHeader
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected the presigned GET with the padded token to succeed, got status %d", resp.StatusCode)
		}

		truncated := s3ClientWithSessionCreds(s, padded.conf.awsID, padded.conf.awsSecret, padded.sessionToken[:4092])
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = truncated.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrInvalidToken)); err != nil {
			return fmt.Errorf("padded token cut short: %w", err)
		}
		return nil
	})
}

// S3IAMSession_deleted_role_invalidates_session verifies a session dies with
// its role, as on AWS: once the role is deleted, S3 answers
// InvalidAccessKeyId for the session's access key however the request is
// signed — header, presigned URL or POST form — and does so before checking
// the signature, so a wrong secret gets the same answer. A bucket policy
// naming the role's ARN does not keep the session in. Recreating the role
// under the same name does not bring the session back either, while a fresh
// session of the new role works.
func S3IAMSession_deleted_role_invalidates_session(s *S3Conf) error {
	testName := "S3IAMSession_deleted_role_invalidates_session"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		rolePolicy := policyDoc(accessStatement{Effect: "Allow", Action: "s3:*", Resource: objectsArn(bucket)})
		session, cleanup, err := newRoleSession(root, s, map[string]string{"p": rolePolicy}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		// A bucket policy granting the role by ARN, which matches each of its
		// sessions: it must not let a session in once the role is gone.
		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: roleArnFor(session.name), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		presigned, err := s3.NewPresignClient(session.client).PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket, Key: getPtr("obj"),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("presign: %w", err)
		}

		getObject := func(client *s3.Client) error {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			defer cancel()
			_, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
			return err
		}
		getPresigned := func() (*http.Response, error) {
			req, err := http.NewRequest(presigned.Method, presigned.URL, nil)
			if err != nil {
				return nil, err
			}
			req.Header = presigned.SignedHeader
			return s.httpClient.Do(req)
		}
		postObject := func() (*http.Response, error) {
			return sendPostObject(PostRequestConfig{
				bucket:           bucket,
				key:              "posted",
				s3Conf:           s,
				access:           session.conf.awsID,
				secret:           session.conf.awsSecret,
				fileContent:      []byte("data"),
				extraFields:      map[string]string{"x-amz-security-token": session.sessionToken},
				policyConditions: []any{map[string]string{"x-amz-security-token": session.sessionToken}},
			})
		}

		if err := getObject(session.client); err != nil {
			return fmt.Errorf("expected GetObject to be allowed before the role is deleted: %w", err)
		}
		resp, err := getPresigned()
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected the presigned GetObject to succeed before the role is deleted, got status %d", resp.StatusCode)
		}
		resp, err = postObject()
		if err != nil {
			return err
		}
		if err := checkPostObjectSuccess(resp); err != nil {
			return fmt.Errorf("expected the POST upload to succeed before the role is deleted: %w", err)
		}

		gone := s3err.GetInvalidAccessKeyIdErr(session.conf.awsID)
		requireGone := func(when string) error {
			if err := checkApiErr(getObject(session.client), gone); err != nil {
				return fmt.Errorf("%s: GetObject: %w", when, err)
			}
			wrongSecret := s3ClientWithSessionCreds(s, session.conf.awsID, "not-the-session-secret", session.sessionToken)
			if err := checkApiErr(getObject(wrongSecret), gone); err != nil {
				return fmt.Errorf("%s: GetObject with a wrong secret: %w", when, err)
			}
			resp, err := getPresigned()
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, gone); err != nil {
				return fmt.Errorf("%s: presigned GetObject: %w", when, err)
			}
			resp, err = postObject()
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, gone); err != nil {
				return fmt.Errorf("%s: POST upload: %w", when, err)
			}
			return nil
		}

		if err := deleteIAMRoleAndPolicies(root, session.name); err != nil {
			return fmt.Errorf("delete role: %w", err)
		}
		if err := requireGone("after the role was deleted"); err != nil {
			return err
		}

		if _, err := createIAMRole(root, &iam.CreateRoleInput{
			RoleName:                 aws.String(session.name),
			AssumeRolePolicyDocument: aws.String(trustAllowingAWS(session.assumedBy.arn)),
		}); err != nil {
			return fmt.Errorf("recreate role: %w", err)
		}
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName: aws.String(session.name), PolicyName: aws.String("p"), PolicyDocument: aws.String(rolePolicy),
		}); err != nil {
			return fmt.Errorf("put recreated role policy: %w", err)
		}
		if err := requireGone("after the role was recreated"); err != nil {
			return err
		}

		fresh, err := anotherSessionOfRole(s, session)
		if err != nil {
			return err
		}
		if err := getObject(fresh.client); err != nil {
			return fmt.Errorf("expected a session of the recreated role to be allowed: %w", err)
		}
		return nil
	})
}

// S3IAMSession_chained_session_outlives_source_role verifies deleting a role
// ends only its own sessions. A session that one of them minted by assuming
// a second role (role chaining) is a session of that second role, and keeps
// working on S3 and STS once the first role is gone, as on AWS.
func S3IAMSession_chained_session_outlives_source_role(s *S3Conf) error {
	testName := "S3IAMSession_chained_session_outlives_source_role"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		source, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		targetName, targetArn, cleanupTarget, err := newAssumableRole(root, trustAllowingAWS(roleArnFor(source.name)))
		if err != nil {
			return err
		}
		defer cleanupTarget()
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName:       aws.String(targetName),
			PolicyName:     aws.String("p"),
			PolicyDocument: aws.String(policyDoc(accessStatement{Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket)})),
		}); err != nil {
			return err
		}

		out, err := assumeRoleAs(source, &sts.AssumeRoleInput{RoleArn: aws.String(targetArn), RoleSessionName: aws.String("chained")})
		if err != nil {
			return fmt.Errorf("chained AssumeRole: %w", err)
		}
		chained := roleSession(s, targetName, out)

		if err := deleteIAMRoleAndPolicies(root, source.name); err != nil {
			return fmt.Errorf("delete source role: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = source.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err := checkApiErr(err, s3err.GetInvalidAccessKeyIdErr(source.conf.awsID)); err != nil {
			return fmt.Errorf("source session after its role was deleted: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = chained.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected the chained session to keep working on S3: %w", err)
		}

		identity, err := getCallerIdentityWithSessionCreds(*s, chained.conf.awsID, chained.conf.awsSecret, chained.sessionToken)
		if err != nil {
			return fmt.Errorf("expected the chained session to keep working on STS: %w", err)
		}
		if got := aws.ToString(identity.Arn); got != chained.arn {
			return fmt.Errorf("chained session GetCallerIdentity Arn = %q, want %q", got, chained.arn)
		}
		return nil
	})
}

// S3IAMSession_revoke_older_sessions_role_policy verifies a role's sessions
// issued before an AWSRevokeOlderSessions cutoff are refused on S3 by an
// explicit deny in an identity-based policy, whether a request is signed in
// its header, presigned or a browser POST upload, while a session of the
// role issued after the cutoff keeps the access the role grants.
func S3IAMSession_revoke_older_sessions_role_policy(s *S3Conf) error {
	testName := "S3IAMSession_revoke_older_sessions_role_policy"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		if err := putObjectAsRoot(s, bucket, "obj"); err != nil {
			return err
		}
		user, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		roleName, _, cleanupRole, err := newAssumableRole(root, trustAllowingAWS(user.arn))
		if err != nil {
			return err
		}
		defer cleanupRole()
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName:   aws.String(roleName),
			PolicyName: aws.String("p"),
			PolicyDocument: aws.String(policyDoc(accessStatement{
				Effect: "Allow", Action: []string{actS3GetObject, actS3PutObject}, Resource: objectsArn(bucket),
			})),
		}); err != nil {
			return err
		}

		older, olderIssued, err := assumeRoleSessionWithIssueTime(s, user, roleName)
		if err != nil {
			return err
		}
		if err := requireS3Access(s, bucket, older, nil); err != nil {
			return fmt.Errorf("before the revocation: %w", err)
		}

		cutoff, err := revokeRoleSessionsIssuedBy(root, roleName, olderIssued)
		if err != nil {
			return err
		}
		newer, newerIssued, err := assumeRoleSessionWithIssueTime(s, user, roleName)
		if err != nil {
			return fmt.Errorf("a session minted after the revocation: %w", err)
		}
		if err := requireIssuedSince("the newer session", newerIssued, cutoff); err != nil {
			return err
		}

		if err := requireS3Access(s, bucket, older, func(action, resource string) s3err.S3Error {
			return wantExplicitIdentityDeny(older.arn, action, resource)
		}); err != nil {
			return fmt.Errorf("revoked session: %w", err)
		}
		if err := requireS3Access(s, bucket, newer, nil); err != nil {
			return fmt.Errorf("session issued after the cutoff: %w", err)
		}
		return nil
	})
}

// S3IAMSession_revoke_older_sessions_long_term_user_unaffected verifies
// AWSRevokeOlderSessions attached to an IAM user leaves the user's own
// access key working: a long-term key has no aws:TokenIssueTime, so
// DateLessThan on it never holds, as on AWS.
func S3IAMSession_revoke_older_sessions_long_term_user_unaffected(s *S3Conf) error {
	testName := "S3IAMSession_revoke_older_sessions_long_term_user_unaffected"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		if err := putObjectAsRoot(s, bucket, "obj"); err != nil {
			return err
		}
		user, cleanup, err := newS3IAMUser(root, s, map[string]string{
			"p": policyDoc(accessStatement{Effect: "Allow", Action: []string{actS3GetObject, actS3PutObject}, Resource: objectsArn(bucket)}),
			// A cutoff well in the future, which every session would be
			// issued before.
			revokeOlderSessionsPolicyName: revokeOlderSessionsDoc(time.Now().Add(time.Hour).Truncate(time.Second)),
		})
		if err != nil {
			return err
		}
		defer cleanup()

		return requireS3Access(s, bucket, user, nil)
	})
}

// S3IAMSession_revoke_older_sessions_bucket_policy verifies
// aws:TokenIssueTime in a bucket policy, which the gateway evaluates itself:
// PutBucketPolicy accepts it, as AWS does, and a Deny on sessions issued
// before a cutoff refuses a role's older session by an explicit deny in a
// resource-based policy, while a newer session of the role and a long-term
// user, both granted by the same bucket policy, keep their access.
func S3IAMSession_revoke_older_sessions_bucket_policy(s *S3Conf) error {
	testName := "S3IAMSession_revoke_older_sessions_bucket_policy"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		if err := putObjectAsRoot(s, bucket, "obj"); err != nil {
			return err
		}
		user, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		roleName, roleArn, cleanupRole, err := newAssumableRole(root, trustAllowingAWS(user.arn))
		if err != nil {
			return err
		}
		defer cleanupRole()

		older, olderIssued, err := assumeRoleSessionWithIssueTime(s, user, roleName)
		if err != nil {
			return err
		}
		cutoff := olderIssued.Add(time.Second)
		if err := putBucketPolicyDoc(s, bucket,
			bucketStatement{
				Effect: "Allow", Principal: map[string]any{"AWS": []string{roleArn, user.arn}},
				Action: []string{actS3GetObject, actS3PutObject}, Resource: objectsArn(bucket),
			},
			bucketStatement{
				Effect: "Deny", Principal: "*", Action: "s3:*", Resource: []string{bucketArn(bucket), objectsArn(bucket)},
				Condition: json.RawMessage(`{"DateLessThan":{"aws:TokenIssueTime":"` + cutoff.UTC().Format(time.RFC3339) + `"}}`),
			},
		); err != nil {
			return fmt.Errorf("PutBucketPolicy with aws:TokenIssueTime: %w", err)
		}
		waitUntilPast(cutoff)
		newer, newerIssued, err := assumeRoleSessionWithIssueTime(s, user, roleName)
		if err != nil {
			return fmt.Errorf("a session minted after the revocation: %w", err)
		}
		if err := requireIssuedSince("the newer session", newerIssued, cutoff); err != nil {
			return err
		}

		if err := requireS3Access(s, bucket, older, func(action, resource string) s3err.S3Error {
			return wantExplicitResourceDeny(older.arn, action, resource)
		}); err != nil {
			return fmt.Errorf("session issued before the cutoff: %w", err)
		}
		if err := requireS3Access(s, bucket, newer, nil); err != nil {
			return fmt.Errorf("session issued after the cutoff: %w", err)
		}
		if err := requireS3Access(s, bucket, user, nil); err != nil {
			return fmt.Errorf("long-term user: %w", err)
		}
		return nil
	})
}

// S3IAMSession_create_bucket_via_role_policy verifies s3:CreateBucket is
// grantable to a session by its role policy, and denied without it.
func S3IAMSession_create_bucket_via_role_policy(s *S3Conf) error {
	testName := "S3IAMSession_create_bucket_via_role_policy"
	return actionHandlerNoSetup(s, testName, func(_ *s3.Client, _ string) error {
		root := s.GetIAMClient()
		allowed, denied := getBucketName(), getBucketName()

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3CreateBucket, Resource: bucketArn(allowed),
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &allowed})
		cancel()
		if err != nil {
			return fmt.Errorf("expected CreateBucket to be allowed for the granted name: %w", err)
		}
		defer teardown(s, allowed)

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &denied})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3CreateBucket, bucketArn(denied)))
	})
}

// S3IAMSession_governance_bypass_via_role_policy verifies a session can be
// granted s3:BypassGovernanceRetention through its role, and that a session
// policy withholding it takes it away again.
func S3IAMSession_governance_bypass_via_role_policy(s *S3Conf) error {
	testName := "S3IAMSession_governance_bypass_via_role_policy"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		grantAll := map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: []string{actS3DeleteObject, actS3BypassGovernance},
				Resource: objectsArn(bucket),
			}),
		}

		// Role grants the bypass, session policy withholds it: denied.
		withheld, cleanupWithheld, err := newRoleSession(root, s, grantAll,
			policyDoc(accessStatement{Effect: "Allow", Action: actS3DeleteObject, Resource: objectsArn(bucket)}))
		if err != nil {
			return err
		}
		defer cleanupWithheld()

		if err := putGovernanceLockedObject(s, bucket, "locked-withheld"); err != nil {
			return err
		}
		if err := deleteObjectBypassingGovernance(withheld.client, bucket, "locked-withheld"); err == nil {
			return fmt.Errorf("expected the delete to be denied when the session policy withholds the bypass permission")
		}

		// Role grants it and no session policy narrows it: allowed.
		granted, cleanupGranted, err := newRoleSession(root, s, grantAll, "")
		if err != nil {
			return err
		}
		defer cleanupGranted()

		if err := putGovernanceLockedObject(s, bucket, "locked-granted"); err != nil {
			return err
		}
		if err := deleteObjectBypassingGovernance(granted.client, bucket, "locked-granted"); err != nil {
			return fmt.Errorf("expected the delete to be allowed by the role's bypass grant: %w", err)
		}
		return nil
	}, withLock())
}

// S3IAMSession_delete_objects_authorizes_each_key verifies the per-key
// authorization of a batch delete applies to a session's role policy too.
func S3IAMSession_delete_objects_authorizes_each_key(s *S3Conf) error {
	testName := "S3IAMSession_delete_objects_authorizes_each_key"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		for _, key := range []string{"allowed/one", "denied/two"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr(key)})
			cancel()
			if err != nil {
				return err
			}
		}

		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3DeleteObject, Resource: objectArn(bucket, "allowed/*"),
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		out, err := deleteObjectsWithBypass(session.client, bucket, "allowed/one", "denied/two")
		if err != nil {
			return fmt.Errorf("expected DeleteObjects to succeed with a per-object denial, not fail outright: %w", err)
		}
		if len(out.Errors) != 1 {
			return fmt.Errorf("expected exactly 1 per-object error, got %+v", out.Errors)
		}
		if err := checkDeleteObjectsErr(out.Errors[0], "denied/two", wantImplicitDeny(session.arn, actS3DeleteObject, objectArn(bucket, "denied/two"))); err != nil {
			return err
		}

		if _, err := deleteObjectsWithBypass(session.client, bucket, "allowed/one"); err != nil {
			return fmt.Errorf("expected the in-scope key to be deletable: %w", err)
		}
		return nil
	})
}

// S3IAMSession_condition_identity_keys verifies the identity-derived
// condition keys for a session. They do not all describe the same thing:
// aws:userid carries the role id and the session name, and so pins one
// session, while aws:PrincipalArn is the assumed *role's* ARN and therefore
// covers every session of it — a Condition on it can never single one out.
// A denial message names the session by its assumed-role ARN, which is a
// different thing from aws:PrincipalArn and deliberately so.
func S3IAMSession_condition_identity_keys(s *S3Conf) error {
	testName := "S3IAMSession_condition_identity_keys"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		cases := []struct {
			name        string
			condition   func(session *s3IAMPrincipal) []byte
			wantAllowed bool
		}{
			{
				name:        "principal arn is the assumed role's arn",
				condition:   func(p *s3IAMPrincipal) []byte { return cond("StringEquals", "aws:PrincipalArn", roleArnFor(p.name)) },
				wantAllowed: true,
			},
			{
				name:      "principal arn is not the assumed-role session arn",
				condition: func(p *s3IAMPrincipal) []byte { return cond("StringEquals", "aws:PrincipalArn", p.arn) },
			},
			{
				name:        "principal type is AssumedRole",
				condition:   func(p *s3IAMPrincipal) []byte { return cond("StringEquals", "aws:PrincipalType", "AssumedRole") },
				wantAllowed: true,
			},
			{
				name:        "userid ends with the session name",
				condition:   func(p *s3IAMPrincipal) []byte { return cond("StringLike", "aws:userid", "*:"+sessionNameFor(p)) },
				wantAllowed: true,
			},
			{
				name: "principal arn mismatch",
				condition: func(p *s3IAMPrincipal) []byte {
					return cond("StringEquals", "aws:PrincipalArn", "arn:aws:sts::000000000000:assumed-role/other/other")
				},
			},
			{
				name:      "aws:username is absent for a session",
				condition: func(p *s3IAMPrincipal) []byte { return cond("Null", "aws:username", "false") },
			},
		}

		for _, tc := range cases {
			if err := func() error {
				session, cleanup, err := newRoleSession(root, s, nil, "")
				if err != nil {
					return err
				}
				defer cleanup()

				if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
					RoleName:   aws.String(session.name),
					PolicyName: aws.String("p"),
					PolicyDocument: aws.String(policyDoc(accessStatement{
						Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket),
						Condition: tc.condition(session),
					})),
				}); err != nil {
					return err
				}

				ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
				_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
				cancel()
				if tc.wantAllowed {
					if err != nil {
						return fmt.Errorf("expected the request to be allowed: %w", err)
					}
					return nil
				}
				return checkApiErr(err, wantImplicitDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
			}(); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}
		return nil
	})
}

// S3IAMSession_get_caller_identity_matches_s3_principal verifies STS and the
// S3 data plane agree on who the session is: the ARN GetCallerIdentity
// reports is the one an S3 denial names.
func S3IAMSession_get_caller_identity_matches_s3_principal(s *S3Conf) error {
	testName := "S3IAMSession_get_caller_identity_matches_s3_principal"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		callerOut, err := getCallerIdentityWithSessionCreds(*s, session.conf.awsID, session.conf.awsSecret, session.sessionToken)
		if err != nil {
			return fmt.Errorf("GetCallerIdentity: %w", err)
		}
		if aws.ToString(callerOut.Arn) != session.arn {
			return fmt.Errorf("GetCallerIdentity reported Arn %q, want %q", aws.ToString(callerOut.Arn), session.arn)
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_GetRole_role_last_used_recorded exercises role last-used
// tracking end-to-end: a role is assumed, then used — a request
// authenticated with the session credentials the assume issued — and that
// use is what GetRole reports as RoleLastUsed.
//
// It makes no S3 request, but runs with this group rather than with the IAM
// API tests: those also run against a Vault-backed service, which records a
// role's use in the background, so the GetRole that follows the use could
// read the role before the record lands.
func S3IAMSession_GetRole_role_last_used_recorded(s *S3Conf) error {
	testName := "S3IAMSession_GetRole_role_last_used_recorded"
	return iamActionHandler(s, testName, func(client *iam.Client) error {
		user, cleanup, err := newS3IAMUser(client, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()
		roleName, roleArn, cleanupRole, err := newAssumableRole(client, trustAllowingAWS(user.arn))
		if err != nil {
			return err
		}
		defer cleanupRole()

		assumeOut, err := assumeRoleAs(user, &sts.AssumeRoleInput{RoleArn: aws.String(roleArn), RoleSessionName: aws.String("role-last-used")})
		if err != nil {
			return fmt.Errorf("AssumeRole: %w", err)
		}
		if assumeOut.Credentials == nil {
			return fmt.Errorf("expected Credentials in AssumeRole response")
		}

		// Assuming a role is not itself a use of it: the role stays
		// never-used until a request actually authenticates as the session.
		out, err := getIAMRole(client, roleName)
		if err != nil {
			return err
		}
		if out.Role == nil {
			return fmt.Errorf("expected GetRole to return a role")
		}
		if err := checkRoleNeverUsed(out.Role.RoleLastUsed); err != nil {
			return fmt.Errorf("after AssumeRole, before any use: %w", err)
		}

		before := time.Now().UTC().Add(-time.Second)
		if _, err := getCallerIdentityWithSessionCreds(*s,
			aws.ToString(assumeOut.Credentials.AccessKeyId),
			aws.ToString(assumeOut.Credentials.SecretAccessKey),
			aws.ToString(assumeOut.Credentials.SessionToken)); err != nil {
			return fmt.Errorf("GetCallerIdentity with assumed-role session credentials: %w", err)
		}

		out, err = getIAMRole(client, roleName)
		if err != nil {
			return err
		}
		if out.Role == nil || out.Role.RoleLastUsed == nil {
			return fmt.Errorf("expected GetRole to return a role with a RoleLastUsed element")
		}
		lastUsed := out.Role.RoleLastUsed
		if lastUsed.LastUsedDate == nil {
			return fmt.Errorf("expected a role last used date after a session-authenticated request")
		}
		if lastUsed.LastUsedDate.Before(before) {
			return fmt.Errorf("expected role last used date to be at or after %v, instead got %v", before, *lastUsed.LastUsedDate)
		}
		if aws.ToString(lastUsed.Region) != iamAuthRegion {
			return fmt.Errorf("expected role last used region to be %q, instead got %q", iamAuthRegion, aws.ToString(lastUsed.Region))
		}

		// ListRoles omits RoleLastUsed from every entry — the list/get
		// asymmetry other tests only ever see on never-used roles, where a
		// leaked element would be empty anyway.
		list, err := listIAMRoles(client, &iam.ListRolesInput{MaxItems: aws.Int32(1000)})
		if err != nil {
			return err
		}
		found := false
		for _, role := range list.Roles {
			if aws.ToString(role.RoleName) != roleName {
				continue
			}
			found = true
			if role.RoleLastUsed != nil {
				return fmt.Errorf("expected ListRoles RoleLastUsed to be nil for a used role, instead got %#v", role.RoleLastUsed)
			}
		}
		if !found {
			return fmt.Errorf("expected ListRoles to return the used role %q", roleName)
		}

		return nil
	})
}

// S3IAMSession_role_last_used_records_s3 is the same for an assumed-role
// session: the role's RoleLastUsed reports the S3 request its temporary
// credentials made, which — unlike an access key — is the only place that
// use is visible at all.
func S3IAMSession_role_last_used_records_s3(s *S3Conf) error {
	testName := "S3IAMSession_role_last_used_records_s3"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3ListBucket, Resource: []string{bucketArn(bucket)},
			}),
		}, "")
		if err != nil {
			return err
		}
		defer cleanup()

		// The role was just assumed, and assuming is not using: nothing is
		// recorded until a request authenticates as the session.
		before, err := getIAMRole(root, session.name)
		if err != nil {
			return err
		}
		if before.Role == nil {
			return fmt.Errorf("expected GetRole to return a role")
		}
		if err := checkRoleNeverUsed(before.Role.RoleLastUsed); err != nil {
			return fmt.Errorf("after AssumeRole, before any s3 request: %w", err)
		}

		start := time.Now().UTC().Add(-time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket})
		cancel()
		if err != nil {
			return fmt.Errorf("expected ListObjects to be allowed by the role policy: %w", err)
		}

		after, err := getIAMRole(root, session.name)
		if err != nil {
			return err
		}
		if after.Role == nil || after.Role.RoleLastUsed == nil {
			return fmt.Errorf("expected GetRole to return a role with a RoleLastUsed element")
		}
		lastUsed := after.Role.RoleLastUsed
		if lastUsed.LastUsedDate == nil {
			return fmt.Errorf("expected the s3 request to record a role last used date")
		}
		if lastUsed.LastUsedDate.Before(start) {
			return fmt.Errorf("expected role last used date to be at or after %v, instead got %v", start, *lastUsed.LastUsedDate)
		}
		if aws.ToString(lastUsed.Region) != s.awsRegion {
			return fmt.Errorf("expected role last used region to be %q, instead got %q", s.awsRegion, aws.ToString(lastUsed.Region))
		}

		return nil
	})
}

// S3IAMSession_bucket_policy_role_arn_covers_every_session verifies a
// Principal naming a role covers sessions of it that did not exist when the
// policy was written. That is the only way to express "any session of this
// role": no wildcard is allowed inside a principal ARN.
func S3IAMSession_bucket_policy_role_arn_covers_every_session(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_role_arn_covers_every_session"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: roleArnFor(session.name), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		// A session minted after the policy was written is covered by it
		// just as the first one is.
		later, err := anotherSessionOfRole(s, session)
		if err != nil {
			return err
		}

		for _, p := range []*s3IAMPrincipal{session, later} {
			ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
			_, err = p.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
			cancel()
			if err != nil {
				return fmt.Errorf("expected GetObject to be allowed for %v: %w", p.arn, err)
			}
		}
		return nil
	})
}

// S3IAMSession_bucket_policy_names_one_session verifies the other half:
// a Principal naming one assumed-role session covers that session and no
// other session of the same role.
func S3IAMSession_bucket_policy_names_one_session(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_names_one_session"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		named, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		other, err := anotherSessionOfRole(s, named)
		if err != nil {
			return err
		}

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: named.arn, Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = named.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed for the named session: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = other.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(other.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_bucket_policy_account_delegates verifies the account-level
// principal forms delegate rather than grant for a session too: naming the
// account allows nothing without a role policy, and denies everything under
// a Deny.
func S3IAMSession_bucket_policy_account_delegates(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_account_delegates"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Allow", Principal: accountArn(), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err := checkApiErr(err, wantImplicitDeny(session.arn, actS3GetObject, objectArn(bucket, "obj"))); err != nil {
			return fmt.Errorf("allow naming the account: %w", err)
		}

		// The role policy the account principal delegates to is what
		// actually grants. It has to be removed again before teardown:
		// DeleteRole refuses a role that still carries an inline policy.
		if _, err := putIAMRolePolicy(root, &iam.PutRolePolicyInput{
			RoleName:   aws.String(session.name),
			PolicyName: aws.String("p"),
			PolicyDocument: aws.String(policyDoc(accessStatement{
				Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket),
			})),
		}); err != nil {
			return err
		}
		defer deleteIAMRolePolicy(root, session.name, "p")

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected the role policy to grant what the account principal delegated: %w", err)
		}

		// A Deny naming the account is not a delegation.
		if err := putBucketPolicyDoc(s, bucket, bucketStatement{
			Effect: "Deny", Principal: accountArn(), Action: actS3GetObject, Resource: objectsArn(bucket),
		}); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		return checkApiErr(err, wantExplicitResourceDeny(session.arn, actS3GetObject, objectArn(bucket, "obj")))
	})
}

// S3IAMSession_bucket_policy_session_principal_forms covers what
// PutBucketPolicy makes of the session-shaped principal forms: an
// assumed-role ARN resolves as long as its role does, whatever session name
// it carries, and the forms that name no role do not resolve at all.
func S3IAMSession_bucket_policy_session_principal_forms(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_session_principal_forms"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()

		accepted := []struct {
			name      string
			principal string
		}{
			{"the live session's arn", session.arn},
			{"a session name never assumed", assumedRoleArnFor(session.name, "never-assumed")},
		}
		for _, tc := range accepted {
			if err := putBucketPolicyDoc(s, bucket, bucketStatement{
				Effect: "Allow", Principal: tc.principal, Action: actS3GetObject, Resource: objectsArn(bucket),
			}); err != nil {
				return fmt.Errorf("%s: expected the policy to be accepted: %w", tc.name, err)
			}
		}

		rejected := []struct {
			name      string
			principal string
		}{
			{"session access key id", session.conf.awsID},
			{"wildcard session name", assumedRoleArnFor(session.name, "*")},
			{"assumed-role arn of a non existing role", assumedRoleArnFor("no-such-role", "sess")},
			{"assumed-role arn with the iam service", "arn:aws:iam::" + testAccountID + ":assumed-role/" + session.name + "/sess"},
			{"role arn with the sts service", "arn:aws:sts::" + testAccountID + ":role/" + session.name},
		}
		for _, tc := range rejected {
			err := putBucketPolicyDoc(s, bucket, bucketStatement{
				Effect: "Allow", Principal: tc.principal, Action: actS3GetObject, Resource: objectsArn(bucket),
			})
			if err := checkApiErr(err, wantInvalidPrincipal()); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}
		return nil
	})
}

// S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live exercises
// AssumeRoleWithWebIdentity against a REAL external OIDC identity provider —
// GitHub Actions' own OIDC issuer — end-to-end: discovery-document fetch,
// JWKS fetch, real RS256 signature verification, claims mapping, and
// session credential issuance. It's the only web-identity test that does
// this; every other one in this package uses a fake token that never
// reaches real signature verification.
func S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live(s *S3Conf) error {
	testName := "S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live"

	reqURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	reqToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqToken == "" {
		skipF("%v: ACTIONS_ID_TOKEN_REQUEST_URL/ACTIONS_ID_TOKEN_REQUEST_TOKEN not set "+
			"(expected outside a GitHub Actions job with id-token: write permission)", testName)
		return nil
	}

	return iamActionHandler(s, testName, func(client *iam.Client) error {
		repo := os.Getenv("GITHUB_REPOSITORY")
		if repo == "" {
			return fmt.Errorf("GITHUB_REPOSITORY is not set, but ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN are - unexpected environment")
		}

		roleName, roleArn, cleanup, err := createGitHubOIDCTrust(client, repo)
		if err != nil {
			return err
		}
		defer cleanup()

		token, err := fetchGitHubIDToken(reqURL, reqToken, githubOIDCTestAudience)
		if err != nil {
			return err
		}

		const sessionName = "github-oidc-live"
		assumeOut, err := assumeRoleWithWebIdentity(s, roleArn, sessionName, token, 0)
		if err != nil {
			// checkIAMApiErr-style wrapping isn't used here since a live
			// AssumeRoleWithWebIdentity SDK error carries no token material
			// of its own to guard against - it's the request we build
			// (never printed) and GitHub's response (never printed either,
			// see fetchGitHubIDToken) that could leak the token.
			return fmt.Errorf("AssumeRoleWithWebIdentity: %w", err)
		}
		if assumeOut.Credentials == nil {
			return fmt.Errorf("expected Credentials in AssumeRoleWithWebIdentity response")
		}
		accessKeyID := aws.ToString(assumeOut.Credentials.AccessKeyId)
		secretAccessKey := aws.ToString(assumeOut.Credentials.SecretAccessKey)
		sessionToken := aws.ToString(assumeOut.Credentials.SessionToken)
		if accessKeyID == "" || secretAccessKey == "" || sessionToken == "" {
			return fmt.Errorf("expected a full AccessKeyId/SecretAccessKey/SessionToken triple in AssumeRoleWithWebIdentity response")
		}

		wantArn := fmt.Sprintf("arn:aws:sts::000000000000:assumed-role/%s/%s", roleName, sessionName)
		if aws.ToString(assumeOut.AssumedRoleUser.Arn) != wantArn {
			return fmt.Errorf("expected AssumedRoleUser.Arn %q, instead got %q", wantArn, aws.ToString(assumeOut.AssumedRoleUser.Arn))
		}

		// A follow-up call authenticated with the session credentials
		// AssumeRoleWithWebIdentity just issued proves the whole chain -
		// discovery, JWKS, signature verification, claims mapping, and
		// session creds - actually works, not just that a 200 came back.
		callerOut, err := getCallerIdentityWithSessionCreds(*s, accessKeyID, secretAccessKey, sessionToken)
		if err != nil {
			return fmt.Errorf("GetCallerIdentity with assumed-role session credentials: %w", err)
		}
		if aws.ToString(callerOut.Arn) != wantArn {
			return fmt.Errorf("GetCallerIdentity: expected Arn %q, instead got %q", wantArn, aws.ToString(callerOut.Arn))
		}
		return nil
	})
}

// S3IAMSession_web_identity_session_on_s3 verifies a session minted by
// AssumeRoleWithWebIdentity is, on the S3 data plane, a session like any
// other: its role's policy grants, its session policy narrows, and S3 names
// it by the same ARN STS does.
//
// Every other session test mints its session with AssumeRole, which needs no
// identity provider. This one and the test above are what is left that needs
// a genuine ID token, so they run only inside the workflow that can mint one
// and skip themselves everywhere else.
func S3IAMSession_web_identity_session_on_s3(s *S3Conf) error {
	testName := "S3IAMSession_web_identity_session_on_s3"
	return s3IAMSessionActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return err
		}

		session, cleanup, err := newGitHubSession(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: "s3:*",
				Resource: []string{bucketArn(bucket), objectsArn(bucket)},
			}),
		}, policyDoc(accessStatement{
			Effect: "Allow", Action: actS3GetObject, Resource: objectsArn(bucket),
		}))
		if err != nil {
			return err
		}
		defer cleanup()
		// DeleteRole refuses a role that still carries an inline policy.
		defer deleteIAMRolePolicy(root, session.name, "p")

		callerOut, err := getCallerIdentityWithSessionCreds(*s, session.conf.awsID, session.conf.awsSecret, session.sessionToken)
		if err != nil {
			return fmt.Errorf("GetCallerIdentity: %w", err)
		}
		if aws.ToString(callerOut.Arn) != session.arn {
			return fmt.Errorf("GetCallerIdentity reported Arn %q, want %q", aws.ToString(callerOut.Arn), session.arn)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: getPtr("obj")})
		cancel()
		if err != nil {
			return fmt.Errorf("expected GetObject to be allowed by both the role and the session policy: %w", err)
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = session.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: getPtr("other")})
		cancel()
		return checkApiErr(err, wantImplicitDeny(session.arn, actS3PutObject, objectArn(bucket, "other")))
	})
}

// S3IAMSession_bucket_policy_not_principal verifies which sessions a Deny
// with a NotPrincipal leaves alone: only one whose own ARN and whose role's
// ARN are both named. A role ARN alone exempts none of the role's sessions,
// though as a Principal it names them all.
func S3IAMSession_bucket_policy_not_principal(s *S3Conf) error {
	testName := "S3IAMSession_bucket_policy_not_principal"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		if err := putObjectAsRoot(s, bucket, "obj"); err != nil {
			return err
		}

		session, cleanup, err := newRoleSession(root, s, nil, "")
		if err != nil {
			return err
		}
		defer cleanup()
		other, err := anotherSessionOfRole(s, session)
		if err != nil {
			return err
		}

		var scenarios []policyScenario
		for _, tc := range []struct {
			name         string
			notPrincipal []string
			want         accessResult
			wantOther    accessResult
		}{
			{"role", []string{roleArnFor(session.name)}, accessDeniedByPolicy, accessDeniedByPolicy},
			{"role and account", []string{roleArnFor(session.name), accountArn()}, accessDeniedByPolicy, accessDeniedByPolicy},
			{"session", []string{session.arn}, accessDeniedByPolicy, accessDeniedByPolicy},
			{"session and account", []string{session.arn, accountArn()}, accessDeniedByPolicy, accessDeniedByPolicy},
			{"session and role", []string{session.arn, roleArnFor(session.name)}, accessAllowed, accessDeniedByPolicy},
			{"everyone", []string{"*"}, accessAllowed, accessAllowed},
		} {
			scenarios = append(scenarios, policyScenario{
				name: tc.name,
				statements: []bucketStatement{grantEverything(bucket), {
					Effect: "Deny", NotPrincipal: map[string]any{"AWS": tc.notPrincipal},
					Action: actS3GetObject, Resource: objectsArn(bucket),
				}},
				probes: []accessProbe{
					{session.asCaller(), actS3GetObject, "obj", tc.want},
					{other.asCaller(), actS3GetObject, "obj", tc.wantOther},
				},
			})
		}
		return runPolicyScenarios(s, bucket, scenarios)
	})
}
