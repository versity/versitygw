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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/s3err"
)

func PutBucketPolicy_non_existing_bucket(s *S3Conf) error {
	testName := "PutBucketPolicy_non_existing_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		doc := genPolicyDoc("Allow", `"*"`, `"s3:*"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket))
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: getPtr("non-existing-bucket"),
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_invalid_json(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_json"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, doc := range []string{
			"{true}",
			"{asdfsdaf",
			`{"Principal": "*" `,
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err := checkApiErr(err, getMalformedPolicyError("This policy contains invalid Json")); err != nil {
				return err
			}
		}

		for _, doc := range []string{
			"false",
			"invalid_json",
			"bucketPolicy",
			`"Statement": []}`,
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err := checkApiErr(err, getMalformedPolicyError("Policies must be valid JSON and the first byte must be '{'")); err != nil {
				return err
			}
		}

		return nil
	})
}

func PutBucketPolicy_statement_not_provided(s *S3Conf) error {
	testName := "PutBucketPolicy_statement_not_provided"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := `{}`

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()
		if err := checkApiErr(err, getMalformedPolicyError("Missing required field Statement")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_empty_statement(s *S3Conf) error {
	testName := "PutBucketPolicy_empty_statement"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := `{"Statement": []}`

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()
		if err := checkApiErr(err, getMalformedPolicyError("Could not parse the policy: Statement is empty!")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_invalid_effect(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_effect"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("invalid_effect", `"*"`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid effect: invalid_effect")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_invalid_action(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_action"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		err := createUsers(s, []user{testuser})
		if err != nil {
			return err
		}

		for _, action := range []string{
			// empty actions
			`""`, "[]",
			// completely invalid action
			`"invalid_action"`, `["invalid_action"]`,
			// only prefix
			`"s3"`, `"s3:"`,
			// malformed prefix
			`"s4:GetObject"`, `"ss3:ListBucket"`, `"s3x:PutBucketAcl"`, `":GetObject"`, `"s3GetObject"`,
			// bad separator
			`"s3::GetObject"`, `"s3:Put-Object"`, `"s3:GetObject:"`, `"s3:Put(Object)"`,
			// wildcard abuse
			`"s3:*Obj??ect*"`, `"s3:????"`, `"s3:*:"`, `"*GetObject"`, `"???PutObject"`, `"s3:Abort?"`, `"s3:??Abort*"`,
		} {
			doc := genPolicyDoc("Allow", fmt.Sprintf(`"%s"`, testuser.access), action, fmt.Sprintf(`"arn:aws:s3:::%s"`, bucket))

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()

			if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid action")); err != nil {
				return err
			}
		}

		return nil
	})
}

func PutBucketPolicy_empty_principals_string(s *S3Conf) error {
	testName := "PutBucketPolicy_empty_principals_string"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `""`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_empty_principals_array(s *S3Conf) error {
	testName := "PutBucketPolicy_empty_principals_array"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `[]`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_principals_aws_struct_empty_string(s *S3Conf) error {
	testName := "PutBucketPolicy_principals_aws_struct_empty_string"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `{"AWS": ""}`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_principals_aws_struct_empty_string_slice(s *S3Conf) error {
	testName := "PutBucketPolicy_principals_aws_struct_empty_string_slice"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `{"AWS": []}`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_principals_incorrect_wildcard_usage(s *S3Conf) error {
	testName := "PutBucketPolicy_principals_incorrect_wildcard_usage"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `["*", "grt1"]`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_non_existing_principals(s *S3Conf) error {
	testName := "PutBucketPolicy_non_existing_principals"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `["a_rarely_existing_user_account_1", "a_rarely_existing_user_account_2"]`, `"s3:*"`, `"arn:aws:s3:::*"`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Invalid principal in policy")); err != nil {
			return err
		}

		return nil
	})
}

func PutBucketPolicy_empty_resources_string(s *S3Conf) error {
	testName := "PutBucketPolicy_empty_resources_string"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, `""`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid resource")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_empty_resources_array(s *S3Conf) error {
	testName := "PutBucketPolicy_empty_resources_array"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, `[]`)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid resource")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_invalid_resource_prefix(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_resource_prefix"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		resource := fmt.Sprintf(`"arn:aws:iam:::%v"`, bucket)
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, resource)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid resource")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_invalid_resource_with_starting_slash(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_resource_with_starting_slash"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		resource := fmt.Sprintf(`"arn:aws:s3:::/%v"`, bucket)
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, resource)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid resource")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_duplicate_resource(s *S3Conf) error {
	testName := "PutBucketPolicy_duplicate_resource"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		resource := fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket)
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, fmt.Sprintf("[%v, %v]", resource, resource))

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()
		if err != nil {
			return err
		}

		return nil
	})
}

func PutBucketPolicy_incorrect_bucket_name(s *S3Conf) error {
	testName := "PutBucketPolicy_incorrect_bucket_name"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		resource := fmt.Sprintf(`"arn:aws:s3:::prefix-%v"`, bucket)
		doc := genPolicyDoc("Allow", `["*"]`, `"s3:*"`, resource)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()

		if err := checkApiErr(err, getMalformedPolicyError("Policy has invalid resource")); err != nil {
			return err
		}
		return nil
	})
}

func PutBucketPolicy_action_resource_mismatch(s *S3Conf) error {
	testName := "PutBucketPolicy_action_resource_mismatch"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		bucketResource := fmt.Sprintf(`"arn:aws:s3:::%s"`, bucket)
		objectResource := fmt.Sprintf(`"arn:aws:s3:::%v/*"`, bucket)

		for _, test := range []struct {
			resource string
			action   string
		}{
			// bucket resources
			{bucketResource, `"s3:GetObject"`},
			{bucketResource, `"s3:PutObjectTagging"`},
			{bucketResource, `"s3:GetObjec?"`},
			{bucketResource, `"s3:Abort*"`},
			{bucketResource, `"s3:*Multipart*"`},
			{bucketResource, `"s3:???Object"`},
			// object resources
			{objectResource, `"s3:ListBucket"`},
			{objectResource, `"s3:GetBucketTagging"`},
			{objectResource, `"s3:???BucketVersioning"`},
			{objectResource, `"s3:*Bucket*"`},
			{objectResource, `"s3:GetBucket*"`},
		} {
			doc := genPolicyDoc("Allow", `["*"]`, test.action, test.resource)
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err := checkApiErr(err, getMalformedPolicyError("Action does not apply to any resource(s) in statement")); err != nil {
				return err
			}
		}

		return nil
	})
}

func PutBucketPolicy_explicit_deny(s *S3Conf) error {
	testName := "PutBucketPolicy_explicit_deny"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser1, testuser2 := getUser("user"), getUser("user")
		err := createUsers(s, []user{testuser1, testuser2})
		if err != nil {
			return err
		}

		resource := fmt.Sprintf("arn:aws:s3:::%v", bucket)
		resourceWildCard := fmt.Sprintf("%v/*", resource)
		resourcePrefix := fmt.Sprintf("%v/someprefix/*", resource)

		policy := fmt.Sprintf(`{
				"Statement": [
					{
						"Action": [
							"s3:*"
						],
						"Effect": "Allow",
						"Principal": [
							"%s"
						],
						"Resource": [
							"%v",
							"%v"
						]
					},
					{
						"Action": [
							"s3:*"
						],
						"Effect": "Allow",
						"Principal": [
							"%s"
						],
						"Resource": [
							"%v",
							"%v"
						]
					},
					{
						"Action": [
							"s3:*"
						],
						"Effect": "Deny",
						"Principal": [
							"%s"
						],
						"Resource": "%v"
					}
				]
			}`, testuser1.access, resourcePrefix, resource, testuser2.access, resourceWildCard, resource, testuser2.access, resourcePrefix)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &policy,
		})
		cancel()
		if err != nil {
			return err
		}

		userClient := s.getUserClient(testuser2)

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = userClient.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket,
			Key:    getPtr("someprefix/hello"),
		})
		cancel()
		if err := checkApiErr(err, s3err.GetExplicitDenyAccessErr(
			testuser2.access, "s3:PutObject", fmt.Sprintf("%v/someprefix/hello", resource), "a resource-based policy",
		)); err != nil {
			return err
		}

		return nil
	})
}

func PutBucketPolicy_multi_wildcard_resource(s *S3Conf) error {
	testName := "PutBucketPolicy_multi_wildcard_resource"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}

		resource := fmt.Sprintf(`["arn:aws:s3:::%v/*/*", "arn:aws:s3:::%v"]`, bucket, bucket)
		principal := fmt.Sprintf("\"%v\"", testuser.access)
		doc := genPolicyDoc("Allow", principal, `"s3:*"`, resource)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()
		if err != nil {
			return err
		}

		userClient := s.getUserClient(testuser)
		_, err = putObjects(userClient, []string{"foo"}, bucket)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return err
		}

		_, err = putObjects(userClient, []string{"bar/quxx", "foo/bar/baz", "foo/bar/xyz/quxx"}, bucket)
		if err != nil {
			return err
		}

		return nil
	})
}

func PutBucketPolicy_any_char_match(s *S3Conf) error {
	testName := "PutBucketPolicy_any_char_match"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}

		resource := fmt.Sprintf(`["arn:aws:s3:::%v/m?-obj/*"]`, bucket)
		principal := fmt.Sprintf("\"%v\"", testuser.access)
		doc := genPolicyDoc("Allow", principal, `"s3:*"`, resource)

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
			Bucket: &bucket,
			Policy: &doc,
		})
		cancel()
		if err != nil {
			return err
		}

		userClient := s.getUserClient(testuser)
		_, err = putObjects(userClient, []string{"myy-obj/hello", "rand/foo", "my-objj/bar"}, bucket)
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrAccessDenied)); err != nil {
			return err
		}

		_, err = putObjects(userClient, []string{"my-obj/hello", "mk-obj/foo", "m--obj/bar"}, bucket)
		if err != nil {
			return err
		}

		return nil
	})
}

func PutBucketPolicy_version(s *S3Conf) error {
	testName := "PutBucketPolicy_version"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		invalidVersionErr := getMalformedPolicyError("The policy must contain a valid version string")
		for i, test := range []struct {
			version string
			err     error
		}{
			{"2008-10-17", nil},
			{"2012-10-17", nil},
			{"", invalidVersionErr},
			{"invalid", invalidVersionErr},
			{"2000-10-17", invalidVersionErr},
			{"2012-10-16", invalidVersionErr},
		} {
			policy := fmt.Sprintf(
				`{
				"Version": "%s",
				"Statement": [
					{
						"Effect":  "Deny",
						"Principal": "%s",
						"Action":  "s3:GetObject",
						"Resource":  "arn:aws:s3:::%s/obj"
					}
				]
			}
			`, test.version, s.awsID, bucket)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &policy,
			})
			cancel()
			if test.err == nil && err != nil {
				return fmt.Errorf("test %v failed: expected no error but got %v", i+1, err)
			}
			if test.err != nil {
				apiErr, ok := test.err.(s3err.APIError)
				if !ok {
					return fmt.Errorf("test %v failed: expected s3err.APIError", i+1)
				}

				if err := checkApiErr(err, apiErr); err != nil {
					return fmt.Errorf("test %v failed: %v", i+1, err)
				}
			}
		}

		return nil
	})
}

func PutBucketPolicy_success(s *S3Conf) error {
	testName := "PutBucketPolicy_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser1, testuser2 := getUser("user"), getUser("user")
		err := createUsers(s, []user{testuser1, testuser2})
		if err != nil {
			return err
		}

		bucketResource := fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket)
		objectResource := fmt.Sprintf(`"arn:aws:s3:::%v/*"`, bucket)

		for _, doc := range []string{
			genPolicyDoc("Allow", fmt.Sprintf(`["%s", "%s"]`, testuser1.access, testuser2.access), `["s3:DeleteBucket", "s3:GetBucketAcl"]`, bucketResource),
			genPolicyDoc("Allow", fmt.Sprintf(`{"AWS": ["%s", "%s"]}`, testuser1.access, testuser2.access), `["s3:DeleteBucket", "s3:GetBucketAcl"]`, bucketResource),
			genPolicyDoc("Deny", `"*"`, `"s3:DeleteBucket"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket)),
			genPolicyDoc("Deny", `{"AWS": "*"}`, `"s3:DeleteBucket"`, fmt.Sprintf(`"arn:aws:s3:::%v"`, bucket)),
			genPolicyDoc("Allow", fmt.Sprintf(`"%s"`, testuser1.access), `["s3:PutBucketVersioning", "s3:ListMultipartUploadParts", "s3:ListBucket"]`, fmt.Sprintf(`[%v, %v]`, bucketResource, objectResource)),
			genPolicyDoc("Allow", `"*"`, `"s3:*"`, fmt.Sprintf(`[%v, %v]`, bucketResource, objectResource)),
			genPolicyDoc("Allow", `"*"`, `"s3:Get*"`, objectResource),
			genPolicyDoc("Deny", `"*"`, `"s3:Create*"`, fmt.Sprintf(`[%v, %v]`, bucketResource, objectResource)),
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err = s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err != nil {
				return err
			}
		}

		return nil
	})
}

func PutBucketPolicy_status(s *S3Conf) error {
	testname := "PutBucketPolicy_status"
	return actionHandler(s, testname, func(s3client *s3.Client, bucket string) error {
		doc := genPolicyDoc("Allow", `"*"`, `"s3:GetObject"`, fmt.Sprintf(`"arn:aws:s3:::%s/*"`, bucket))
		req, err := createSignedReq(http.MethodPut, s.endpoint, bucket+"?policy", s.awsID, s.awsSecret, "s3", s.awsRegion, "", []byte(doc), time.Now(), nil)
		if err != nil {
			return err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}

		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("expected the response status code to be %v, instead got %v", http.StatusNoContent, resp.StatusCode)
		}

		return nil
	})
}

func PutBucketPolicy_condition_invalid_operator(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_invalid_operator"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, tc := range []struct {
			condition string
			// operatorName is the exact, as-written operator name AWS's
			// "Invalid Condition type : <Name>" message echoes back.
			operatorName string
		}{
			// completely unrecognized operator
			{`{"NotARealOperator":{"aws:SourceIp":"1.2.3.4/32"}}`, "NotARealOperator"},
			// operator names are case-sensitive - lowercase is unrecognized
			{`{"stringequals":{"aws:UserAgent":"foo"}}`, "stringequals"},
			// IfExists suffix on an operator that doesn't take one
			{`{"NullIfExists":{"aws:UserAgent":"true"}}`, "NullIfExists"},
			// unrecognized ForAllValues/ForAnyValue qualifier prefix
			{`{"ForSomeValues:StringEquals":{"aws:UserAgent":"foo"}}`, "ForSomeValues:StringEquals"},
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",
				"Resource":"arn:aws:s3:::%s/*","Condition":%s}]}`, bucket, tc.condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()

			if err := checkApiErr(err, getMalformedPolicyError(fmt.Sprintf("Invalid Condition type : %s", tc.operatorName))); err != nil {
				return err
			}
		}
		return nil
	})
}

func PutBucketPolicy_condition_invalid_key(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_invalid_key"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, condition := range []string{
			// unrecognized key under a String operator
			`{"StringEquals":{"s3:FakeKeyDoesNotExist":"foo"}}`,
			// unrecognized key under a Numeric operator
			`{"NumericEquals":{"s3:NotARealKey":"5"}}`,
			// unrecognized key under IpAddress
			`{"IpAddress":{"aws:NotARealIpKey":"10.0.0.0/8"}}`,
			// a plausible-looking but non-existent aws: global key
			`{"StringEquals":{"aws:NotARealGlobalKey":"foo"}}`,
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",
				"Resource":"arn:aws:s3:::%s/*","Condition":%s}]}`, bucket, condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()

			if err := checkApiErr(err, getMalformedPolicyError("Policy has an invalid condition key")); err != nil {
				return err
			}
		}
		return nil
	})
}

func PutBucketPolicy_condition_action_mismatch(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_action_mismatch"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, tc := range []struct {
			action    string
			condition string
		}{
			// s3:prefix only applies to s3:ListBucket/s3:ListBucketVersions,
			// not s3:GetObject.
			{`"s3:GetObject"`, `{"StringEquals":{"s3:prefix":"foo"}}`},
			// ... and notably not s3:ListBucketMultipartUploads either,
			// despite also being a List-shaped action.
			{`"s3:ListBucketMultipartUploads"`, `{"StringEquals":{"s3:prefix":"foo"}}`},
			// s3:x-amz-acl only applies to s3:PutObject/PutBucketAcl/PutObjectAcl.
			{`"s3:GetObject"`, `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`},
			// s3:VersionId only applies to the *Version* action family.
			{`"s3:GetObject"`, `{"StringEquals":{"s3:VersionId":"abc123"}}`},
			// an explicit multi-action list requires every action to
			// support the key, even though s3:PutObject alone would.
			{`["s3:GetObject","s3:PutObject"]`, `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`},
			// s3:if-match applies to the conditional-write actions only,
			// so a read action is rejected...
			{`"s3:GetObject"`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			// ... and so is a versioned delete, which names the version to
			// remove rather than taking an If-Match.
			{`"s3:DeleteObjectVersion"`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			// ... as is a bucket-level write, which reads no If-Match at
			// all.
			{`"s3:PutBucketVersioning"`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			// s3:if-none-match is narrower still: only s3:PutObject can
			// require that the object not already exist.
			{`"s3:DeleteObject"`, `{"Null":{"s3:if-none-match":"false"}}`},
			{`["s3:PutObject","s3:DeleteObject"]`, `{"Null":{"s3:if-none-match":"false"}}`},
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":%s,
				"Resource":"arn:aws:s3:::%s/*","Condition":%s}]}`, tc.action, bucket, tc.condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()

			if err := checkApiErr(err, getMalformedPolicyError("Conditions do not apply to combination of actions and resources in statement")); err != nil {
				return err
			}
		}
		return nil
	})
}

func PutBucketPolicy_condition_conditional_write_keys(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_conditional_write_keys"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, tc := range []struct {
			action    string
			condition string
		}{
			{`"s3:PutObject"`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			{`"s3:PutObject"`, `{"Null":{"s3:if-none-match":"false"}}`},
			// s3:if-match also covers S3's conditional delete.
			{`"s3:DeleteObject"`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			{`["s3:PutObject","s3:DeleteObject"]`, `{"StringEquals":{"s3:if-match":"abc123"}}`},
			// a wildcard action is exempt from the applicability check
			{`"s3:*"`, `{"Null":{"s3:if-none-match":"true"}}`},
			// key names are case-insensitive
			{`"s3:PutObject"`, `{"StringEquals":{"S3:IF-MATCH":"abc123"}}`},
			{`"s3:PutObject"`, `{"Null":{"s3:If-None-Match":"false"}}`},
			// both keys in one statement
			{`"s3:PutObject"`, `{"Null":{"s3:if-match":"true","s3:if-none-match":"false"}}`},
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":%s,
				"Resource":"arn:aws:s3:::%s/*","Condition":%s}]}`, tc.action, bucket, tc.condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("action %s with condition %s: %w", tc.action, tc.condition, err)
			}
		}
		return nil
	})
}

func PutBucketPolicy_condition_signature_keys(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_signature_keys"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, tc := range []struct {
			action    string
			condition string
		}{
			// like the aws:* keys, they apply to bucket and object actions alike
			{`["s3:GetObject","s3:PutObject","s3:ListBucket","s3:GetBucketTagging"]`, `{"StringNotEquals":{"s3:authType":"REST-HEADER"}}`},
			{`["s3:GetObject","s3:PutObject","s3:ListBucket","s3:GetBucketTagging"]`, `{"NumericGreaterThan":{"s3:signatureAge":"600000"}}`},
			// key names are case-insensitive
			{`"s3:GetObject"`, `{"StringEquals":{"S3:AUTHTYPE":"POST"}}`},
			{`"s3:GetObject"`, `{"NumericGreaterThan":{"s3:SignatureAge":"600000"}}`},
			// values are only interpreted when evaluated
			{`"s3:GetObject"`, `{"StringEquals":{"s3:authType":"not-an-auth-type"}}`},
			{`"s3:GetObject"`, `{"NumericGreaterThan":{"s3:signatureAge":"not-a-number"}}`},
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Deny","Principal":"*","Action":%s,
				"Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"],"Condition":%s}]}`, tc.action, bucket, bucket, tc.condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("action %s with condition %s: %w", tc.action, tc.condition, err)
			}
		}
		return nil
	})
}

func PutBucketPolicy_condition_invalid_ip(s *S3Conf) error {
	testName := "PutBucketPolicy_condition_invalid_ip"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		for _, condition := range []string{
			// not an IP address at all
			`{"IpAddress":{"aws:SourceIp":"not-an-ip"}}`,
			// malformed CIDR notation (octet out of range, bad prefix length)
			`{"IpAddress":{"aws:SourceIp":"300.1.1.1/40"}}`,
			// the same bad value under NotIpAddress
			`{"NotIpAddress":{"aws:SourceIp":"not-an-ip"}}`,
			// the IP-format check fires regardless of which operator wraps
			// the key - even Null, which has nothing to do with IP syntax.
			`{"Null":{"aws:SourceIp":"true"}}`,
		} {
			doc := fmt.Sprintf(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",
				"Resource":"arn:aws:s3:::%s/*","Condition":%s}]}`, bucket, condition)

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &doc,
			})
			cancel()

			if err := checkApiErr(err, getMalformedPolicyError("Invalid IP address in Conditions")); err != nil {
				return err
			}
		}
		return nil
	})
}

// S3 sizes a policy by its normalized JSON, which leaves out the whitespace
// between its tokens, and takes up to 20480 bytes of it.
func PutBucketPolicy_normalized_size_limit(s *S3Conf) error {
	testName := "PutBucketPolicy_normalized_size_limit"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		// policyOfSize returns a compact policy of exactly size bytes
		policyOfSize := func(size int, action string) string {
			head := `{"Statement":[{"Sid":"`
			tail := fmt.Sprintf(`","Effect":"Allow","Principal":"*","Action":"%v","Resource":"arn:aws:s3:::%v/*"}]}`, action, bucket)
			return head + strings.Repeat("a", size-len(head)-len(tail)) + tail
		}
		// Not every backend can store a policy this large, so the documents
		// within the limit name an unknown action: refused for it, they show
		// that the size check passed them without being stored.
		atLimit := policyOfSize(20480, "s3:NotAnAction")
		invalidAction := getMalformedPolicyError("Policy has invalid action")

		for _, test := range []struct {
			doc string
			err s3err.S3Error
		}{
			{doc: atLimit, err: invalidAction},
			{doc: "{" + strings.Repeat(" \n\t", 10000) + atLimit[1:], err: invalidAction},
			{doc: atLimit + strings.Repeat(" ", 30000), err: invalidAction},
			{
				doc: policyOfSize(20481, "s3:GetObject"),
				err: getMalformedPolicyError("Normalized policy document exceeds the maximum allowed size of 20480 bytes"),
			},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
				Bucket: &bucket,
				Policy: &test.doc,
			})
			cancel()
			if err := checkApiErr(err, test.err); err != nil {
				return fmt.Errorf("a %v byte policy: %w", len(test.doc), err)
			}
		}

		return nil
	})
}

// S3 sizes a policy by its normalized JSON, but refuses a body past 204800
// bytes as a too large policy whatever its layout.
func PutBucketPolicy_body_size_limit(s *S3Conf) error {
	testName := "PutBucketPolicy_body_size_limit"
	return actionHandler(s, testName, func(_ *s3.Client, bucket string) error {
		return checkRequestBodyLimit(s, bucket, requestBodyLimit{
			method: http.MethodPut,
			query:  "policy",
			limit:  204800,
			err:    getMalformedPolicyError("Normalized policy document exceeds the maximum allowed size of 20480 bytes"),
		})
	})
}

// PutBucketPolicy_missing_required_element covers a statement lacking one of
// Effect, Principal, Action and Resource in either of its forms.
func PutBucketPolicy_missing_required_element(s *S3Conf) error {
	testName := "PutBucketPolicy_missing_required_element"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		return checkInvalidPolicies(s, bucket, []invalidPolicyCase{
			{"empty statement", bucketStatement{}, "Missing required field Effect"},
			{
				"no Effect",
				bucketStatement{Principal: "*", Action: "s3:GetObject", Resource: objectsArn(bucket)},
				"Missing required field Effect",
			},
			{
				"no Principal",
				bucketStatement{Effect: "Deny", Action: "s3:GetObject", Resource: objectsArn(bucket)},
				"Missing required field Principal",
			},
			{
				"no Principal next to NotAction and NotResource",
				bucketStatement{Effect: "Allow", NotAction: "s3:GetObject", NotResource: objectArn(bucket, "private/*")},
				"Missing required field Principal",
			},
			{
				"no Action",
				bucketStatement{Effect: "Deny", Principal: "*", Resource: objectsArn(bucket)},
				"Missing required field Action",
			},
			{
				"no Resource",
				bucketStatement{Effect: "Deny", Principal: "*", Action: "s3:GetObject"},
				"Statement is missing required element",
			},
			{
				"neither Principal nor Action",
				bucketStatement{Effect: "Deny", Resource: objectsArn(bucket)},
				"Missing required field Principal",
			},
		})
	})
}

// PutBucketPolicy_unknown_element covers a statement or a document with an
// element S3 doesn't know. Storing it would leave a restriction the author
// wrote, such as a misspelled Condition, silently unenforced.
func PutBucketPolicy_unknown_element(s *S3Conf) error {
	testName := "PutBucketPolicy_unknown_element"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		statement := `"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"` + objectsArn(bucket) + `"`
		for _, tc := range []struct {
			statement string
			unknown   string
		}{
			{statement + `,"Foo":"bar"`, "Foo"},
			{statement + `,"Conditions":{"StringEquals":{"aws:UserAgent":"x"}}`, "Conditions"},
			{statement + `,"NotEffect":"Allow"`, "NotEffect"},
			// element names are case-sensitive
			{`"Effect":"Deny","notprincipal":"*","Action":"s3:GetObject","Resource":"` + objectsArn(bucket) + `"`, "notprincipal"},
			{`"Effect":"Deny","Principal":"*","notAction":"s3:GetObject","Resource":"` + objectsArn(bucket) + `"`, "notAction"},
			// it is reported before a missing element
			{`"Effect":"Deny","Principal":"*","Resource":"` + objectsArn(bucket) + `","Foo":"bar"`, "Foo"},
		} {
			err := putBucketPolicy(s3client, bucket, `{"Statement":[{`+tc.statement+`}]}`)
			if err := checkApiErr(err, getMalformedPolicyError("Unknown field "+tc.unknown)); err != nil {
				return fmt.Errorf("%s: %w", tc.unknown, err)
			}
		}

		for _, tc := range []struct {
			document string
			unknown  string
		}{
			{`{"Version":"2012-10-17","Foo":"bar","Statement":[{` + statement + `}]}`, "Foo"},
			{`{"version":"2012-10-17","Statement":[{` + statement + `}]}`, "version"},
			{`{"statement":[{` + statement + `}]}`, "statement"},
			// not a second instance of Statement, on either side of it
			{`{"Statement":[{` + statement + `}],"statement":[{` + statement + `}]}`, "statement"},
			{`{"STATEMENT":[{` + statement + `}],"Statement":[{` + statement + `}]}`, "STATEMENT"},
			// it is reported before anything wrong in a statement
			{`{"Statement":[{` + statement + `,"Bar":"baz"}],"Foo":"bar"}`, "Foo"},
		} {
			err := putBucketPolicy(s3client, bucket, tc.document)
			if err := checkApiErr(err, getMalformedPolicyError("Unknown field "+tc.unknown)); err != nil {
				return fmt.Errorf("%s: %w", tc.document, err)
			}
		}
		return nil
	})
}

// PutBucketPolicy_duplicate_element covers a statement with an element and
// its Not form, which are two instances of the same element, and a statement
// or a document with the same element written twice.
func PutBucketPolicy_duplicate_element(s *S3Conf) error {
	testName := "PutBucketPolicy_duplicate_element"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		const instanceOf = "Statement/policy already has instance of "
		if err := checkInvalidPolicies(s, bucket, []invalidPolicyCase{
			{
				"Principal and NotPrincipal in a Deny",
				bucketStatement{Effect: "Deny", Principal: "*", NotPrincipal: "*", Action: "s3:GetObject", Resource: objectsArn(bucket)},
				instanceOf + "Principal",
			},
			{
				"Principal and NotPrincipal in an Allow",
				bucketStatement{Effect: "Allow", Principal: "*", NotPrincipal: "*", Action: "s3:GetObject", Resource: objectsArn(bucket)},
				instanceOf + "Principal",
			},
			{
				"Action and NotAction",
				bucketStatement{Effect: "Deny", Principal: "*", Action: "s3:GetObject", NotAction: "s3:PutObject", Resource: objectsArn(bucket)},
				instanceOf + "Action",
			},
			{
				"Resource and NotResource",
				bucketStatement{Effect: "Deny", Principal: "*", Action: "s3:GetObject", Resource: objectsArn(bucket), NotResource: objectArn(bucket, "x")},
				instanceOf + "Resource",
			},
		}); err != nil {
			return err
		}

		for _, element := range []string{"Action", "NotAction"} {
			err := putBucketPolicy(s3client, bucket, fmt.Sprintf(
				`{"Statement":[{"Effect":"Deny","Principal":"*",%[1]q:"s3:GetObject",%[1]q:"s3:PutObject","Resource":%[2]q}]}`,
				element, objectsArn(bucket)))
			if err := checkApiErr(err, getMalformedPolicyError(instanceOf+"Action")); err != nil {
				return fmt.Errorf("%s twice: %w", element, err)
			}
		}

		deny := `[{"Effect":"Deny","Principal":"*","NotAction":"s3:GetObject","Resource":"` + objectsArn(bucket) + `"}]`
		allow := `[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"` + objectsArn(bucket) + `"}]`
		for _, tc := range []struct {
			document string
			element  string
		}{
			{`{"Statement":` + deny + `,"Statement":` + allow + `}`, "Statement"},
			{`{"Statement":` + allow + `,"Statement":` + deny + `}`, "Statement"},
			{`{"Statement":` + deny + `,"St\u0061tement":` + allow + `}`, "Statement"},
			{`{"Version":"2012-10-17","Version":"2008-10-17","Statement":` + deny + `}`, "Version"},
			{`{"Id":"x","Id":"y","Statement":` + deny + `}`, "Id"},
		} {
			err := putBucketPolicy(s3client, bucket, tc.document)
			if err := checkApiErr(err, getMalformedPolicyError(instanceOf+tc.element)); err != nil {
				return fmt.Errorf("%s: %w", tc.document, err)
			}
		}
		return nil
	})
}

func PutBucketPolicy_invalid_not_principal(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_not_principal"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser := getUser("user")
		if err := createUsers(s, []user{testuser}); err != nil {
			return err
		}

		const (
			allowed   = "Allow with NotPrincipal is not allowed."
			empty     = "Missing required field NotPrincipal cannot be empty!"
			syntax    = "Invalid policy syntax."
			principal = "Invalid principal in policy"
			missing   = "a_rarely_existing_user_account_1"
		)
		var cases []invalidPolicyCase
		for _, tc := range []struct {
			name         string
			effect       string
			notPrincipal any
			message      string
		}{
			{"allow excluding a user", "Allow", map[string]any{"AWS": testuser.access}, allowed},
			{"allow excluding everyone", "Allow", "*", allowed},
			{"allow excluding a non existing user", "Allow", map[string]any{"AWS": missing}, allowed},
			{"empty string", "Deny", "", empty},
			{"empty object", "Deny", map[string]any{}, empty},
			{"empty object in an allow", "Allow", map[string]any{}, empty},
			{"empty AWS string", "Deny", map[string]any{"AWS": ""}, principal},
			{"empty AWS list", "Deny", map[string]any{"AWS": []string{}}, "Missing required field Principal cannot be empty!"},
			{"null", "Deny", json.RawMessage("null"), syntax},
			{"number", "Deny", 5, syntax},
			{"list with a number", "Deny", map[string]any{"AWS": []any{5}}, syntax},
			{"unknown principal type", "Deny", map[string]any{"Foo": testuser.access}, syntax},
			{"non existing user", "Deny", map[string]any{"AWS": missing}, principal},
			{"non existing user next to an existing one", "Deny", map[string]any{"AWS": []string{testuser.access, missing}}, principal},
			{"non existing user next to a wildcard", "Deny", map[string]any{"AWS": []string{"*", missing}}, principal},
		} {
			cases = append(cases, invalidPolicyCase{tc.name, bucketStatement{
				Effect: tc.effect, NotPrincipal: tc.notPrincipal, Action: "s3:GetObject", Resource: objectsArn(bucket),
			}, tc.message})
		}
		if err := checkInvalidPolicies(s, bucket, cases); err != nil {
			return err
		}

		// an Allow is one however its JSON string is spelled
		err := putBucketPolicy(s3client, bucket, fmt.Sprintf(
			`{"Statement":[{"Effect":"\u0041llow","NotPrincipal":{"AWS":%q},"Action":"s3:GetObject","Resource":%q}]}`,
			testuser.access, objectsArn(bucket)))
		if err := checkApiErr(err, getMalformedPolicyError(allowed)); err != nil {
			return fmt.Errorf("escaped allow excluding a user: %w", err)
		}
		return nil
	})
}

func PutBucketPolicy_invalid_not_action(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_not_action"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		const (
			empty  = "Missing required field NotAction cannot be empty!"
			syntax = "Invalid policy syntax."
			action = "Policy has invalid action"
		)
		var cases []invalidPolicyCase
		for _, tc := range []struct {
			notAction any
			message   string
		}{
			{"", empty},
			{[]string{}, empty},
			{json.RawMessage("null"), syntax},
			{5, syntax},
			{[]any{5, "s3:GetObject"}, syntax},
			{map[string]string{"a": "b"}, syntax},
			// a pattern excluding every action leaves the statement nothing
			{"*", action},
			{"**", action},
			{"*:*", action},
			{"s3:*", action},
			{"s3*", action},
			{"s3:?*", action},
			{"S3:*", action},
			{[]string{"s3:GetObject", "s3:*"}, action},
		} {
			cases = append(cases, invalidPolicyCase{fmt.Sprintf("NotAction %v", tc.notAction), bucketStatement{
				Effect: "Deny", Principal: "*", NotAction: tc.notAction, Resource: objectsArn(bucket),
			}, tc.message})
		}
		return checkInvalidPolicies(s, bucket, cases)
	})
}

// PutBucketPolicy_invalid_not_resource covers the NotResource values
// PutBucketPolicy refuses: malformed ones, ones excluding both the bucket
// and all of its objects, and ones leaving nothing the statement's actions
// apply to.
func PutBucketPolicy_invalid_not_resource(s *S3Conf) error {
	testName := "PutBucketPolicy_invalid_not_resource"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		const (
			syntax   = "Invalid policy syntax."
			resource = "Policy has invalid resource"
			mismatch = "Action does not apply to any resource(s) in statement"
			other    = "arn:aws:s3:::some-other-bucket/*"
		)
		own, objects, prefix := bucketArn(bucket), objectsArn(bucket), objectArn(bucket, "private/*")
		both := []string{"s3:GetObject", "s3:ListBucket"}

		var cases []invalidPolicyCase
		for _, tc := range []struct {
			notResource any
			action      any
			message     string
		}{
			{json.RawMessage("null"), "s3:GetObject", syntax},
			{5, "s3:GetObject", syntax},
			{[]any{prefix, 5}, "s3:GetObject", syntax},
			{[]string{}, "s3:GetObject", mismatch},

			{[]string{own, objects}, "s3:GetObject", resource},
			{[]string{own, objects}, "s3:*", resource},
			{[]string{objects, own, prefix}, "s3:ListBucket", resource},
			{[]string{other, objects}, "s3:GetObject", resource},

			// no object is left for an object action
			{objects, "s3:GetObject", mismatch},
			{objects, "s3:Abort*", mismatch},
			{objects, both, mismatch},
			{objectArn(bucket, "**"), "s3:GetObject", mismatch},
			{objectArn(bucket, "?*"), "s3:GetObject", mismatch},
			{[]string{prefix, objects}, "s3:GetObject", mismatch},
			// the bucket isn't left for a bucket action, unless all that is
			// excluded are objects of this bucket
			{own, "s3:ListBucket", mismatch},
			{own, both, mismatch},
			{own + "*", "s3:ListBucket", mismatch},
			{[]string{prefix, own}, "s3:ListBucket", mismatch},
			{"*", "s3:ListBucket", mismatch},
			{other, "s3:ListBucket", mismatch},
			{[]string{prefix, other}, "s3:ListBucket", mismatch},
		} {
			cases = append(cases, invalidPolicyCase{fmt.Sprintf("NotResource %v with %v", tc.notResource, tc.action), bucketStatement{
				Effect: "Deny", Principal: "*", Action: tc.action, NotResource: tc.notResource,
			}, tc.message})
		}
		return checkInvalidPolicies(s, bucket, cases)
	})
}

// PutBucketPolicy_not_elements_success covers the statements with a
// NotPrincipal, a NotAction or a NotResource PutBucketPolicy stores, and
// that GetBucketPolicy returns them as they were written.
func PutBucketPolicy_not_elements_success(s *S3Conf) error {
	testName := "PutBucketPolicy_not_elements_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		testuser1, testuser2 := getUser("user"), getUser("user")
		if err := createUsers(s, []user{testuser1, testuser2}); err != nil {
			return err
		}
		own, objects, prefix := bucketArn(bucket), objectsArn(bucket), objectArn(bucket, "private/*")

		var statements []bucketStatement
		for _, notPrincipal := range []any{
			"*",
			map[string]any{"AWS": "*"},
			map[string]any{"AWS": testuser1.access},
		} {
			statements = append(statements, bucketStatement{Effect: "Deny", NotPrincipal: notPrincipal, Action: "s3:GetObject", Resource: objects})
		}
		for _, notAction := range []any{
			"s3:GetObject",
			[]string{"s3:GetObject", "s3:PutObject"},
			[]string{"s3:Get*", "s3:List*"},
			"s3:*Object*",
			// one not applying to the resources
			"s3:ListBucket",
			// any name is taken, known or not, in any case
			"s3:getobject",
			"S3:GetObject",
			"s3:NoSuchAction",
			"GetObject",
			"ec2:*",
			[]string{"", "s3:GetObject"},
		} {
			for _, resource := range []any{own, objects, []string{own, objects}} {
				statements = append(statements, bucketStatement{Effect: "Allow", Principal: "*", NotAction: notAction, Resource: resource})
			}
		}
		for _, tc := range []struct {
			notResource any
			action      any
		}{
			{prefix, "s3:GetObject"},
			{prefix, "s3:ListBucket"},
			{prefix, []string{"s3:GetObject", "s3:ListBucket"}},
			{[]string{prefix, objectArn(bucket, "public/*")}, "s3:*"},
			{own, "s3:GetObject"},
			{own, "s3:*"},
			{objects, "s3:ListBucket"},
			{objects, "s3:Get*"},
			{objects, "s3:*"},
			{own + "*", "s3:GetObject"},
			// it may name anything, not only resources of this bucket
			{"*", "s3:GetObject"},
			{"arn:aws:s3:::*", "s3:GetObject"},
			{"arn:aws:s3:::some-other-bucket/*", "s3:GetObject"},
			{"not-an-arn", "s3:GetObject"},
			{"", "s3:GetObject"},
		} {
			statements = append(statements, bucketStatement{Effect: "Deny", Principal: "*", Action: tc.action, NotResource: tc.notResource})
		}
		statements = append(statements,
			bucketStatement{Effect: "Allow", Principal: "*", NotAction: "s3:PutObject", NotResource: prefix},
			bucketStatement{Effect: "Deny", NotPrincipal: map[string]any{"AWS": testuser1.access}, NotAction: "s3:GetObject", NotResource: prefix},
		)

		// S3 may return a list of principals in another order and without its
		// duplicates, so these are only checked to be accepted.
		for _, names := range [][]string{
			{testuser1.access, testuser2.access},
			{testuser1.access, testuser1.access},
			// unlike in a Principal, the wildcard may have company
			{"*", testuser1.access},
		} {
			if err := putBucketPolicyDoc(s, bucket, bucketStatement{
				Effect: "Deny", NotPrincipal: map[string]any{"AWS": names}, Action: "s3:GetObject", Resource: objects,
			}); err != nil {
				return fmt.Errorf("NotPrincipal %v: %w", names, err)
			}
		}

		for _, statement := range statements {
			doc := bucketPolicyDoc(statement)
			if err := putBucketPolicy(s3client, bucket, doc); err != nil {
				return fmt.Errorf("%s: %w", doc, err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			out, err := s3client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: &bucket})
			cancel()
			if err != nil {
				return err
			}
			if getString(out.Policy) != doc {
				return fmt.Errorf("expected the bucket policy to be %s, instead got %s", doc, getString(out.Policy))
			}
		}
		return nil
	})
}

// PutBucketPolicy_not_elements_condition covers the Condition of a statement
// with a NotAction or a NotResource. Since a NotAction names none of the
// actions the statement covers, a key may be used when it applies to at
// least one of them that can be made on the statement's resources.
func PutBucketPolicy_not_elements_condition(s *S3Conf) error {
	testName := "PutBucketPolicy_not_elements_condition"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		const mismatch = "Conditions do not apply to combination of actions and resources in statement"
		own, objects, prefix := bucketArn(bucket), objectsArn(bucket), objectArn(bucket, "private/*")
		equals := func(key string) string { return fmt.Sprintf(`{"StringEquals":{%q:"foo"}}`, key) }
		listAndPut := []string{"s3:List*", "s3:Put*"}

		for _, tc := range []struct {
			name      string
			statement bucketStatement
			condition string
			// message is empty for a policy that is stored
			message string
		}{
			{"list key, objects", bucketStatement{NotAction: "s3:GetObject", Resource: objects}, equals("s3:prefix"), mismatch},
			{"list key, bucket", bucketStatement{NotAction: "s3:GetObject", Resource: own}, equals("s3:prefix"), ""},
			{"list key, bucket and objects", bucketStatement{NotAction: "s3:GetObject", Resource: []string{own, objects}}, equals("s3:prefix"), ""},
			{"list key, one of its actions excluded", bucketStatement{NotAction: "s3:ListBucket", Resource: own}, equals("s3:prefix"), ""},
			{"list key, all of its actions excluded", bucketStatement{NotAction: listAndPut, Resource: own}, equals("s3:prefix"), mismatch},
			{"acl key, objects", bucketStatement{NotAction: "s3:GetObject", Resource: objects}, equals("s3:x-amz-acl"), ""},
			{"acl key, bucket", bucketStatement{NotAction: "s3:GetObject", Resource: own}, equals("s3:x-amz-acl"), ""},
			{"acl key, all of its actions excluded", bucketStatement{NotAction: listAndPut, Resource: []string{own, objects}}, equals("s3:x-amz-acl"), mismatch},
			{"version key, objects", bucketStatement{NotAction: listAndPut, Resource: objects}, equals("s3:VersionId"), ""},
			{"version key, bucket", bucketStatement{NotAction: listAndPut, Resource: own}, equals("s3:VersionId"), mismatch},
			{"list key, bucket excluded", bucketStatement{NotAction: "s3:GetObject", NotResource: own}, equals("s3:prefix"), mismatch},
			{"list key, objects excluded", bucketStatement{NotAction: "s3:GetObject", NotResource: objects}, equals("s3:prefix"), ""},
			{"generic key", bucketStatement{NotAction: listAndPut, Resource: objects}, `{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`, ""},

			{"NotResource, key of the action", bucketStatement{Action: "s3:ListBucket", NotResource: prefix}, equals("s3:prefix"), ""},
			{"NotResource, key of another action", bucketStatement{Action: "s3:GetObject", NotResource: prefix}, equals("s3:prefix"), mismatch},
			{"NotResource, action not applying", bucketStatement{Action: "s3:GetObject", NotResource: objects}, equals("s3:prefix"), "Action does not apply to any resource(s) in statement"},

			{"unknown key", bucketStatement{NotAction: "s3:GetObject", Resource: objects}, equals("s3:FakeKeyDoesNotExist"), "Policy has an invalid condition key"},
			{"unknown key, action not applying", bucketStatement{Action: "s3:GetObject", NotResource: objects}, equals("s3:FakeKeyDoesNotExist"), "Policy has an invalid condition key"},
			{"unknown operator", bucketStatement{NotAction: "s3:GetObject", Resource: objects}, `{"NotARealOperator":{"aws:SourceIp":"1.2.3.4/32"}}`, "Invalid Condition type : NotARealOperator"},
			{"invalid address", bucketStatement{NotAction: "s3:GetObject", Resource: objects}, `{"IpAddress":{"aws:SourceIp":"not-an-ip"}}`, "Invalid IP address in Conditions"},
		} {
			tc.statement.Effect, tc.statement.Principal, tc.statement.Condition = "Deny", "*", json.RawMessage(tc.condition)
			err := putBucketPolicyDoc(s, bucket, tc.statement)
			if tc.message != "" {
				err = checkApiErr(err, getMalformedPolicyError(tc.message))
			}
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}
		return nil
	})
}
