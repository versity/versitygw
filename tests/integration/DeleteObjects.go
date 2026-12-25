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
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

func DeleteObjects_non_existing_bucket(s *S3Conf) error {
	testName := "DeleteObjects_non_existing_bucket"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		bckt := getBucketName()
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bckt,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{{Key: getPtr("obj1")}, {Key: getPtr("obj2")}},
			},
		})
		cancel()
		return checkApiErr(err, s3err.GetAPIError(s3err.ErrNoSuchBucket))
	})
}

func DeleteObjects_empty_input(s *S3Conf) error {
	testName := "DeleteObjects_empty_input"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		contents, err := putObjects(s3client, []string{"foo", "bar", "baz"}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{},
			},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMalformedXML)); err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if !compareObjects(contents, res.Contents) {
			return fmt.Errorf("expected the output to be %v, instead got %v",
				contents, res.Contents)
		}

		return nil
	})
}

func DeleteObjects_non_existing_objects(s *S3Conf) error {
	testName := "DeleteObjects_empty_input"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		delObjects := []types.ObjectIdentifier{{Key: getPtr("obj1")}, {Key: getPtr("obj2")}}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: delObjects,
			},
		})
		cancel()
		if err != nil {
			return err
		}

		if len(out.Deleted) != 2 {
			return fmt.Errorf("expected deleted object count 2, instead got %v",
				len(out.Deleted))
		}
		if len(out.Errors) != 0 {
			return fmt.Errorf("expected 0 errors, instead got %v, %v",
				len(out.Errors), out.Errors)
		}

		return nil
	})
}

func DeleteObjects_success(s *S3Conf) error {
	testName := "DeleteObjects_success"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		objects, objToDel := []string{"obj1", "obj2", "obj3"}, []string{"foo", "bar", "baz"}
		contents, err := putObjects(s3client, append(objToDel, objects...), bucket)
		if err != nil {
			return err
		}

		delObjects := []types.ObjectIdentifier{}
		delResult := []types.DeletedObject{}
		for _, key := range objToDel {
			k := key
			delObjects = append(delObjects, types.ObjectIdentifier{Key: &k})
			delResult = append(delResult, types.DeletedObject{Key: &k})
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: delObjects,
			},
		})
		cancel()
		if err != nil {
			return err
		}

		if len(out.Deleted) != 3 {
			return fmt.Errorf("expected deleted object count 3, instead got %v",
				len(out.Deleted))
		}
		if len(out.Errors) != 0 {
			return fmt.Errorf("expected 2 errors, instead got %v",
				len(out.Errors))
		}

		if !compareDelObjects(delResult, out.Deleted) {
			return fmt.Errorf("unexpected deleted output")
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if !compareObjects(contents[3:], res.Contents) {
			return fmt.Errorf("expected the output to be %v, instead got %v",
				contents[3:], res.Contents)
		}

		return nil
	})
}

// DeleteObjects_quiet_mode checks that a quiet-mode request deletes the
// objects but lists none of them, since quiet mode reports only the objects
// that could not be deleted.
func DeleteObjects_quiet_mode(s *S3Conf) error {
	testName := "DeleteObjects_quiet_mode"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		contents, err := putObjects(s3client, []string{"foo", "bar", "baz"}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{{Key: getPtr("bar")}, {Key: getPtr("baz")}},
				Quiet:   getBoolPtr(true),
			},
		})
		cancel()
		if err != nil {
			return err
		}

		if len(out.Deleted) != 0 {
			return fmt.Errorf("expected no deleted objects in quiet mode, instead got %v",
				len(out.Deleted))
		}
		if len(out.Errors) != 0 {
			return fmt.Errorf("expected no errors, instead got %v", len(out.Errors))
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		if !compareObjects(contents[2:], res.Contents) {
			return fmt.Errorf("expected the output to be %v, instead got %v",
				contents[2:], res.Contents)
		}

		return nil
	})
}

// DeleteObjects_conditional checks that the ETag of each object is a
// condition of its delete: a stale ETag keeps the object, a missing key
// fails with NoSuchKey, and an empty ETag or one with a version id is
// rejected. The checks don't depend on the order of the results.
func DeleteObjects_conditional(s *S3Conf) error {
	testName := "DeleteObjects_conditional"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		deleted := []string{"quoted", "unquoted", "wildcard", "quoted-wildcard"}
		kept := []string{"stale", "empty", "versioned"}
		contents, err := putObjects(s3client, append(deleted, kept...), bucket)
		if err != nil {
			return err
		}
		etags := map[string]string{}
		for _, obj := range contents {
			etags[getString(obj.Key)] = getString(obj.ETag)
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{
					{Key: getPtr("quoted"), ETag: getPtr(etags["quoted"])},
					{Key: getPtr("unquoted"), ETag: getPtr(strings.Trim(etags["unquoted"], `"`))},
					{Key: getPtr("wildcard"), ETag: getPtr("*")},
					{Key: getPtr("quoted-wildcard"), ETag: getPtr(`"*"`)},
					{Key: getPtr("stale"), ETag: getPtr("00000000000000000000000000000000")},
					{Key: getPtr("empty"), ETag: getPtr("")},
					{Key: getPtr("versioned"), VersionId: getPtr("null"), ETag: getPtr(etags["versioned"])},
					{Key: getPtr("missing"), ETag: getPtr("*")},
					{Key: getPtr("missing-etag"), ETag: getPtr(etags["quoted"])},
				},
			},
		})
		cancel()
		if err != nil {
			return err
		}

		gotDeleted := map[string]bool{}
		for _, obj := range out.Deleted {
			gotDeleted[getString(obj.Key)] = true
		}
		if len(gotDeleted) != len(deleted) {
			return fmt.Errorf("expected the deleted objects to be %v, instead got %v",
				deleted, gotDeleted)
		}
		for _, key := range deleted {
			if !gotDeleted[key] {
				return fmt.Errorf("expected %v to be deleted, instead got %v", key, gotDeleted)
			}
		}

		wantErrs := map[string]s3err.S3Error{
			"stale":        s3err.GetAPIError(s3err.ErrPreconditionFailed),
			"empty":        s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyETag, ""),
			"versioned":    s3err.GetAPIError(s3err.ErrNotImplementedFormField),
			"missing":      s3err.GetAPIError(s3err.ErrNoSuchKey),
			"missing-etag": s3err.GetAPIError(s3err.ErrNoSuchKey),
		}
		if len(out.Errors) != len(wantErrs) {
			return fmt.Errorf("expected %v errors, instead got %v", len(wantErrs), out.Errors)
		}
		for _, e := range out.Errors {
			key := getString(e.Key)
			wantErr, ok := wantErrs[key]
			if !ok {
				return fmt.Errorf("unexpected error for %v: %v", key, getString(e.Code))
			}
			if err := checkDeleteObjectsErr(e, key, wantErr); err != nil {
				return err
			}
			if key == "versioned" && getString(e.VersionId) != "null" {
				return fmt.Errorf("expected the versioned error to name version null, instead got %v",
					getString(e.VersionId))
			}
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		var gotKept []string
		for _, obj := range res.Contents {
			gotKept = append(gotKept, getString(obj.Key))
		}
		slices.Sort(kept)
		if !slices.Equal(gotKept, kept) {
			return fmt.Errorf("expected the remaining objects to be %v, instead got %v",
				kept, gotKept)
		}

		return nil
	})
}

// DeleteObjects_conditional_last_modified_time checks the LastModifiedTime
// condition of each object, which the SDKs send as an HTTP date.
func DeleteObjects_conditional_last_modified_time(s *S3Conf) error {
	testName := "DeleteObjects_conditional_last_modified_time"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		_, err := putObjects(s3client, []string{"match", "stale"}, bucket)
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    getPtr("match"),
		})
		cancel()
		if err != nil {
			return err
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{
					{Key: getPtr("match"), LastModifiedTime: head.LastModified},
					{Key: getPtr("stale"), LastModifiedTime: getPtr(head.LastModified.AddDate(-1, 0, 0))},
				},
			},
		})
		cancel()
		if err != nil {
			return err
		}

		if len(out.Deleted) != 1 || getString(out.Deleted[0].Key) != "match" {
			return fmt.Errorf("expected only match to be deleted, instead got %v", out.Deleted)
		}
		if len(out.Errors) != 1 {
			return fmt.Errorf("expected 1 error, instead got %v", out.Errors)
		}
		return checkDeleteObjectsErr(out.Errors[0], "stale",
			s3err.GetAPIError(s3err.ErrPreconditionFailed))
	})
}

// DeleteObjects_last_modified_time_formats checks that each date form S3
// accepts for LastModifiedTime matches the object it names. The SDK only
// sends IMF-fixdate, so the request is signed and sent by hand.
func DeleteObjects_last_modified_time_formats(s *S3Conf) error {
	testName := "DeleteObjects_last_modified_time_formats"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		forms := []struct {
			key    string
			format func(time.Time) string
		}{
			{"rfc1123", func(t time.Time) string { return t.UTC().Format(http.TimeFormat) }},
			{"rfc850", func(t time.Time) string { return t.UTC().Format("Monday, 02-Jan-06 15:04:05 GMT") }},
			{"ansic", func(t time.Time) string { return t.UTC().Format(time.ANSIC) }},
			{"numeric-offset", func(t time.Time) string {
				return t.In(time.FixedZone("", 2*60*60)).Format(time.RFC1123Z)
			}},
			{"padded", func(t time.Time) string { return "  " + t.UTC().Format(http.TimeFormat) + "  " }},
		}

		var body strings.Builder
		body.WriteString("<Delete>")
		for _, form := range forms {
			_, err := putObjects(s3client, []string{form.key}, bucket)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &form.key,
			})
			cancel()
			if err != nil {
				return err
			}
			fmt.Fprintf(&body, "<Object><Key>%v</Key><LastModifiedTime>%v</LastModifiedTime></Object>",
				form.key, form.format(*head.LastModified))
		}
		body.WriteString("</Delete>")
		sum := md5.Sum([]byte(body.String()))

		req, err := createSignedReq(http.MethodPost, s.endpoint, bucket+"?delete",
			s.awsID, s.awsSecret, "s3", s.awsRegion, "", []byte(body.String()), time.Now(), map[string]string{
				"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
			})
		if err != nil {
			return err
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected the response status code to be 200, instead got %v", resp.StatusCode)
		}
		var res s3response.DeleteResult
		if err := xml.NewDecoder(resp.Body).Decode(&res); err != nil {
			return err
		}
		if len(res.Error) != 0 {
			return fmt.Errorf("expected no errors, instead got %v", res.Error)
		}
		if len(res.Deleted) != len(forms) {
			return fmt.Errorf("expected %v deleted objects, instead got %v", len(forms), len(res.Deleted))
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}
		if len(out.Contents) != 0 {
			return fmt.Errorf("expected the bucket to be empty, instead got %v objects", len(out.Contents))
		}

		return nil
	})
}

// DeleteObjects_invalid_last_modified_time checks that a LastModifiedTime S3
// can't parse fails the whole request and deletes nothing.
func DeleteObjects_invalid_last_modified_time(s *S3Conf) error {
	testName := "DeleteObjects_invalid_last_modified_time"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj := "my-obj"
		_, err := putObjects(s3client, []string{obj}, bucket)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		head, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		if err != nil {
			return err
		}

		// the object's own time, so the condition would hold if RFC 3339
		// were accepted
		rfc3339 := head.LastModified.UTC().Format(time.RFC3339)
		malformed := s3err.GetAPIError(s3err.ErrMalformedXML)
		for i, test := range []struct {
			lmts []string
			err  s3err.S3Error
		}{
			{[]string{rfc3339}, s3err.GetInvalidDateAttributeErr(rfc3339)},
			{[]string{"not a date"}, s3err.GetInvalidDateAttributeErr("not a date")},
			{[]string{"  not a date  "}, s3err.GetInvalidDateAttributeErr("  not a date  ")},
			{[]string{"first", "second"}, s3err.GetInvalidDateAttributeErr("first")},
			{[]string{""}, malformed},
			{[]string{"   "}, malformed},
			// the empty value is reported ahead of an earlier invalid date
			{[]string{"not a date", ""}, malformed},
		} {
			var body strings.Builder
			body.WriteString("<Delete>")
			for _, lmt := range test.lmts {
				fmt.Fprintf(&body, "<Object><Key>%v</Key><LastModifiedTime>%v</LastModifiedTime></Object>", obj, lmt)
			}
			body.WriteString("</Delete>")
			sum := md5.Sum([]byte(body.String()))

			req, err := createSignedReq(http.MethodPost, s.endpoint, bucket+"?delete",
				s.awsID, s.awsSecret, "s3", s.awsRegion, "", []byte(body.String()), time.Now(), map[string]string{
					"Content-Md5": base64.StdEncoding.EncodeToString(sum[:]),
				})
			if err != nil {
				return err
			}
			resp, err := s.httpClient.Do(req)
			if err != nil {
				return err
			}
			if err := checkHTTPResponseApiErr(resp, test.err); err != nil {
				return fmt.Errorf("test case %d failed: %w", i, err)
			}
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &bucket,
			Key:    &obj,
		})
		cancel()
		return err
	})
}

// DeleteObjects_iam_mixed_denials_and_success covers a single batch mixing
// every DeleteObjects outcome at once: a key the identity policy denies, a
// governance-locked key with no bypass, and keys the caller may freely
// delete. All three outcomes land in one response — no top-level error —
// with Deleted and Errors each preserving the order the keys were
// requested in.
func DeleteObjects_iam_mixed_denials_and_success(s *S3Conf) error {
	testName := "DeleteObjects_iam_mixed_denials_and_success"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		for _, key := range []string{"allowed/one", "allowed/two", "denied/one"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: &key})
			cancel()
			if err != nil {
				return err
			}
		}
		if err := putGovernanceLockedObject(s, bucket, "locked/one"); err != nil {
			return err
		}

		user, cleanup, err := newS3IAMUser(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3DeleteObject,
				Resource: []string{objectArn(bucket, "allowed/*"), objectArn(bucket, "locked/*")},
			}),
		})
		if err != nil {
			return err
		}
		defer cleanup()

		delObjects := []types.ObjectIdentifier{
			{Key: getPtr("allowed/one")},
			{Key: getPtr("denied/one")},
			{Key: getPtr("locked/one")},
			{Key: getPtr("allowed/two")},
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := user.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{Objects: delObjects},
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected DeleteObjects to succeed with per-object denials, not fail outright: %w", err)
		}

		if err := checkDeletedKeysInOrder(out.Deleted, []string{"allowed/one", "allowed/two"}); err != nil {
			return err
		}
		return checkDeleteObjectsErrsInOrder(out.Errors, []keyDenial{
			{"denied/one", wantImplicitDeny(user.arn, actS3DeleteObject, objectArn(bucket, "denied/one"))},
			{"locked/one", s3err.GetAPIError(s3err.ErrObjectLocked)},
		})
	}, withLock())
}

// DeleteObjects_iam_all_access_denied covers a batch where the identity
// policy grants nothing at all: the call itself still succeeds — no
// top-level error — with every object reported denied in Errors, in
// request order, and nothing in Deleted.
func DeleteObjects_iam_all_access_denied(s *S3Conf) error {
	testName := "DeleteObjects_iam_all_access_denied"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		for _, key := range []string{"one", "two", "three"} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s.GetClient().PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: &key})
			cancel()
			if err != nil {
				return err
			}
		}

		user, cleanup, err := newS3IAMUser(root, s, nil)
		if err != nil {
			return err
		}
		defer cleanup()

		delObjects := []types.ObjectIdentifier{
			{Key: getPtr("one")}, {Key: getPtr("two")}, {Key: getPtr("three")},
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := user.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{Objects: delObjects},
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected DeleteObjects to succeed with per-object denials, not fail outright: %w", err)
		}

		if len(out.Deleted) != 0 {
			return fmt.Errorf("expected nothing deleted, got %+v", out.Deleted)
		}
		return checkDeleteObjectsErrsInOrder(out.Errors, []keyDenial{
			{"one", wantImplicitDeny(user.arn, actS3DeleteObject, objectArn(bucket, "one"))},
			{"two", wantImplicitDeny(user.arn, actS3DeleteObject, objectArn(bucket, "two"))},
			{"three", wantImplicitDeny(user.arn, actS3DeleteObject, objectArn(bucket, "three"))},
		})
	})
}

// DeleteObjects_iam_all_locked covers a batch where every object is
// governance-locked and none is deleted: the call still succeeds — no
// top-level error — with every object reported denied in Errors, in
// request order, and nothing in Deleted. Omitting the bypass header
// entirely reports the generic object-lock message; sending the header
// without s3:BypassGovernanceRetention reports the specific AccessDenied
// naming that action instead — the same distinction the single-object
// DELETE path makes, now confirmed for the batch path too.
func DeleteObjects_iam_all_locked(s *S3Conf) error {
	testName := "DeleteObjects_iam_all_locked"
	return s3IAMActionHandler(s, testName, func(root *iam.Client, bucket string) error {
		for _, key := range []string{"locked/one", "locked/two"} {
			if err := putGovernanceLockedObject(s, bucket, key); err != nil {
				return err
			}
		}

		user, cleanup, err := newS3IAMUser(root, s, map[string]string{
			"p": policyDoc(accessStatement{
				Effect: "Allow", Action: actS3DeleteObject, Resource: objectsArn(bucket),
			}),
		})
		if err != nil {
			return err
		}
		defer cleanup()

		delObjects := []types.ObjectIdentifier{{Key: getPtr("locked/one")}, {Key: getPtr("locked/two")}}

		// No bypass header at all: the generic object-lock message.
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := user.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{Objects: delObjects},
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected DeleteObjects to succeed with per-object denials, not fail outright: %w", err)
		}
		if len(out.Deleted) != 0 {
			return fmt.Errorf("expected nothing deleted, got %+v", out.Deleted)
		}
		if err := checkDeleteObjectsErrsInOrder(out.Errors, []keyDenial{
			{"locked/one", s3err.GetAPIError(s3err.ErrObjectLocked)},
			{"locked/two", s3err.GetAPIError(s3err.ErrObjectLocked)},
		}); err != nil {
			return fmt.Errorf("without bypass header: %w", err)
		}

		// Bypass header sent, but the identity policy doesn't grant
		// s3:BypassGovernanceRetention: a specific AccessDenied naming that
		// action, not the generic object-lock message.
		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		out, err = user.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket:                    &bucket,
			Delete:                    &types.Delete{Objects: delObjects},
			BypassGovernanceRetention: getPtr(true),
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected DeleteObjects to succeed with per-object denials, not fail outright: %w", err)
		}
		if len(out.Deleted) != 0 {
			return fmt.Errorf("expected nothing deleted, got %+v", out.Deleted)
		}
		if err := checkDeleteObjectsErrsInOrder(out.Errors, []keyDenial{
			{"locked/one", wantImplicitDeny(user.arn, actS3BypassGovernance, objectArn(bucket, "locked/one"))},
			{"locked/two", wantImplicitDeny(user.arn, actS3BypassGovernance, objectArn(bucket, "locked/two"))},
		}); err != nil {
			return fmt.Errorf("with bypass header, no permission: %w", err)
		}
		return nil
	}, withLock())
}

// DeleteObjects_key_limit pins the S3 limit of 1000 keys per request: a
// batch of exactly 1000 succeeds, and 1001 is rejected with MalformedXML
// before any of the keys is deleted.
func DeleteObjects_key_limit(s *S3Conf) error {
	testName := "DeleteObjects_key_limit"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		delObjects := make([]types.ObjectIdentifier, 1001)
		for i := range delObjects {
			delObjects[i] = types.ObjectIdentifier{Key: getPtr(fmt.Sprintf("key-%d", i))}
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{Objects: delObjects[:1000]},
		})
		cancel()
		if err != nil {
			return fmt.Errorf("expected a 1000 key delete to succeed: %w", err)
		}
		if len(out.Deleted) != 1000 {
			return fmt.Errorf("expected 1000 deleted objects, instead got %v", len(out.Deleted))
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		_, err = s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{Objects: delObjects},
		})
		cancel()
		if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrMalformedXML)); err != nil {
			return fmt.Errorf("expected 1001 keys to be rejected: %w", err)
		}

		return nil
	})
}

func DeleteObjects_invalid_object_keys(s *S3Conf) error {
	testName := "DeleteObjects_invalid_object_keys"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		obj, otherObj := "my-obj", "other-obj"
		_, err := putObjects(s3client, []string{obj, otherObj}, bucket)
		if err != nil {
			return err
		}

		// A key made of slashes only names no object. A request holding
		// one is rejected as a whole, so its valid key isn't deleted
		// either.
		for _, key := range []string{
			"/",
			"//",
		} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: &bucket,
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{
						{Key: &otherObj},
						{Key: &key},
					},
				},
			})
			cancel()
			if err := checkApiErr(err, s3err.GetAPIError(s3err.ErrBadRequest)); err != nil {
				return fmt.Errorf("key %q: %w", key, err)
			}
		}

		for _, key := range []string{obj, otherObj} {
			ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
			_, err := s3client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: &bucket,
				Key:    &key,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("head %v: %w", key, err)
			}
		}

		return nil
	})
}

func DeleteObjects_empty_version_id(s *S3Conf) error {
	testName := "DeleteObjects_empty_version_id"
	return actionHandler(s, testName, func(s3client *s3.Client, bucket string) error {
		kept := []string{"empty-ver", "empty-ver-empty-etag", "empty-ver-etag"}
		if _, err := putObjects(s3client, append([]string{"ok"}, kept...), bucket); err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		out, err := s3client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Objects: []types.ObjectIdentifier{
					{Key: getPtr("empty-ver"), VersionId: getPtr("")},
					{Key: getPtr("empty-ver-empty-etag"), VersionId: getPtr(""), ETag: getPtr("")},
					{Key: getPtr("empty-ver-etag"), VersionId: getPtr(""), ETag: getPtr("*")},
					{Key: getPtr("ok")},
				},
			},
		})
		cancel()
		if err != nil {
			return err
		}

		if len(out.Deleted) != 1 || getString(out.Deleted[0].Key) != "ok" {
			return fmt.Errorf("expected only ok to be deleted, instead got %+v", out.Deleted)
		}

		wantErrs := map[string]s3err.S3Error{
			"empty-ver":            s3err.GetAPIError(s3err.ErrNoSuchVersion),
			"empty-ver-empty-etag": s3err.GetInvalidArgumentErr(s3err.InvalidArgEmptyETag, ""),
			"empty-ver-etag":       s3err.GetAPIError(s3err.ErrNotImplementedFormField),
		}
		if len(out.Errors) != len(wantErrs) {
			return fmt.Errorf("expected %v errors, instead got %v", len(wantErrs), out.Errors)
		}
		for _, e := range out.Errors {
			key := getString(e.Key)
			wantErr, ok := wantErrs[key]
			if !ok {
				return fmt.Errorf("unexpected error for %v: %v", key, getString(e.Code))
			}
			if err := checkDeleteObjectsErr(e, key, wantErr); err != nil {
				return err
			}
		}

		ctx, cancel = context.WithTimeout(context.Background(), shortTimeout)
		res, err := s3client.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket: &bucket,
		})
		cancel()
		if err != nil {
			return err
		}

		var gotKept []string
		for _, obj := range res.Contents {
			gotKept = append(gotKept, getString(obj.Key))
		}
		slices.Sort(kept)
		if !slices.Equal(gotKept, kept) {
			return fmt.Errorf("expected the remaining objects to be %v, instead got %v",
				kept, gotKept)
		}

		return nil
	})
}

func DeleteObjects_body_size_limit(s *S3Conf) error {
	testName := "DeleteObjects_body_size_limit"
	return actionHandler(s, testName, func(_ *s3.Client, bucket string) error {
		return checkRequestBodyLimit(s, bucket, requestBodyLimit{
			method: http.MethodPost,
			query:  "delete",
			limit:  2048000,
		})
	})
}
