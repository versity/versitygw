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

package auth

import (
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/internal/condition"
	"github.com/versity/versitygw/internal/httpctx"
)

// AuthType is how a request was authenticated, named as S3 names it in the
// s3:authType condition key.
type AuthType string

const (
	// AuthTypeHeader is a request signed in its Authorization header.
	AuthTypeHeader AuthType = "REST-HEADER"
	// AuthTypeQueryString is a presigned URL, signed in its query string.
	AuthTypeQueryString AuthType = "REST-QUERY-STRING"
	// AuthTypePost is a browser-based POST upload, signed in its form.
	AuthTypePost AuthType = "POST"
)

// Signature describes the signature a request authenticated with. The
// middleware that verifies it records it in the request's locals, so an
// anonymous request has none.
type Signature struct {
	AuthType AuthType
	// SigningTime is the X-Amz-Date the signature was computed for.
	SigningTime time.Time
}

// requestConditionContext builds the IAM policy-condition keys describing
// this request — aws:SourceIp, aws:SecureTransport, aws:CurrentTime and
// friends — for identity-policy and bucket-policy Condition blocks to
// evaluate against. The identity-derived keys (aws:PrincipalArn,
// aws:username, aws:PrincipalTag/*, …) are deliberately absent: the S3
// gateway has no way to know them, so the IAM service fills them in itself
// when it evaluates an identity policy. The one the gateway does know,
// aws:TokenIssueTime, is added for bucket policies alone, by
// accountConditionContext.
//
// actions is the action set this request is being authorized under, used by
// the keys whose applicability AWS defines per action. Pass nil where no
// such key can apply.
func requestConditionContext(ctx fiber.Ctx, actions []Action) map[string][]string {
	condCtx := globalConditionContext(ctx)
	if prefix := ctx.Query("prefix"); prefix != "" {
		condCtx["s3:prefix"] = []string{prefix}
	}
	if delim := ctx.Query("delimiter"); delim != "" {
		condCtx["s3:delimiter"] = []string{delim}
	}
	if maxKeys := ctx.Query("max-keys"); maxKeys != "" {
		condCtx["s3:max-keys"] = []string{maxKeys}
	}
	if acl := ctx.Get("X-Amz-Acl"); acl != "" {
		condCtx["s3:x-amz-acl"] = []string{acl}
	}
	if versionID := ctx.Query("versionId"); versionID != "" {
		condCtx["s3:VersionId"] = []string{versionID}
	}
	addSignatureKeys(ctx, condCtx)
	addConditionalWriteKeys(ctx, actions, condCtx)

	return condCtx
}

// accountConditionContext returns condCtx with the condition keys that
// describe acc itself and that the gateway knows, for evaluating a bucket
// policy against acc. An identity policy gets them from the IAM service
// instead, which knows them all, so they are kept out of the context
// requestConditionContext builds and sends there. The only such key is
// aws:TokenIssueTime, for a session. condCtx itself is not modified.
//
// unknown names the keys that describe acc but whose value the gateway does
// not know: aws:TokenIssueTime for a session the IAM service reported no
// issue time for, because it is older than this gateway. The key is not
// absent for such a session, as it is for a long-term user, so evaluating it
// as absent would let a statement revoking the session's older peers pass it
// by. A caller evaluates a statement that tests an unknown key as
// condition.EvaluateAssuming describes, picking the result that grants
// least.
func accountConditionContext(acc Account, condCtx map[string][]string) (withAccount map[string][]string, unknown []string) {
	if !acc.IsSession {
		return condCtx, nil
	}
	if acc.TokenIssueTime.IsZero() {
		return condCtx, []string{condition.TokenIssueTimeKey}
	}
	withAccount = make(map[string][]string, len(condCtx)+1)
	maps.Copy(withAccount, condCtx)
	withAccount[condition.TokenIssueTimeKey] = []string{condition.TokenIssueTimeValue(acc.TokenIssueTime)}
	return withAccount, nil
}

// ListBucketsConditionContext builds the condition keys a ListBuckets
// request supplies to the checks deciding which buckets it lists: only the
// aws:* keys describing the request itself. None of the s3:* keys apply. In
// particular ListBuckets' own ?prefix= names a bucket-name prefix, not the
// object prefix s3:prefix means, and how the ListBuckets request was signed
// says nothing of how the caller signs a ListObjects request, which
// s3:authType and s3:signatureAge describe.
func ListBucketsConditionContext(ctx fiber.Ctx) map[string][]string {
	return globalConditionContext(ctx)
}

// globalConditionContext builds the aws:* keys describing the request
// itself, the part of requestConditionContext that every request has.
func globalConditionContext(ctx fiber.Ctx) map[string][]string {
	now := time.Now().UTC()
	condCtx := map[string][]string{
		"aws:CurrentTime":     {now.Format(time.RFC3339)},
		"aws:EpochTime":       {strconv.FormatInt(now.Unix(), 10)},
		"aws:SecureTransport": {strconv.FormatBool(ctx.Secure())},
	}
	// ctx.IP() is the real peer address: the gateway's fiber app configures
	// neither ProxyHeader nor TrustProxy, so no client-supplied header can
	// influence it. Adding either for logging would make aws:SourceIp
	// client-controlled — revisit this if that ever changes.
	if ip := ctx.IP(); ip != "" {
		condCtx["aws:SourceIp"] = []string{ip}
	}
	if ua := ctx.Get("User-Agent"); ua != "" {
		condCtx["aws:UserAgent"] = []string{ua}
	}
	if ref := ctx.Get("Referer"); ref != "" {
		condCtx["aws:Referer"] = []string{ref}
	}

	return condCtx
}

// addSignatureKeys populates s3:authType and s3:signatureAge from the
// signature the request authenticated with. An anonymous request has
// neither.
//
// s3:signatureAge is the time from the signature's X-Amz-Date to now in
// whole milliseconds, negative for a signature dated in the future. S3
// supplies it only for presigned URLs and POST uploads, never for a request
// signed in its Authorization header, however old that signature is.
func addSignatureKeys(ctx fiber.Ctx, condCtx map[string][]string) {
	sig, ok := httpctx.ContextKeySignature.Get(ctx).(Signature)
	if !ok {
		return
	}
	condCtx["s3:authType"] = []string{string(sig.AuthType)}
	if sig.AuthType != AuthTypeHeader {
		age := time.Since(sig.SigningTime).Milliseconds()
		condCtx["s3:signatureAge"] = []string{strconv.FormatInt(age, 10)}
	}
}

// addConditionalWriteKeys populates s3:if-match and s3:if-none-match from
// the request's If-Match/If-None-Match headers, each only on a request
// whose action the key applies to. The applicability rules are the ones
// PutBucketPolicy validates a Condition against, so a key can never reach
// the request context on an action a policy isn't allowed to name it on.
// The value is the header with its surrounding ETag quotes removed, so a
// policy compares against the bare ETag whichever form the client sent.
func addConditionalWriteKeys(ctx fiber.Ctx, actions []Action, condCtx map[string][]string) {
	action := conditionalWriteAction(ctx, actions)
	if isConditionalWriteAction(action) {
		if ifMatch := trimETagQuotes(ctx.Get("If-Match")); ifMatch != "" {
			condCtx["s3:if-match"] = []string{ifMatch}
		}
	}
	if isConditionalCreateAction(action) {
		if ifNoneMatch := trimETagQuotes(ctx.Get("If-None-Match")); ifNoneMatch != "" {
			condCtx["s3:if-none-match"] = []string{ifNoneMatch}
		}
	}
}

// nonConditionalWriteSubresources names the query parameters that route an
// object PUT or DELETE to a handler other than PutObject/DeleteObject:
// tagging, retention, legal-hold and ACL writes, plus UploadPart and
// AbortMultipartUpload. UploadPart and UploadPartCopy are authorized as
// s3:PutObject just like PutObject itself, so only the route tells them
// apart.
var nonConditionalWriteSubresources = []string{"acl", "tagging", "retention", "legal-hold", "uploadId"}

// conditionalWriteAction reports the action ctx is authorized under, for
// the requests whose If-Match/If-None-Match the gateway enforces: PutObject,
// CopyObject and CompleteMultipartUpload, all authorized as s3:PutObject,
// and DeleteObject, which a versionId turns into s3:DeleteObjectVersion
// exactly as the handler does. It returns the empty action for everything
// else.
//
// Everything else ignores those headers, and a policy must never grant on a
// precondition that won't be checked — otherwise a form upload, a
// DeleteObjects batch or an upload part could satisfy a statement demanding
// a conditional write by sending a header that changes nothing.
// Reads are the same case: GET and HEAD take these headers as ordinary HTTP
// cache preconditions. Excluding a request leaves both keys absent, which
// denies it under such a policy rather than letting it through.
//
// The request shape alone doesn't identify an object write: a bucket
// sub-resource write is a PUT or DELETE carrying none of the object
// sub-resources, so it has to be recognized by what it is authorized as.
// actions is that set, and the shape's action must be in it — the two
// disagree exactly when the request routes somewhere else, as
// PutBucketVersioning, CreateBucket and DeleteBucket all do.
func conditionalWriteAction(ctx fiber.Ctx, actions []Action) Action {
	action := conditionalWriteRouteAction(ctx)
	if action == "" || !slices.Contains(actions, action) {
		return ""
	}
	return action
}

// conditionalWriteRouteAction is conditionalWriteAction's request-shape
// half: the action this method and query would route to, before checking
// what the request is actually authorized as.
func conditionalWriteRouteAction(ctx fiber.Ctx) Action {
	query := ctx.Request().URI().QueryArgs()
	switch string(ctx.Request().Header.Method()) {
	case fiber.MethodPut:
		if slices.ContainsFunc(nonConditionalWriteSubresources, query.Has) {
			return ""
		}
		return PutObjectAction
	case fiber.MethodDelete:
		if slices.ContainsFunc(nonConditionalWriteSubresources, query.Has) {
			return ""
		}
		// A delete naming a version removes that version rather than
		// overwriting the current one, so it is authorized as
		// s3:DeleteObjectVersion — an action neither key applies to. The
		// gateway still enforces the precondition against the named
		// version; a policy simply has no vocabulary to require it there,
		// and the key stays absent so such a statement denies instead.
		if query.Has("versionId") {
			return DeleteObjectVersionAction
		}
		return DeleteObjectAction
	case fiber.MethodPost:
		// CompleteMultipartUpload is the only POST that enforces them.
		if query.Has("uploadId") {
			return PutObjectAction
		}
		return ""
	default:
		return ""
	}
}

// trimETagQuotes strips one leading and one trailing double quote from an
// ETag-valued header, leaving any other value (notably If-None-Match's "*")
// untouched.
func trimETagQuotes(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
