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

package iammiddleware

import (
	"maps"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/internal/iamutil"
	"github.com/versity/versitygw/iamapi/policy"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/condition"
	"github.com/versity/versitygw/internal/httpctx"
)

// iamActionPrefix is the policy-action vendor prefix for every action this
// middleware evaluates. It's only ever wired into the "iam" service
// pipeline — the "sts" actions sharing this endpoint never reach it:
// sts:GetCallerIdentity requires no identity-based policy grant at all,
// AssumeRoleWithWebIdentity has no identity yet to check, and AssumeRole is
// decided by the target role's trust policy together with the caller's
// identity policies, which AuthorizeAssumeRole evaluates once the role is
// known.
const iamActionPrefix = "iam:"

// VerifyIAMPolicy authorizes an IAM action against the caller identity
// VerifyIAMAuth already resolved and stored via
// httpctx.ContextKeyCallerIdentity. Root bypasses this entirely.
// A long-term user is authorized by its own inline policies.
// A session is authorized by its assumed role's inline policies,
// additionally filtered by its own session policy if one was supplied — the
// session policy can only narrow, never widen, what the role otherwise
// allows: Effective permissions = Role identity-based permissions ∩ Session
// policy permissions.
//
// Authorization is evaluated as a full request context — action, resource,
// and condition — rather than action alone: store resolves the actual
// target resource's ARN (for actions naming an existing user/role/OIDC
// provider) so a Resource-scoped statement only grants what it names, and
// requestConditionContext supplies the request's aws:SourceIp/aws:username/
// aws:PrincipalArn/aws:CurrentTime/aws:EpochTime values for a statement's
// Condition block.
func VerifyIAMPolicy(store iamutil.IdentityStore, oidcPolicy iamutil.OIDCEndpointPolicy) fiber.Handler {
	return func(ctx fiber.Ctx) error {
		identity, _ := httpctx.ContextKeyCallerIdentity.Get(ctx).(types.Identity)
		if identity.IsRoot {
			return nil
		}

		action, _ := iamutil.RequestParam(ctx, "Action")
		fullAction := iamActionPrefix + action

		resourceArn, resourceTags, err := resourceForAction(ctx, store, action, oidcPolicy)
		if err != nil {
			return err
		}
		reqCtx := policy.RequestContext{
			Action:    fullAction,
			Resource:  resourceArn,
			Condition: requestConditionContext(ctx, identity, action, resourceTags),
		}

		if Authorize(identity, reqCtx) != policy.DecisionAllow {
			return iamerr.AccessDeniedIAMAction(CallerArn(identity), fullAction)
		}

		// A rename/path-move is a two-resource transition: AWS's UpdateUser
		// docs require permission on both the source object (checked above,
		// via UserName) and the target object the user is being moved to.
		if action == "UpdateUser" {
			target, err := updateUserTargetResource(ctx, store)
			if err != nil {
				return err
			}
			if target != "" {
				targetCtx := reqCtx
				targetCtx.Resource = target
				if Authorize(identity, targetCtx) != policy.DecisionAllow {
					return iamerr.AccessDeniedIAMAction(CallerArn(identity), fullAction)
				}
			}
		}

		return nil
	}
}

// Authorize reports how identity's own inline policies and, for a session
// with a session policy attached, the narrowing session policy as well,
// decide reqCtx.
//
// A session policy can only narrow, never widen, what the role's identity
// policies otherwise allow — matching AWS's permission-boundary semantics
// for AssumeRole session policies — so this is an intersection, not the
// "either source is independently sufficient" combination VerifyAccess uses
// for S3 bucket-policy-vs-identity-policy: an explicit Deny from either
// layer here always wins outright, and the result is DecisionAllow only
// when both layers (or just the identity layer, absent a session policy)
// independently reach DecisionAllow.
func Authorize(identity types.Identity, reqCtx policy.RequestContext) policy.Decision {
	d, sd, hasSessionPolicy := AuthorizeSplit(identity, reqCtx)
	if d == policy.DecisionDeny {
		return policy.DecisionDeny
	}
	if !hasSessionPolicy {
		return d
	}
	if sd == policy.DecisionDeny {
		return policy.DecisionDeny
	}
	if d != policy.DecisionAllow || sd != policy.DecisionAllow {
		return policy.DecisionNoMatch
	}
	return policy.DecisionAllow
}

// AuthorizeSplit reports the identity-policy and session-policy decisions
// separately, rather than folded together as Authorize does, plus whether a
// session policy applied at all.
//
// The two must stay separable for the S3 data plane, where a *resource*
// policy is also in play. A session policy filters everything, including
// permissions that came from the bucket policy rather than from the role
// with a role carrying no identity policy at all, a bucket policy granting
// s3:GetObject and s3:PutObject to that role, and a session policy allowing only
// s3:GetObject, the Get succeeds and the Put is denied. Collapsing the two into
// one decision here would lose the distinction between "the session policy did
// not permit this" (which must deny even against a bucket-policy Allow) and
// "the role's own policies did not permit this" (which a bucket-policy
// Allow may still grant).
func AuthorizeSplit(identity types.Identity, reqCtx policy.RequestContext) (identityDecision, sessionDecision policy.Decision, hasSessionPolicy bool) {
	identityDecision = policy.EvaluateIdentityPolicies(identity.IdentityPolicies, reqCtx)

	if identity.Session == nil || identity.SessionPolicy == "" {
		return identityDecision, policy.DecisionNoMatch, false
	}

	sessionPolicy := []types.PolicyEntry{{PolicyDocument: identity.SessionPolicy}}
	return identityDecision, policy.EvaluateIdentityPolicies(sessionPolicy, reqCtx), true
}

// resourceForAction resolves the ARN action targets and, when that ARN names
// an existing resource, the tags currently stored on it
// — matching AWS's resource-type classification for each IAM API: a List
// action (or any action this doesn't specifically recognize) has no
// resource-level permissions and always evaluates against "*"; an action
// creating a new user/role/OIDC provider evaluates against the
// about-to-be-created resource's ARN, built from the request's own
// Path/Name parameters exactly as the corresponding controller method
// builds it, with no tags (the resource doesn't exist yet — aws:RequestTag
// is the applicable key for a Create action, see addRequestTagContext); an
// action naming an existing user/role by name evaluates against that
// entity's real, currently-stored Arn and Tags (resolved via store, since a
// custom Path means the caller-supplied name alone doesn't determine the
// ARN); an OIDC provider action already carries the exact target ARN as a
// request parameter, and its Tags are resolved via a single store lookup
// alongside it.
//
// A lookup failure (unknown name, or the request simply omits it) resolves
// to ("", nil), which only a wildcard Resource statement matches — the
// request still reaches the controller afterward, which reports the
// specific NoSuchEntity/MissingValue error if authorization happens to pass
// on a wildcard grant, or AccessDenied first if it doesn't.
//
// The store failing to answer is not such a failure and is returned instead.
// Evaluating it as an unresolved resource would stop every Deny scoped to the
// real resource's ARN or conditioned on its tags from matching, while a
// wildcard Allow still would — and the controller may then find the store
// answering again.
func resourceForAction(ctx fiber.Ctx, store iamutil.IdentityStore, action string, oidcPolicy iamutil.OIDCEndpointPolicy) (string, []types.Tag, error) {
	switch action {
	case "CreateUser":
		return newUserResource(ctx), nil, nil
	case "GetUser", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "ListAccessKeys":
		return callerOrNamedUserResource(ctx, store)
	case "DeleteUser", "UpdateUser", "PutUserPolicy", "GetUserPolicy", "DeleteUserPolicy",
		"ListUserPolicies", "ListGroupsForUser", "TagUser", "UntagUser", "ListUserTags":
		return existingUserResource(ctx, store)
	case "GetAccessKeyLastUsed":
		return accessKeyOwnerResource(ctx, store)
	case "CreateRole":
		return newRoleResource(ctx), nil, nil
	case "GetRole", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "DeleteRolePolicy", "ListRolePolicies",
		"ListAttachedRolePolicies", "ListInstanceProfilesForRole", "TagRole", "UntagRole", "ListRoleTags":
		return existingRoleResource(ctx, store)
	case "CreateOpenIDConnectProvider":
		return newOIDCProviderResource(ctx, oidcPolicy), nil, nil
	case "GetOpenIDConnectProvider", "DeleteOpenIDConnectProvider", "AddClientIDToOpenIDConnectProvider",
		"RemoveClientIDFromOpenIDConnectProvider", "UpdateOpenIDConnectProviderThumbprint",
		"TagOpenIDConnectProvider", "UntagOpenIDConnectProvider", "ListOpenIDConnectProviderTags":
		arn, _ := iamutil.RequestParam(ctx, "OpenIDConnectProviderArn")
		if arn == "" {
			return "", nil, nil
		}
		provider, err := store.GetOIDCProvider(ctx.Context(), arn)
		if err != nil {
			return arn, nil, unresolvedResourceErr(err)
		}
		return arn, provider.Tags, nil
	default:
		return "*", nil, nil
	}
}

// unresolvedResourceErr returns nil for a Sender error — the entity does not
// exist, or its name is malformed — which leaves the resource unresolved for
// the controller to report, and err itself for the store failing.
func unresolvedResourceErr(err error) error {
	if iamerr.IsSenderError(err) {
		return nil
	}
	return err
}

func newUserResource(ctx fiber.Ctx) string {
	userName, ok := iamutil.RequestParam(ctx, "UserName")
	if !ok || userName == "" {
		return "*"
	}
	path, ok := iamutil.RequestParam(ctx, "Path")
	if !ok || path == "" {
		path = iamutil.DefaultUserPath
	}
	return iamutil.BuildUserArn(iamutil.DefaultAccountID, path, userName)
}

// existingUserResource resolves UserName to its stored Arn and Tags. An
// empty UserName resolves to ("", nil), the same lookup-failure fallback
// used elsewhere — none of this group's actions actually accept an omitted
// UserName (the controller layer requires it), so this only guards against
// a malformed request reaching here.
func existingUserResource(ctx fiber.Ctx, store iamutil.IdentityStore) (string, []types.Tag, error) {
	userName, ok := iamutil.RequestParam(ctx, "UserName")
	if !ok || userName == "" {
		return "", nil, nil
	}
	user, err := store.GetUser(ctx.Context(), userName)
	if err != nil {
		return "", nil, unresolvedResourceErr(err)
	}
	return user.Arn, user.Tags, nil
}

// callerOrNamedUserResource resolves the target of the actions that accept
// an omitted UserName — GetUser and the four access-key APIs: the named
// user's stored Arn and Tags, or, when UserName is left out, the calling
// user's own Arn and Tags, matching the controllers' (and real IAM's)
// "operate on the caller's own identity" behavior. A caller with no IAM
// user of its own (a session, or root) has nothing to resolve, so it falls
// back to ("", nil), the same lookup-failure fallback used elsewhere.
func callerOrNamedUserResource(ctx fiber.Ctx, store iamutil.IdentityStore) (string, []types.Tag, error) {
	userName, ok := iamutil.RequestParam(ctx, "UserName")
	if !ok || userName == "" {
		identity, _ := httpctx.ContextKeyCallerIdentity.Get(ctx).(types.Identity)
		if identity.User != nil {
			return identity.User.Arn, identity.User.Tags, nil
		}
		return "", nil, nil
	}
	user, err := store.GetUser(ctx.Context(), userName)
	if err != nil {
		return "", nil, unresolvedResourceErr(err)
	}
	return user.Arn, user.Tags, nil
}

// accessKeyOwnerResource resolves GetAccessKeyLastUsed's target: unlike the
// rest of this group, the request carries no UserName at all, only the
// AccessKeyId being queried, so the resource-level check is against the IAM
// user that owns that key, matching real IAM's resource-type classification
// for this action.
func accessKeyOwnerResource(ctx fiber.Ctx, store iamutil.IdentityStore) (string, []types.Tag, error) {
	accessKeyID, ok := iamutil.RequestParam(ctx, "AccessKeyId")
	if !ok || accessKeyID == "" {
		return "", nil, nil
	}
	user, err := store.GetUserByAccessKeyID(ctx.Context(), accessKeyID)
	if err != nil {
		return "", nil, unresolvedResourceErr(err)
	}
	return user.Arn, user.Tags, nil
}

// updateUserTargetResource resolves the destination ARN an UpdateUser
// request would relocate UserName to, so the caller for a rename/path-move
// can be required to hold permission on the target object as well as the
// source (matching the UpdateUser API's documented requirement). It returns
// "" when the request doesn't actually relocate the user (neither NewPath
// nor NewUserName supplied) or when the source user can't be resolved, the
// same fallback used elsewhere when a lookup fails.
func updateUserTargetResource(ctx fiber.Ctx, store iamutil.IdentityStore) (string, error) {
	newPath, _ := iamutil.RequestParam(ctx, "NewPath")
	newUserName, _ := iamutil.RequestParam(ctx, "NewUserName")
	if newPath == "" && newUserName == "" {
		return "", nil
	}
	userName, ok := iamutil.RequestParam(ctx, "UserName")
	if !ok || userName == "" {
		return "", nil
	}
	user, err := store.GetUser(ctx.Context(), userName)
	if err != nil {
		return "", unresolvedResourceErr(err)
	}
	finalPath := user.Path
	if newPath != "" {
		finalPath = newPath
	}
	finalUserName := user.UserName
	if newUserName != "" {
		finalUserName = newUserName
	}
	return iamutil.BuildUserArn(iamutil.DefaultAccountID, finalPath, finalUserName), nil
}

func newRoleResource(ctx fiber.Ctx) string {
	roleName, ok := iamutil.RequestParam(ctx, "RoleName")
	if !ok || roleName == "" {
		return "*"
	}
	path, ok := iamutil.RequestParam(ctx, "Path")
	if !ok || path == "" {
		path = iamutil.DefaultUserPath
	}
	return iamutil.BuildRoleArn(iamutil.DefaultAccountID, path, roleName)
}

func existingRoleResource(ctx fiber.Ctx, store iamutil.IdentityStore) (string, []types.Tag, error) {
	roleName, ok := iamutil.RequestParam(ctx, "RoleName")
	if !ok || roleName == "" {
		return "*", nil, nil
	}
	role, err := store.GetRole(ctx.Context(), roleName)
	if err != nil {
		return "", nil, unresolvedResourceErr(err)
	}
	return role.Arn, role.Tags, nil
}

// newOIDCProviderResource builds the ARN of the provider a
// CreateOpenIDConnectProvider request would create, canonicalizing the Url
// exactly as the controller will. oidcPolicy must therefore be the same one
// the controller holds: a Url the controller would accept but this rejects
// resolves to "", which only a wildcard Resource statement matches.
func newOIDCProviderResource(ctx fiber.Ctx, oidcPolicy iamutil.OIDCEndpointPolicy) string {
	rawURL, ok := iamutil.RequestParam(ctx, "Url")
	if !ok || rawURL == "" {
		return "*"
	}
	url, err := iamutil.ValidateOIDCProviderURL(rawURL, oidcPolicy)
	if err != nil {
		return ""
	}
	return iamutil.BuildOIDCProviderArn(iamutil.DefaultAccountID, url)
}

// requestConditionContext builds the "aws:<GlobalKey>"-keyed context a
// statement's Condition block is evaluated against: aws:CurrentTime and
// aws:EpochTime (the request's evaluation time, always available - needed
// for Date/Numeric time-based conditions to be usable at all), aws:SourceIp
// (the caller's address), aws:SecureTransport (whether the connection is
// TLS - AWS documents this key as present on every request, not just TLS
// ones), and — for a non-root identity — aws:PrincipalArn, aws:PrincipalAccount
// (this gateway is single-account, so it's always DefaultAccountID), and
// aws:userid together with, for a long-term user only, aws:username (AWS
// sets both simultaneously for an IAM user principal; a session has no
// aws:username, only aws:userid in IAM's own "<RoleID>:<RoleSessionName>"
// form), and for a session only, aws:TokenIssueTime, when its credentials
// were issued. For the three actions that accept a Tags parameter at creation
// time, aws:RequestTag/<key> (one per supplied tag) and aws:TagKeys (every
// supplied key) are populated the same way the controller itself parses
// Tags, so a tag-scoped Condition is enforceable against the resource about
// to be created.
//
// resourceTags are the tags currently stored on the resource
// resourceForAction resolved, if any — populated as both iam:ResourceTag/<key>
// (IAM's own documented resource-tag key) and aws:ResourceTag/<key> (the
// generic cross-service key AWS also exposes for a tagged resource), so a
// Condition written against either form sees the resource's real tags
// instead of always evaluating as absent. aws:PrincipalTag/<key> is
// populated from the caller's own tags: the User's, for a long-term user, or
// the assumed Role's, for a session (AWS's own behavior when no session
// tags were supplied at AssumeRole time — this gateway has no session-tag
// parameter, so the role's tags are the session's tags for its whole
// lifetime).
func requestConditionContext(ctx fiber.Ctx, identity types.Identity, action string, resourceTags []types.Tag) map[string][]string {
	condCtx := map[string][]string{}
	now := time.Now().UTC()
	condCtx["aws:CurrentTime"] = []string{now.Format(time.RFC3339)}
	condCtx["aws:EpochTime"] = []string{strconv.FormatInt(now.Unix(), 10)}
	condCtx["aws:SecureTransport"] = []string{strconv.FormatBool(ctx.Secure())}
	if ip := ctx.IP(); ip != "" {
		condCtx["aws:SourceIp"] = []string{ip}
	}
	maps.Copy(condCtx, IdentityConditionContext(identity))

	for _, tag := range resourceTags {
		condCtx["iam:ResourceTag/"+tag.Key] = []string{tag.Value}
		condCtx["aws:ResourceTag/"+tag.Key] = []string{tag.Value}
	}

	switch action {
	case "CreateUser", "CreateRole", "TagUser", "TagRole":
		addRequestTagContext(condCtx, ctx, iamutil.TagKeysFolded)
	case "CreateOpenIDConnectProvider", "TagOpenIDConnectProvider":
		addRequestTagContext(condCtx, ctx, iamutil.TagKeysExact)
	case "UntagUser", "UntagRole", "UntagOpenIDConnectProvider":
		addTagKeysContext(condCtx, ctx)
	}

	return condCtx
}

// IdentityConditionContext builds the condition keys that describe *who* is
// calling — as opposed to the request-derived keys (time, source IP,
// transport) that its callers add around it.
//
// Splitting these out is what lets the standalone-IAM private
// evaluate-policy endpoint serve the S3 gateway: the gateway knows the
// request but not the identity behind the access key, so it sends only the
// request-derived keys and this side fills in the rest from the identity it
// resolved. The gateway is never trusted to supply these keys itself, even
// though it authenticates as root.
func IdentityConditionContext(identity types.Identity) map[string][]string {
	condCtx := map[string][]string{}
	if arn := PrincipalConditionArn(identity); arn != "" {
		condCtx["aws:PrincipalArn"] = []string{arn}
	}
	// aws:PrincipalAccount describes the caller's account rather than the
	// caller, so it is set for any non-root identity — deliberately not
	// keyed off aws:PrincipalArn above, which answers a different question
	// and could in principle come back empty for an identity that still has
	// an account.
	switch {
	case identity.User != nil:
		condCtx["aws:PrincipalAccount"] = []string{iamutil.DefaultAccountID}
		condCtx["aws:PrincipalType"] = []string{"User"}
		condCtx["aws:username"] = []string{identity.User.UserName}
		condCtx["aws:userid"] = []string{identity.User.UserID}
		addPrincipalTagContext(condCtx, identity.User.Tags)
	case identity.Session != nil:
		condCtx["aws:PrincipalAccount"] = []string{iamutil.DefaultAccountID}
		condCtx["aws:PrincipalType"] = []string{"AssumedRole"}
		condCtx["aws:userid"] = []string{identity.Session.RoleID + ":" + identity.Session.RoleSessionName}
		// Only temporary credentials have an issue time: a long-term user
		// and root leave the key absent, as on AWS.
		condCtx[condition.TokenIssueTimeKey] = []string{condition.TokenIssueTimeValue(identity.Session.CreateDate)}
		if identity.Role != nil {
			addPrincipalTagContext(condCtx, identity.Role.Tags)
		}
	}
	return condCtx
}

// IdentityConditionKeyPrefixes lists the condition-key namespaces that
// describe the caller or the resource, and that therefore only the IAM
// service may populate. handleEvaluatePolicy strips every one of them from
// a gateway-supplied context before overlaying its own — an
// override-on-collision merge would leave any key the service happens *not*
// to set (aws:PrincipalTag/x for an untagged role, say) under the
// gateway's control, which is exactly what a StringNotEquals-guarded Allow
// keys off.
var IdentityConditionKeyPrefixes = []string{
	"aws:PrincipalArn",
	"aws:PrincipalAccount",
	"aws:PrincipalType",
	"aws:username",
	"aws:userid",
	condition.TokenIssueTimeKey,
	"aws:PrincipalTag/",
	"aws:ResourceTag/",
	"iam:ResourceTag/",
	"aws:RequestTag/",
	"aws:TagKeys",
}

// addPrincipalTagContext populates aws:PrincipalTag/<key> from tags, the
// calling principal's own tags.
func addPrincipalTagContext(condCtx map[string][]string, tags []types.Tag) {
	for _, tag := range tags {
		condCtx["aws:PrincipalTag/"+tag.Key] = []string{tag.Value}
	}
}

// addRequestTagContext populates aws:RequestTag/<key> and aws:TagKeys from
// the request's Tags parameter, parsed the same way the controller parses it
// for the actual create or tag call. A parse failure (e.g. a malformed tag)
// is left unpopulated rather than surfaced here — the controller performs
// the same parse independently and will reject the request with the
// specific tag-validation error afterward, so no write can succeed with
// tags that silently evaded a tag-scoped Condition.
func addRequestTagContext(condCtx map[string][]string, ctx fiber.Ctx, keyCase iamutil.TagKeyCase) {
	tags, err := iamutil.ParseTags(ctx, keyCase)
	if err != nil || len(tags) == 0 {
		return
	}
	keys := make([]string, 0, len(tags))
	for _, tag := range tags {
		condCtx["aws:RequestTag/"+tag.Key] = []string{tag.Value}
		keys = append(keys, tag.Key)
	}
	condCtx["aws:TagKeys"] = keys
}

// addTagKeysContext populates aws:TagKeys from the request's TagKeys
// parameter. The untag actions supply keys without values, so aws:TagKeys
// is the only tag key they can be scoped by
func addTagKeysContext(condCtx map[string][]string, ctx fiber.Ctx) {
	keys, err := iamutil.ParseTagKeys(ctx)
	if err != nil || len(keys) == 0 {
		return
	}
	condCtx["aws:TagKeys"] = keys
}

// CallerArn identifies identity the way real IAM error messages do: the
// user's own Arn, or the assumed-role session Arn.
func CallerArn(identity types.Identity) string {
	if identity.Session != nil {
		return iamutil.BuildAssumedRoleArn(iamutil.DefaultAccountID, identity.Session.RoleName, identity.Session.RoleSessionName)
	}
	if identity.User != nil {
		return identity.User.Arn
	}
	return ""
}

// PrincipalConditionArn identifies identity the way the aws:PrincipalArn
// condition key does, which is not the way an error message does: for a
// session it is the assumed *role's* ARN, not the session's own. A
// Condition on aws:PrincipalArn therefore applies to every session of a
// role and can never single one out — aws:userid, which carries
// <role id>:<session name>, is the key that can.
func PrincipalConditionArn(identity types.Identity) string {
	if identity.Session != nil {
		return identity.Session.RoleArn
	}
	if identity.User != nil {
		return identity.User.Arn
	}
	return ""
}
