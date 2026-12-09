// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package iamutil

import (
	"context"
	"errors"
	"time"

	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sigv4auth"
)

// ErrIdentityNotFound and ErrInvalidSessionToken are returned by
// ResolveSessionByToken and ResolveUserIdentity, and ErrSessionExpired by
// ResolveSessionByToken alone, so a caller that needs to know *which*
// failure occurred — the standalone-IAM private endpoints, which the S3
// gateway turns into S3's own InvalidAccessKeyId, InvalidToken and
// ExpiredToken — can distinguish them.
//
// The public IAM control plane deliberately collapses the first two into a
// single InvalidClientTokenId: an unauthenticated caller must not learn
// whether an access key exists. An expired session is told so, with STS's
// ExpiredToken, as AWS does: only a caller holding the session's token can
// get that answer, so it reveals nothing to anyone else.
//
// They describe the credential, never the store: a store that fails to answer
// is passed through as the error it is, and renders as a 5xx the client
// retries.
var (
	ErrIdentityNotFound    = errors.New("identity not found")
	ErrInvalidSessionToken = errors.New("invalid session token")
	ErrSessionExpired      = errors.New("session expired")
)

// ErrSessionNotFound is returned by IdentityStore.GetSession when
// accessKeyID names no session the store still keeps a record of.
var ErrSessionNotFound = errors.New("iamapi: session not found")

// IdentityStore resolves an access key id to the session or long-term user
// that owns it, and resolves named resources for policy evaluation.
// storage.Storer satisfies this directly.
//
// GetSession also returns a session that has expired, for as long as the
// store keeps its record, so that a request made with it can be told it has
// expired. Every caller checks the session's Expiration itself
// (types.Session.ActiveAt).
//
// A lookup that finds nothing is reported as ErrSessionNotFound by
// GetSession and as an iamerr NoSuchEntity error (iamerr.IsNoSuchEntity) by
// the others. Any other error means the store could not answer and must
// never be read as the entity not existing.
type IdentityStore interface {
	GetSession(ctx context.Context, accessKeyID string) (*types.Session, error)
	GetRole(ctx context.Context, roleName string) (*types.Role, error)
	GetUserByAccessKeyID(ctx context.Context, accessKeyID string) (*types.User, error)
	GetUser(ctx context.Context, username string) (*types.User, error)
	GetOIDCProvider(ctx context.Context, arn string) (*types.OIDCProvider, error)
	RecordAccessKeyUsage(ctx context.Context, accessKeyID, service, region string, when time.Time) error
	RecordRoleUsage(ctx context.Context, roleName, region string, when time.Time) error
}

// ResolveSessionByToken resolves a temporary (ASIA…) access key to the
// session that owns it, requiring token to match the session's stored
// SessionToken. The empty-token rejection and the constant-time comparison
// both live here rather than in any caller: this is the only function that
// may turn a session access key id into a secret, so no caller can be
// written that skips them.
//
// It does not itself verify a SigV4 signature — request-pipeline callers do
// that next, so a stolen or guessed access key id plus token is never
// sufficient on its own.
//
// A session that has expired, presented with its own token, is
// ErrSessionExpired for as long as the store keeps its record (see
// IdentityStore.GetSession), and ErrIdentityNotFound after that. AWS
// checks a token's expiry before the access key and the signature that go
// with it, and before whether the session's role still exists, so an
// expired session of a deleted role is ErrSessionExpired, and a request with
// a wrong signature gets ExpiredToken too, which it does here since the
// signature is checked only after this returns. AWS
// also answers ExpiredToken for an expired token presented with some other
// access key, which needs a token that carries its own expiry; here a token
// is only compared against the record of the session the access key names,
// so that case is ErrInvalidSessionToken or ErrIdentityNotFound.
func ResolveSessionByToken(ctx context.Context, store IdentityStore, accessKeyID, token string) (*types.Identity, string, error) {
	// No token means there is nothing to resolve the access key against, so
	// the key is reported as simply not existing rather than as a bad token
	// — matching real S3, which answers InvalidAccessKeyId for a temporary
	// access key presented with no X-Amz-Security-Token, and InvalidToken
	// only once a token is actually present and wrong.
	if token == "" {
		return nil, "", ErrIdentityNotFound
	}

	session, err := store.GetSession(ctx, accessKeyID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil, "", ErrIdentityNotFound
		}
		return nil, "", err
	}

	// The token is compared first, so that only a caller holding it learns
	// that the session has expired.
	if !sigv4auth.SecureCompare(token, session.SessionToken) {
		return nil, "", ErrInvalidSessionToken
	}

	if !session.ActiveAt(time.Now().UTC()) {
		return nil, "", ErrSessionExpired
	}

	role, err := SessionRole(ctx, store, session)
	if err != nil {
		return nil, "", err
	}

	identity := &types.Identity{
		Session:          session,
		Role:             role,
		IdentityPolicies: role.Policies.Inline,
		SessionPolicy:    session.Policy,
	}
	return identity, session.SecretAccessKey, nil
}

// SessionRole returns the role session was minted against, or
// ErrIdentityNotFound once that role is gone: a session lives only as long
// as its role. After a role is deleted, real AWS stops accepting its
// sessions' access keys anywhere — S3 answers InvalidAccessKeyId and STS and
// IAM answer InvalidClientTokenId, the same as for a key that never existed,
// and before checking the signature — so here too, a session whose role is
// gone has an access key that does not exist. Letting it authenticate
// without its role would leave a credential that a bucket policy naming the
// role's ARN still lets in.
//
// The role must also still be the *same* one: its RoleID and Arn must match
// the ones captured in the session. A role deleted and recreated under the
// same name gets a new RoleID, and AWS does not bring the old role's
// sessions back for it.
//
// A store that cannot answer is not the role being gone: its error is
// passed through as the failure it is.
func SessionRole(ctx context.Context, store IdentityStore, session *types.Session) (*types.Role, error) {
	role, err := store.GetRole(ctx, session.RoleName)
	if err != nil {
		if iamerr.IsNoSuchEntity(err) {
			return nil, ErrIdentityNotFound
		}
		return nil, err
	}
	if role.RoleID != session.RoleID || role.Arn != session.RoleArn {
		return nil, ErrIdentityNotFound
	}
	return role, nil
}

// ResolveUserIdentity resolves accessKeyID to its long-term (AKIA…) IAM user
// and secret, reporting the ErrIdentityNotFound/ErrInvalidSessionToken
// sentinels rather than an opaque API error — callers on the public control
// plane that want the opaque error do that translation themselves.
//
// Temporary (ASIA…) session access keys are rejected here: resolving one
// safely requires validating its security token, which this function has no
// parameter for. A caller that can supply a token uses ResolveSessionByToken
// instead. Silently resolving a session's secret from its access key id
// alone, with no token check at all, would let anyone who merely knows the
// id impersonate the session.
func ResolveUserIdentity(ctx context.Context, store IdentityStore, accessKeyID string) (*types.Identity, string, error) {
	if sigv4auth.IsTempAccessKeyID(accessKeyID) {
		return nil, "", ErrInvalidSessionToken
	}

	user, err := store.GetUserByAccessKeyID(ctx, accessKeyID)
	if err != nil {
		if iamerr.IsNoSuchEntity(err) {
			return nil, "", ErrIdentityNotFound
		}
		return nil, "", err
	}

	var keyEntry *types.AccessKeyEntry
	for i := range user.AccessKeys {
		if user.AccessKeys[i].AccessKeyId == accessKeyID {
			keyEntry = &user.AccessKeys[i]
			break
		}
	}
	if keyEntry == nil || keyEntry.Status != AccessKeyStatusActive {
		return nil, "", ErrIdentityNotFound
	}

	identity := &types.Identity{
		User:             user,
		IdentityPolicies: user.Policies.Inline,
	}
	return identity, keyEntry.SecretAccessKey, nil
}
