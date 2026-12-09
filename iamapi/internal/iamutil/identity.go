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

	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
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
// accessKeyID names no session the store still keeps a record of. A
// stateless session never has a record, so its access key is always
// reported this way: only its token resolves it.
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

// ResolveSessionByToken resolves a temporary (ASIA…) access key and the
// session token presented with it to the session they belong to. The
// empty-token rejection and the token check both live here rather than in
// any caller: this is the only function that may turn a session access key
// id into a secret, so no caller can be written that skips them.
//
// It does not itself verify a SigV4 signature — request-pipeline callers do
// that next, so a stolen or guessed access key id plus token is never
// sufficient on its own.
//
// The token says which kind of session it belongs to (see
// sessiontoken.IsSealed), and each kind is resolved its own way, never the
// other's: a sealed token is opened with keys and never looked up in store,
// and any other token is compared with the session store holds and never
// opened. So a token of one kind cannot pass for the other, and the service
// accepts both kinds whichever kind it is issuing. keys is nil when the
// service has none, and no sealed token is valid then.
//
// Whatever kind it is, a session resolves only while its role exists and is
// still the role it was minted against (see SessionRole), which is read
// from store every time.
//
// The checks run in the order AWS applies them, which decides the error for
// a request failing several: the token, then the session's expiry, then the
// access key, then the role. AWS checks all of these before the signature,
// so a request with a wrong signature gets these errors too, which it does
// here since the signature is checked only after this returns.
//
// A sealed token carries everything needed to follow that order exactly. A
// token that is not one of keys' is ErrInvalidSessionToken, whatever the
// access key. An expired one is ErrSessionExpired for as long as its key is
// loaded, with any access key and although its role may be gone. A valid
// one presented with an access key other than its own is
// ErrIdentityNotFound.
//
// A stored session can only be found by its access key, so for one the
// access key comes first: one that names no session is ErrIdentityNotFound
// whatever the token, and a token that is not the session's is
// ErrInvalidSessionToken. The session's own token is ErrSessionExpired once
// the session has expired, for as long as the store keeps its record (see
// IdentityStore.GetSession), and ErrIdentityNotFound after that.
func ResolveSessionByToken(ctx context.Context, store IdentityStore, keys *sessiontoken.Keyring, accessKeyID, token string) (*types.Identity, string, error) {
	// No token means there is nothing to resolve the access key against, so
	// the key is reported as simply not existing rather than as a bad token
	// — matching real S3, which answers InvalidAccessKeyId for a temporary
	// access key presented with no X-Amz-Security-Token, and InvalidToken
	// only once a token is actually present and wrong.
	if token == "" {
		return nil, "", ErrIdentityNotFound
	}

	var session *types.Session
	var err error
	if sessiontoken.IsSealed(token) {
		session, err = sealedSession(keys, accessKeyID, token)
	} else {
		session, err = storedSession(ctx, store, accessKeyID, token)
	}
	if err != nil {
		return nil, "", err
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

// sealedSession returns the unexpired session sealed in token, which
// accessKeyID must be the access key of.
func sealedSession(keys *sessiontoken.Keyring, accessKeyID, token string) (*types.Session, error) {
	if keys == nil {
		debuglogger.Logf("sealed session token presented with access key %q, and no session token keys are loaded", accessKeyID)
		return nil, ErrInvalidSessionToken
	}
	session, err := keys.Open(token)
	if err != nil {
		// A token sealed with a key that is not loaded shows up here, which
		// is what an instance left out of a key rotation looks like.
		debuglogger.Logf("session token presented with access key %q refused: %v", accessKeyID, err)
		return nil, ErrInvalidSessionToken
	}

	if !session.ActiveAt(time.Now().UTC()) {
		return nil, ErrSessionExpired
	}
	// The token is valid, so its holder may learn that it belongs to another
	// access key. The comparison is constant-time all the same, as every
	// comparison of a credential here is.
	if !sigv4auth.SecureCompare(accessKeyID, session.AccessKeyId) {
		return nil, ErrIdentityNotFound
	}
	return session, nil
}

// storedSession returns the unexpired session store holds for accessKeyID,
// which token must be the token of.
func storedSession(ctx context.Context, store IdentityStore, accessKeyID, token string) (*types.Session, error) {
	session, err := store.GetSession(ctx, accessKeyID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil, ErrIdentityNotFound
		}
		return nil, err
	}

	// The token is compared first, so that only a caller holding it learns
	// that the session has expired.
	if !sigv4auth.SecureCompare(token, session.SessionToken) {
		return nil, ErrInvalidSessionToken
	}

	if !session.ActiveAt(time.Now().UTC()) {
		return nil, ErrSessionExpired
	}
	return session, nil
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
