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
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
)

var errStoreDown = errors.New("503 Service Unavailable: Vault is sealed")

// fakeIdentityStore answers only the lookups the resolvers make; the embedded
// nil IdentityStore panics on any other, so a resolver reaching for something
// unexpected fails loudly.
type fakeIdentityStore struct {
	IdentityStore

	user       *types.User
	userErr    error
	session    *types.Session
	sessionErr error
	role       *types.Role
	roleErr    error
}

func (f fakeIdentityStore) GetUserByAccessKeyID(context.Context, string) (*types.User, error) {
	return f.user, f.userErr
}

// GetSession returns the session as it is, expired or not, as a store does
// while it keeps an expired session's record.
func (f fakeIdentityStore) GetSession(context.Context, string) (*types.Session, error) {
	return f.session, f.sessionErr
}

func (f fakeIdentityStore) GetRole(context.Context, string) (*types.Role, error) {
	return f.role, f.roleErr
}

func TestResolveUserIdentity(t *testing.T) {
	const accessKeyID = "AKIAALICE"

	userWithKeyStatus := func(status string) *types.User {
		return &types.User{
			UserName:   "alice",
			AccessKeys: []types.AccessKeyEntry{{AccessKeyId: accessKeyID, SecretAccessKey: "alicesecret", Status: status}},
		}
	}

	tests := []struct {
		name    string
		store   fakeIdentityStore
		wantErr error
	}{
		{name: "active key resolves", store: fakeIdentityStore{user: userWithKeyStatus(AccessKeyStatusActive)}},
		{name: "unknown key", store: fakeIdentityStore{userErr: iamerr.NoSuchEntityAccessKey(accessKeyID)}, wantErr: ErrIdentityNotFound},
		{name: "inactive key", store: fakeIdentityStore{user: userWithKeyStatus("Inactive")}, wantErr: ErrIdentityNotFound},
		{name: "store failure", store: fakeIdentityStore{userErr: errStoreDown}, wantErr: errStoreDown},
		// Only a NoSuchEntity answer means the key is absent: any other
		// iamerr error is the store failing in its own words.
		{name: "store failure with an API error", store: fakeIdentityStore{userErr: iamerr.GetAPIError(iamerr.ErrInternalFailure)}, wantErr: iamerr.GetAPIError(iamerr.ErrInternalFailure)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, secret, err := ResolveUserIdentity(context.Background(), tt.store, accessKeyID)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("ResolveUserIdentity() error = %v", err)
				}
				if identity.User == nil || secret != "alicesecret" {
					t.Fatalf("ResolveUserIdentity() = %+v, %q", identity, secret)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ResolveUserIdentity() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != ErrIdentityNotFound && errors.Is(err, ErrIdentityNotFound) {
				t.Fatalf("ResolveUserIdentity() reported a store failure as a missing identity: %v", err)
			}
		})
	}
}

func TestResolveSessionByToken(t *testing.T) {
	const (
		accessKeyID = "ASIASESSION"
		token       = "session-token"
	)

	session := &types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: "sessionsecret",
		SessionToken:    token,
		RoleName:        "reader",
		RoleID:          "AROAREADER",
		RoleArn:         "arn:aws:iam::000000000000:role/reader",
		Expiration:      time.Now().Add(time.Hour),
	}
	role := &types.Role{
		RoleName: "reader",
		RoleID:   session.RoleID,
		Arn:      session.RoleArn,
		Policies: types.Policies{Inline: []types.PolicyEntry{{PolicyName: "P"}}},
	}
	expired := *session
	expired.Expiration = time.Now().Add(-time.Second)

	tests := []struct {
		name    string
		store   fakeIdentityStore
		token   string
		wantErr error
	}{
		{name: "resolves with its role", store: fakeIdentityStore{session: session, role: role}, token: token},
		{name: "no token", store: fakeIdentityStore{session: session, role: role}, token: "", wantErr: ErrIdentityNotFound},
		{name: "unknown session, or one no longer kept", store: fakeIdentityStore{sessionErr: ErrSessionNotFound}, token: token, wantErr: ErrIdentityNotFound},
		// AWS answers an expired token with ExpiredToken before it looks at
		// anything else about the request.
		{name: "expired session", store: fakeIdentityStore{session: &expired, role: role}, token: token, wantErr: ErrSessionExpired},
		// Only its own token tells a caller the session has expired.
		{name: "expired session, wrong token", store: fakeIdentityStore{session: &expired, role: role}, token: "other", wantErr: ErrInvalidSessionToken},
		{name: "expired session, no token", store: fakeIdentityStore{session: &expired, role: role}, token: "", wantErr: ErrIdentityNotFound},
		{name: "session store failure", store: fakeIdentityStore{sessionErr: errStoreDown}, token: token, wantErr: errStoreDown},
		{name: "wrong token", store: fakeIdentityStore{session: session, role: role}, token: "other", wantErr: ErrInvalidSessionToken},
		// A session lives only as long as its role: once the role is gone,
		// the session's access key no longer exists, as on AWS.
		{name: "role deleted", store: fakeIdentityStore{session: session, roleErr: iamerr.NoSuchEntityRole("reader")}, token: token, wantErr: ErrIdentityNotFound},
		{name: "role recreated under the same name", store: fakeIdentityStore{session: session, role: &types.Role{RoleName: "reader", RoleID: "AROAOTHER", Arn: session.RoleArn}}, token: token, wantErr: ErrIdentityNotFound},
		{name: "role found under a different arn", store: fakeIdentityStore{session: session, role: &types.Role{RoleName: "reader", RoleID: session.RoleID, Arn: "arn:aws:iam::000000000000:role/other/reader"}}, token: token, wantErr: ErrIdentityNotFound},
		// AWS reports an expired session as expired whatever became of its
		// role, and so the role is not looked at: a store that cannot read
		// it does not get in the way either.
		{name: "expired session, role deleted", store: fakeIdentityStore{session: &expired, roleErr: iamerr.NoSuchEntityRole("reader")}, token: token, wantErr: ErrSessionExpired},
		{name: "expired session, role recreated under the same name", store: fakeIdentityStore{session: &expired, role: &types.Role{RoleName: "reader", RoleID: "AROAOTHER", Arn: session.RoleArn}}, token: token, wantErr: ErrSessionExpired},
		{name: "expired session, role store failure", store: fakeIdentityStore{session: &expired, roleErr: errStoreDown}, token: token, wantErr: ErrSessionExpired},
		// A wrong token is reported as such whatever became of the role.
		{name: "wrong token, role deleted", store: fakeIdentityStore{session: session, roleErr: iamerr.NoSuchEntityRole("reader")}, token: "other", wantErr: ErrInvalidSessionToken},
		// A role the store could not read is not a role that is gone.
		{name: "role store failure", store: fakeIdentityStore{session: session, roleErr: errStoreDown}, token: token, wantErr: errStoreDown},
	}
	// A stored session resolves the same way whether or not the service
	// holds session token keys.
	keyrings := map[string]*sessiontoken.Keyring{"no keys": nil, "keys loaded": newTestKeyring(t)}
	for keyringName, keys := range keyrings {
		for _, tt := range tests {
			t.Run(keyringName+"/"+tt.name, func(t *testing.T) {
				identity, secret, err := ResolveSessionByToken(context.Background(), tt.store, keys, accessKeyID, tt.token)
				if tt.wantErr != nil {
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("ResolveSessionByToken() error = %v, want %v", err, tt.wantErr)
					}
					if tt.wantErr != ErrIdentityNotFound && errors.Is(err, ErrIdentityNotFound) {
						t.Fatalf("ResolveSessionByToken() reported a store failure as a missing identity: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("ResolveSessionByToken() error = %v", err)
				}
				if identity.Session == nil || secret != "sessionsecret" {
					t.Fatalf("ResolveSessionByToken() = %+v, %q", identity, secret)
				}
				if identity.Role != role || len(identity.IdentityPolicies) != 1 {
					t.Fatalf("ResolveSessionByToken() role = %+v, policies = %+v, want the session's role and its policies", identity.Role, identity.IdentityPolicies)
				}
			})
		}
	}
}

// newTestKeyring returns a keyring holding one new key.
func newTestKeyring(t *testing.T) *sessiontoken.Keyring {
	t.Helper()
	keys, _ := newReloadableKeyring(t)
	return keys
}

// newReloadableKeyring returns a keyring holding one new key, and the key
// file it reads on Reload, for a test to rewrite.
func newReloadableKeyring(t *testing.T) (*sessiontoken.Keyring, *string) {
	t.Helper()
	file := newTestKey(t)
	keys, err := sessiontoken.NewKeyring(func() ([]byte, error) { return []byte(file), nil })
	if err != nil {
		t.Fatal(err)
	}
	return keys, &file
}

func newTestKey(t *testing.T) string {
	t.Helper()
	key, err := sessiontoken.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key + "\n"
}

// TestResolveSessionByTokenSealed covers a stateless session, which is
// sealed in its token and has no record in the store.
func TestResolveSessionByTokenSealed(t *testing.T) {
	const accessKeyID = "ASIASESSION"

	// The store is asked for the role and never for the session: any lookup
	// of one fails the case with this error.
	errLookedUp := errors.New("a sealed session token was looked up in the store")

	keys, otherKeys := newTestKeyring(t), newTestKeyring(t)
	now := time.Now().UTC().Truncate(time.Second)
	session := types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: "sessionsecret",
		RoleName:        "reader",
		RoleID:          "AROAREADER",
		RoleArn:         "arn:aws:iam::000000000000:role/team/reader",
		RoleSessionName: "s",
		CreateDate:      now,
		Expiration:      now.Add(time.Hour),
		Policy:          `{"Version":"2012-10-17","Statement":[]}`,
	}
	expired := session
	expired.CreateDate, expired.Expiration = now.Add(-2*time.Hour), now.Add(-time.Second)

	seal := func(keys *sessiontoken.Keyring, session types.Session) string {
		t.Helper()
		token, err := keys.Seal(session, 0)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token, expiredToken := seal(keys, session), seal(keys, expired)
	// One character changed in the middle of the ciphertext.
	tampered := []byte(token)
	if i := len(tampered) / 2; tampered[i] == 'A' {
		tampered[i] = 'B'
	} else {
		tampered[i] = 'A'
	}

	role := &types.Role{
		RoleName: "reader",
		RoleID:   session.RoleID,
		Arn:      session.RoleArn,
		Policies: types.Policies{Inline: []types.PolicyEntry{{PolicyName: "P"}}},
	}
	withRole := fakeIdentityStore{sessionErr: errLookedUp, role: role}
	roleDeleted := fakeIdentityStore{sessionErr: errLookedUp, roleErr: iamerr.NoSuchEntityRole("reader")}

	tests := []struct {
		name        string
		keys        *sessiontoken.Keyring
		store       fakeIdentityStore
		accessKeyID string
		token       string
		wantErr     error
	}{
		{name: "resolves with its role", keys: keys, store: withRole, accessKeyID: accessKeyID, token: token},

		// The token is checked first, whatever the access key and the role.
		{name: "changed token", keys: keys, store: withRole, accessKeyID: accessKeyID, token: string(tampered), wantErr: ErrInvalidSessionToken},
		{name: "truncated token", keys: keys, store: withRole, accessKeyID: accessKeyID, token: token[:len(token)-4], wantErr: ErrInvalidSessionToken},
		{name: "marker alone", keys: keys, store: withRole, accessKeyID: accessKeyID, token: sessiontoken.Prefix, wantErr: ErrInvalidSessionToken},
		{name: "another format version", keys: keys, store: withRole, accessKeyID: accessKeyID, token: "vgw2." + token[len(sessiontoken.Prefix):], wantErr: ErrInvalidSessionToken},
		{name: "token of a key that is not loaded", keys: otherKeys, store: withRole, accessKeyID: accessKeyID, token: token, wantErr: ErrInvalidSessionToken},
		{name: "expired token of a key that is not loaded", keys: otherKeys, store: withRole, accessKeyID: accessKeyID, token: expiredToken, wantErr: ErrInvalidSessionToken},
		{name: "no keys loaded", keys: nil, store: withRole, accessKeyID: accessKeyID, token: token, wantErr: ErrInvalidSessionToken},
		{name: "changed token, another access key, role deleted", keys: keys, store: roleDeleted, accessKeyID: "ASIAOTHER", token: string(tampered), wantErr: ErrInvalidSessionToken},

		// Then the expiry: AWS tells the holder of an expired token that it
		// has expired whatever access key came with it and whatever became
		// of the role, which is not looked at.
		{name: "expired session", keys: keys, store: withRole, accessKeyID: accessKeyID, token: expiredToken, wantErr: ErrSessionExpired},
		{name: "expired session, another access key", keys: keys, store: withRole, accessKeyID: "ASIAOTHER", token: expiredToken, wantErr: ErrSessionExpired},
		{name: "expired session, role deleted", keys: keys, store: roleDeleted, accessKeyID: accessKeyID, token: expiredToken, wantErr: ErrSessionExpired},
		{name: "expired session, role store failure", keys: keys, store: fakeIdentityStore{sessionErr: errLookedUp, roleErr: errStoreDown}, accessKeyID: accessKeyID, token: expiredToken, wantErr: ErrSessionExpired},

		// Then the access key the token is bound to.
		{name: "another access key", keys: keys, store: withRole, accessKeyID: "ASIAOTHER", token: token, wantErr: ErrIdentityNotFound},
		{name: "a long-term access key", keys: keys, store: withRole, accessKeyID: "AKIAALICE", token: token, wantErr: ErrIdentityNotFound},
		{name: "another access key, role store failure", keys: keys, store: fakeIdentityStore{sessionErr: errLookedUp, roleErr: errStoreDown}, accessKeyID: "ASIAOTHER", token: token, wantErr: ErrIdentityNotFound},

		// Then the role, read from the store on every request: what the
		// token says about it is only what to compare the role with.
		{name: "role deleted", keys: keys, store: roleDeleted, accessKeyID: accessKeyID, token: token, wantErr: ErrIdentityNotFound},
		{name: "role recreated under the same name", keys: keys, store: fakeIdentityStore{sessionErr: errLookedUp, role: &types.Role{RoleName: "reader", RoleID: "AROAOTHER", Arn: session.RoleArn}}, accessKeyID: accessKeyID, token: token, wantErr: ErrIdentityNotFound},
		{name: "role found under a different arn", keys: keys, store: fakeIdentityStore{sessionErr: errLookedUp, role: &types.Role{RoleName: "reader", RoleID: session.RoleID, Arn: "arn:aws:iam::000000000000:role/reader"}}, accessKeyID: accessKeyID, token: token, wantErr: ErrIdentityNotFound},
		{name: "role store failure", keys: keys, store: fakeIdentityStore{sessionErr: errLookedUp, roleErr: errStoreDown}, accessKeyID: accessKeyID, token: token, wantErr: errStoreDown},

		// A token is resolved as the kind it says it is and never as the
		// other. A stored session whose token looked sealed would never
		// resolve, and no stored token does: see TestIssueSession.
		{name: "sealed-looking token of a stored session", keys: keys, store: fakeIdentityStore{session: &types.Session{AccessKeyId: accessKeyID, SessionToken: "stored.token", Expiration: now.Add(time.Hour), RoleName: "reader", RoleID: session.RoleID, RoleArn: session.RoleArn}, role: role}, accessKeyID: accessKeyID, token: "stored.token", wantErr: ErrInvalidSessionToken},
		{name: "sealed-looking token of a stored session, no keys loaded", keys: nil, store: fakeIdentityStore{session: &types.Session{AccessKeyId: accessKeyID, SessionToken: "stored.token", Expiration: now.Add(time.Hour), RoleName: "reader", RoleID: session.RoleID, RoleArn: session.RoleArn}, role: role}, accessKeyID: accessKeyID, token: "stored.token", wantErr: ErrInvalidSessionToken},
		// The body of a sealed token, without its marker, is the shape of a
		// stored token: it is looked up as one and names no session.
		{name: "sealed token without its marker", keys: keys, store: fakeIdentityStore{sessionErr: ErrSessionNotFound, role: role}, accessKeyID: accessKeyID, token: token[len(sessiontoken.Prefix):], wantErr: ErrIdentityNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, secret, err := ResolveSessionByToken(context.Background(), tt.store, tt.keys, tt.accessKeyID, tt.token)
			if errors.Is(err, errLookedUp) {
				t.Fatal(err)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ResolveSessionByToken() error = %v, want %v", err, tt.wantErr)
				}
				if tt.wantErr != ErrIdentityNotFound && errors.Is(err, ErrIdentityNotFound) {
					t.Fatalf("ResolveSessionByToken() reported a store failure as a missing identity: %v", err)
				}
				if identity != nil || secret != "" {
					t.Fatalf("ResolveSessionByToken() returned %+v and a secret with error %v", identity, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveSessionByToken() error = %v", err)
			}
			if secret != session.SecretAccessKey {
				t.Fatalf("ResolveSessionByToken() secret = %q, want %q", secret, session.SecretAccessKey)
			}
			want := session
			want.SessionToken = tt.token
			if identity.Session == nil || *identity.Session != want {
				t.Fatalf("ResolveSessionByToken() session = %+v, want %+v", identity.Session, want)
			}
			if identity.Role != role || len(identity.IdentityPolicies) != 1 || identity.SessionPolicy != session.Policy {
				t.Fatalf("ResolveSessionByToken() role = %+v, policies = %+v, session policy = %q", identity.Role, identity.IdentityPolicies, identity.SessionPolicy)
			}
		})
	}
}

// TestResolveSessionByTokenKeyRotation follows one session through the
// rotation an operator runs: the session keeps resolving while its key is
// loaded, in whatever position, and stops the moment the key is removed.
func TestResolveSessionByTokenKeyRotation(t *testing.T) {
	keys, file := newReloadableKeyring(t)
	oldKey, newKey := *file, newTestKey(t)

	now := time.Now().UTC().Truncate(time.Second)
	newSession := func(accessKeyID string, expiration time.Time) types.Session {
		return types.Session{
			AccessKeyId:     accessKeyID,
			SecretAccessKey: "secret-of-" + accessKeyID,
			RoleName:        "reader",
			RoleID:          "AROAREADER",
			RoleArn:         "arn:aws:iam::000000000000:role/reader",
			RoleSessionName: "s",
			CreateDate:      now.Add(-time.Hour),
			Expiration:      expiration,
		}
	}
	store := fakeIdentityStore{
		sessionErr: errors.New("a sealed session token was looked up in the store"),
		role:       &types.Role{RoleName: "reader", RoleID: "AROAREADER", Arn: "arn:aws:iam::000000000000:role/reader"},
	}
	seal := func(session types.Session) string {
		t.Helper()
		token, err := keys.Seal(session, 0)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	resolve := func(accessKeyID, token string) error {
		_, _, err := ResolveSessionByToken(context.Background(), store, keys, accessKeyID, token)
		return err
	}
	load := func(keyFile string) {
		t.Helper()
		*file = keyFile
		if err := keys.Reload(); err != nil {
			t.Fatal(err)
		}
	}

	oldToken := seal(newSession("ASIAOLD", now.Add(time.Hour)))
	oldExpiredToken := seal(newSession("ASIAOLDEXPIRED", now.Add(-time.Second)))

	// The new key is added behind the old one: it opens and does not seal.
	load(oldKey + newKey)
	if err := resolve("ASIAOLD", oldToken); err != nil {
		t.Fatalf("after adding the new key, the old session: %v", err)
	}
	midToken := seal(newSession("ASIAMID", now.Add(time.Hour)))

	// The new key moves to the front and seals. The old one still opens.
	load(newKey + oldKey)
	newToken := seal(newSession("ASIANEW", now.Add(time.Hour)))
	for accessKeyID, token := range map[string]string{"ASIAOLD": oldToken, "ASIAMID": midToken, "ASIANEW": newToken} {
		if err := resolve(accessKeyID, token); err != nil {
			t.Fatalf("after promoting the new key, session %s: %v", accessKeyID, err)
		}
	}
	if err := resolve("ASIAOLDEXPIRED", oldExpiredToken); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired session of a loaded key: error = %v, want %v", err, ErrSessionExpired)
	}

	// A reload that fails leaves every session as it was.
	*file = "not a key file\n"
	if err := keys.Reload(); err == nil {
		t.Fatal("Reload accepted a file that is not a key file")
	}
	for accessKeyID, token := range map[string]string{"ASIAOLD": oldToken, "ASIAMID": midToken, "ASIANEW": newToken} {
		if err := resolve(accessKeyID, token); err != nil {
			t.Fatalf("after a failed reload, session %s: %v", accessKeyID, err)
		}
	}

	// The old key is removed: every token it sealed is no longer a token of
	// this service, unexpired or expired.
	load(newKey)
	for accessKeyID, token := range map[string]string{"ASIAOLD": oldToken, "ASIAMID": midToken, "ASIAOLDEXPIRED": oldExpiredToken} {
		if err := resolve(accessKeyID, token); !errors.Is(err, ErrInvalidSessionToken) {
			t.Fatalf("after removing the old key, session %s: error = %v, want %v", accessKeyID, err, ErrInvalidSessionToken)
		}
	}
	if err := resolve("ASIANEW", newToken); err != nil {
		t.Fatalf("after removing the old key, the new session: %v", err)
	}
}
