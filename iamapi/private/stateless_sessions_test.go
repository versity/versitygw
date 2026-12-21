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

package private

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/internal/iamutil"
	"github.com/versity/versitygw/iamapi/storage"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
	"github.com/versity/versitygw/internal/sigv4auth"
)

// newTestKeyring returns a keyring holding one new key, and the key file it
// reads on Reload, for a test to rewrite.
func newTestKeyring(t *testing.T) (*sessiontoken.Keyring, *string) {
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

// sessionLookupFailingStore fails every lookup of a session by its access
// key, which resolving a stateless session never makes.
type sessionLookupFailingStore struct {
	storage.Storer
}

var errSessionLookedUp = errors.New("a sealed session token was looked up in the store")

func (s sessionLookupFailingStore) GetSession(context.Context, string) (*types.Session, error) {
	return nil, errSessionLookedUp
}

// newStatelessTestServer is newTestServer with session token keys.
func newStatelessTestServer(t *testing.T) (*PrivateAPI, storage.Storer, *sessiontoken.Keyring) {
	t.Helper()
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	keys, _ := newTestKeyring(t)
	p, err := New(store, testRoot, WithPrivateSessionTokenKeys(keys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p, store, keys
}

// sealTestSession returns a session of role as the public API issues a
// stateless one: sealed into its token with keys and stored nowhere.
func sealTestSession(t *testing.T, keys *sessiontoken.Keyring, role *types.Role, accessKeyID, sessionPolicy string, issued, expiration time.Time) types.Session {
	t.Helper()
	session := types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: "secret-of-" + accessKeyID,
		RoleArn:         role.Arn,
		RoleName:        role.RoleName,
		RoleID:          role.RoleID,
		RoleSessionName: "testsession",
		CreateDate:      issued,
		Expiration:      expiration,
		Policy:          sessionPolicy,
	}
	token, err := keys.Seal(session, 0)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	session.SessionToken = token
	return session
}

func postPrivate(t *testing.T, p *PrivateAPI, path string, req any) (int, string) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	resp := doPrivateRequest(t, p, http.MethodPost, path, testRoot.Access, testRoot.Secret, body)
	return resp.StatusCode, readBody(t, resp)
}

// requirePrivateError checks that path refuses req with code and reason,
// which the S3 gateway turns into InvalidAccessKeyId (NoSuchIdentity),
// ExpiredToken (NoSuchIdentity with ReasonExpiredToken) or InvalidToken.
func requirePrivateError(t *testing.T, p *PrivateAPI, path string, req any, wantCode, wantReason string) {
	t.Helper()
	status, raw := postPrivate(t, p, path, req)
	if status != http.StatusForbidden {
		t.Fatalf("%s status = %d, want %d; body=%s", path, status, http.StatusForbidden, raw)
	}
	var errBody struct{ Code, Reason string }
	if err := json.Unmarshal([]byte(raw), &errBody); err != nil {
		t.Fatalf("unmarshal error body %s: %v", raw, err)
	}
	if errBody.Code != wantCode || errBody.Reason != wantReason {
		t.Fatalf("%s error code = %q, reason = %q; want %q, %q", path, errBody.Code, errBody.Reason, wantCode, wantReason)
	}
}

func deriveRequest(accessKeyID, token string) DeriveSigningKeyRequest {
	return DeriveSigningKeyRequest{
		AccessKeyID: accessKeyID, SessionToken: token,
		Date: time.Now().UTC().Format(sigv4auth.YYYYMMDD), Region: "us-east-1", Service: "s3",
	}
}

func evaluateRequest(accessKeyID, token string) EvaluatePolicyRequest {
	return EvaluatePolicyRequest{
		AccessKeyID: accessKeyID, SessionToken: token,
		Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::bucket/obj"},
	}
}

// changedToken returns token with one character in its middle replaced.
func changedToken(token string) string {
	changed := []byte(token)
	if i := len(changed) / 2; changed[i] == 'A' {
		changed[i] = 'B'
	} else {
		changed[i] = 'A'
	}
	return string(changed)
}

// TestPrivateAPIStatelessSession covers what the S3 gateway gets for a
// stateless session: the same answers as for a stored one, from the token
// alone, with every way of presenting a token that is not the session's
// pinned to the error the gateway reports for it.
func TestPrivateAPIStatelessSession(t *testing.T) {
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	keys, _ := newTestKeyring(t)
	otherKeys, _ := newTestKeyring(t)
	// No session is ever looked up by its access key.
	p, err := New(sessionLookupFailingStore{store}, testRoot, WithPrivateSessionTokenKeys(keys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	noKeys, err := New(sessionLookupFailingStore{store}, testRoot)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const sessionPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	role := createTestRole(t, store, "reader", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"*"}]}`)
	issued := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	session := sealTestSession(t, keys, role, "ASIASEALEDSESSION", sessionPolicy, issued, issued.Add(time.Hour))
	other := sealTestSession(t, keys, role, "ASIAOTHERSESSION", "", issued, issued.Add(time.Hour))
	foreign := sealTestSession(t, otherKeys, role, "ASIASEALEDSESSION", "", issued, issued.Add(time.Hour))

	t.Run("derive-signing-key", func(t *testing.T) {
		req := deriveRequest(session.AccessKeyId, session.SessionToken)
		status, raw := postPrivate(t, p, DerivePath, req)
		if status != http.StatusOK {
			t.Fatalf("status = %d, body=%s", status, raw)
		}
		var out DeriveSigningKeyResponse
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		want := sigv4auth.DeriveKey(session.SecretAccessKey, req.Date, req.Region, req.Service)
		if !bytes.Equal(out.DerivedKey, want) {
			t.Errorf("DerivedKey = %x, want %x", out.DerivedKey, want)
		}
		if want := iamutil.BuildAssumedRoleArn(iamutil.DefaultAccountID, role.RoleName, session.RoleSessionName); out.PrincipalArn != want {
			t.Errorf("PrincipalArn = %q, want %q", out.PrincipalArn, want)
		}
		if out.RoleArn != role.Arn {
			t.Errorf("RoleArn = %q, want %q", out.RoleArn, role.Arn)
		}
		// Both times come out of the token.
		if !out.Expiration.Equal(session.Expiration) || !out.TokenIssueTime.Equal(issued) {
			t.Errorf("Expiration = %v, TokenIssueTime = %v; want %v, %v", out.Expiration, out.TokenIssueTime, session.Expiration, issued)
		}
	})

	t.Run("evaluate-policy", func(t *testing.T) {
		// The role allows both actions and the session policy in the token
		// only GetObject.
		req := evaluateRequest(session.AccessKeyId, session.SessionToken)
		req.Actions = []string{"s3:GetObject", "s3:PutObject"}
		out := evaluateAs(t, p, req)
		if len(out.Decisions) != 1 || len(out.Decisions[0]) != 2 || out.Decisions[0][0] != DecisionAllow || out.Decisions[0][1] != DecisionAllow {
			t.Errorf("Decisions = %v, want the role to allow both", out.Decisions)
		}
		if !out.HasSessionPolicy || len(out.SessionDecisions) != 1 || len(out.SessionDecisions[0]) != 2 ||
			out.SessionDecisions[0][0] != DecisionAllow || out.SessionDecisions[0][1] != DecisionNoMatch {
			t.Errorf("HasSessionPolicy = %v, SessionDecisions = %v; want the session policy to allow GetObject alone", out.HasSessionPolicy, out.SessionDecisions)
		}
		if want := iamutil.BuildAssumedRoleArn(iamutil.DefaultAccountID, role.RoleName, session.RoleSessionName); out.PrincipalArn != want {
			t.Errorf("PrincipalArn = %q, want %q", out.PrincipalArn, want)
		}

		out = evaluateAs(t, p, evaluateRequest(other.AccessKeyId, other.SessionToken))
		if out.HasSessionPolicy || len(out.SessionDecisions) != 0 {
			t.Errorf("a session without a session policy: HasSessionPolicy = %v, SessionDecisions = %v", out.HasSessionPolicy, out.SessionDecisions)
		}
	})

	tests := []struct {
		name       string
		api        *PrivateAPI
		accessKey  string
		token      string
		wantCode   string
		wantReason string
	}{
		{name: "no token", api: p, accessKey: session.AccessKeyId, token: "", wantCode: CodeNoSuchIdentity},
		{name: "changed token", api: p, accessKey: session.AccessKeyId, token: changedToken(session.SessionToken), wantCode: CodeInvalidToken},
		{name: "truncated token", api: p, accessKey: session.AccessKeyId, token: session.SessionToken[:len(session.SessionToken)-8], wantCode: CodeInvalidToken},
		{name: "marker alone", api: p, accessKey: session.AccessKeyId, token: sessiontoken.Prefix, wantCode: CodeInvalidToken},
		{name: "token sealed with a key that is not loaded", api: p, accessKey: session.AccessKeyId, token: foreign.SessionToken, wantCode: CodeInvalidToken},
		{name: "service with no keys", api: noKeys, accessKey: session.AccessKeyId, token: session.SessionToken, wantCode: CodeInvalidToken},
		// A valid token says which access key it belongs to, and any other
		// key is one that does not exist: AWS S3 answers InvalidAccessKeyId.
		{name: "another session's token", api: p, accessKey: session.AccessKeyId, token: other.SessionToken, wantCode: CodeNoSuchIdentity},
		{name: "an access key that was never issued", api: p, accessKey: "ASIANEVERISSUED", token: session.SessionToken, wantCode: CodeNoSuchIdentity},
		// A changed token is not a token, whatever access key comes with it.
		{name: "changed token with an access key that was never issued", api: p, accessKey: "ASIANEVERISSUED", token: changedToken(session.SessionToken), wantCode: CodeInvalidToken},
		{name: "a long-term access key with a session's token", api: p, accessKey: "AKIAALICE", token: session.SessionToken, wantCode: CodeInvalidToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requirePrivateError(t, tt.api, DerivePath, deriveRequest(tt.accessKey, tt.token), tt.wantCode, tt.wantReason)
			requirePrivateError(t, tt.api, EvaluatePath, evaluateRequest(tt.accessKey, tt.token), tt.wantCode, tt.wantReason)
		})
	}
}

// TestPrivateAPIStatelessAndStoredSessions covers one service resolving
// both kinds of session at once, each from what it has: a stored session
// from the store, a stateless one from its token.
func TestPrivateAPIStatelessAndStoredSessions(t *testing.T) {
	p, store, keys := newStatelessTestServer(t)
	role := createTestRole(t, store, "reader", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
	now := time.Now().UTC().Truncate(time.Second)
	stored := createTestSessionForRole(t, store, role, "ASIASTOREDSESSION", "storedsecret", "stored-token", "")
	sealed := sealTestSession(t, keys, role, "ASIASEALEDSESSION", "", now, now.Add(time.Hour))

	for name, session := range map[string]types.Session{"stored": *stored, "stateless": sealed} {
		t.Run(name, func(t *testing.T) {
			if status, raw := postPrivate(t, p, DerivePath, deriveRequest(session.AccessKeyId, session.SessionToken)); status != http.StatusOK {
				t.Fatalf("derive-signing-key status = %d, body=%s", status, raw)
			}
			if out := evaluateAs(t, p, evaluateRequest(session.AccessKeyId, session.SessionToken)); len(out.Decisions) != 1 || out.Decisions[0][0] != DecisionAllow {
				t.Fatalf("evaluate-policy decisions = %v, want allow", out.Decisions)
			}
		})
	}

	// Neither kind's token works for the other kind's access key.
	t.Run("a stored session's key with a sealed token", func(t *testing.T) {
		requirePrivateError(t, p, DerivePath, deriveRequest(stored.AccessKeyId, sealed.SessionToken), CodeNoSuchIdentity, "")
	})
	t.Run("a stateless session's key with a stored token", func(t *testing.T) {
		requirePrivateError(t, p, DerivePath, deriveRequest(sealed.AccessKeyId, stored.SessionToken), CodeNoSuchIdentity, "")
	})

	// resolve-identity is asked about an access key alone. A stored session
	// has a record to answer from, and a stateless one has nothing.
	t.Run("resolve-identity", func(t *testing.T) {
		status, raw := postPrivate(t, p, ResolveIdentityPath, ResolveIdentityRequest{AccessKeyIDs: []string{stored.AccessKeyId, sealed.AccessKeyId}})
		if status != http.StatusOK {
			t.Fatalf("status = %d, body=%s", status, raw)
		}
		var out ResolveIdentityResponse
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if len(out.Identities) != 2 || !out.Identities[0].Found || out.Identities[0].Kind != KindSession || out.Identities[1].Found {
			t.Fatalf("resolve-identity = %+v, want the stored session found and the stateless one not", out.Identities)
		}
	})
}

// TestPrivateAPIStatelessExpiredSession covers a stateless session used
// after it expired: NoSuchIdentity with ReasonExpiredToken, which the S3
// gateway turns into ExpiredToken. The token says so itself, so that holds
// with any access key, however long ago the session expired and whatever
// became of its role, as on AWS.
func TestPrivateAPIStatelessExpiredSession(t *testing.T) {
	p, store, keys := newStatelessTestServer(t)
	otherKeys, _ := newTestKeyring(t)
	role := createTestRole(t, store, "lapsed", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
	gone := &types.Role{RoleName: "gone", RoleID: "AROAgone", Arn: iamutil.BuildRoleArn(iamutil.DefaultAccountID, "/", "gone")}

	now := time.Now().UTC().Truncate(time.Second)
	expired := sealTestSession(t, keys, role, "ASIAEXPIREDSESSION", "", now.Add(-time.Hour), now.Add(-time.Minute))
	longExpired := sealTestSession(t, keys, role, "ASIALONGEXPIRED", "", now.Add(-14*time.Hour), now.Add(-13*time.Hour))
	roleDeleted := sealTestSession(t, keys, gone, "ASIAROLEDELETED", "", now.Add(-time.Hour), now.Add(-time.Minute))
	foreign := sealTestSession(t, otherKeys, role, "ASIAFOREIGNKEY", "", now.Add(-time.Hour), now.Add(-time.Minute))

	tests := []struct {
		name       string
		accessKey  string
		token      string
		wantCode   string
		wantReason string
	}{
		{name: "its own access key", accessKey: expired.AccessKeyId, token: expired.SessionToken, wantCode: CodeNoSuchIdentity, wantReason: ReasonExpiredToken},
		{name: "another access key", accessKey: "ASIANEVERISSUED", token: expired.SessionToken, wantCode: CodeNoSuchIdentity, wantReason: ReasonExpiredToken},
		{name: "expired long ago", accessKey: longExpired.AccessKeyId, token: longExpired.SessionToken, wantCode: CodeNoSuchIdentity, wantReason: ReasonExpiredToken},
		{name: "role deleted", accessKey: roleDeleted.AccessKeyId, token: roleDeleted.SessionToken, wantCode: CodeNoSuchIdentity, wantReason: ReasonExpiredToken},
		{name: "changed token", accessKey: expired.AccessKeyId, token: changedToken(expired.SessionToken), wantCode: CodeInvalidToken},
		{name: "sealed with a key that is not loaded", accessKey: foreign.AccessKeyId, token: foreign.SessionToken, wantCode: CodeInvalidToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requirePrivateError(t, p, DerivePath, deriveRequest(tt.accessKey, tt.token), tt.wantCode, tt.wantReason)
			requirePrivateError(t, p, EvaluatePath, evaluateRequest(tt.accessKey, tt.token), tt.wantCode, tt.wantReason)
		})
	}
}

// TestPrivateAPIStatelessSessionOfDeletedRole confirms a stateless session
// ends with its role, which is the one thing about it read from the store:
// NoSuchIdentity once the role is deleted, and still after a role is
// created again under its name.
func TestPrivateAPIStatelessSessionOfDeletedRole(t *testing.T) {
	p, store, keys := newStatelessTestServer(t)
	role := createTestRole(t, store, "doomed", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
	now := time.Now().UTC().Truncate(time.Second)
	session := sealTestSession(t, keys, role, "ASIADOOMEDSESSION", "", now, now.Add(time.Hour))
	derive, evaluate := deriveRequest(session.AccessKeyId, session.SessionToken), evaluateRequest(session.AccessKeyId, session.SessionToken)

	if status, raw := postPrivate(t, p, DerivePath, derive); status != http.StatusOK {
		t.Fatalf("derive-signing-key status = %d, body=%s", status, raw)
	}
	if out := evaluateAs(t, p, evaluate); len(out.Decisions) != 1 || out.Decisions[0][0] != DecisionAllow {
		t.Fatalf("evaluate-policy decisions = %v, want allow", out.Decisions)
	}

	requireGone := func(t *testing.T) {
		requirePrivateError(t, p, DerivePath, derive, CodeNoSuchIdentity, "")
		requirePrivateError(t, p, EvaluatePath, evaluate, CodeNoSuchIdentity, "")
	}

	if err := store.DeleteRolePolicy(context.Background(), role.RoleName, "P"); err != nil {
		t.Fatalf("DeleteRolePolicy: %v", err)
	}
	if err := store.DeleteRole(context.Background(), role.RoleName); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	t.Run("after the role was deleted", requireGone)

	if _, err := store.CreateRole(context.Background(), types.Role{
		RoleName:   role.RoleName,
		Path:       role.Path,
		RoleID:     role.RoleID + "RECREATED",
		Arn:        role.Arn,
		CreateDate: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	t.Run("after the role was recreated", requireGone)
}

// TestPrivateAPIStatelessSessionRevocation covers the two ways a stateless
// session is ended before it expires, neither of which needs a record of
// it: a role policy denying the sessions issued before a cutoff, which
// reads the issue time sealed in the token, and removing the key the token
// was sealed with.
func TestPrivateAPIStatelessSessionRevocation(t *testing.T) {
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	keys, file := newTestKeyring(t)
	p, err := New(store, testRoot, WithPrivateSessionTokenKeys(keys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cutoff := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	role := createTestRole(t, store, "revoked", revokeOlderSessionsPolicy(cutoff.Format(time.RFC3339)))
	older := sealTestSession(t, keys, role, "ASIAOLDER", "", cutoff.Add(-time.Second), cutoff.Add(time.Hour))
	newer := sealTestSession(t, keys, role, "ASIANEWER", "", cutoff, cutoff.Add(time.Hour))

	decision := func(t *testing.T, session types.Session) string {
		t.Helper()
		out := evaluateAs(t, p, evaluateRequest(session.AccessKeyId, session.SessionToken))
		if len(out.Decisions) != 1 || len(out.Decisions[0]) != 1 {
			t.Fatalf("Decisions = %v", out.Decisions)
		}
		return out.Decisions[0][0]
	}

	t.Run("aws:TokenIssueTime", func(t *testing.T) {
		if got := decision(t, older); got != DecisionDeny {
			t.Errorf("session issued before the cutoff: %v, want %v", got, DecisionDeny)
		}
		if got := decision(t, newer); got != DecisionAllow {
			t.Errorf("session issued at the cutoff: %v, want %v", got, DecisionAllow)
		}
		// A revoked session still authenticates, as on AWS: it is denied,
		// not unknown.
		if status, raw := postPrivate(t, p, DerivePath, deriveRequest(older.AccessKeyId, older.SessionToken)); status != http.StatusOK {
			t.Fatalf("derive-signing-key status = %d, body=%s", status, raw)
		}
	})

	t.Run("removing the key", func(t *testing.T) {
		oldKey, newKey := *file, newTestKey(t)

		// The new key takes over sealing and the old one still opens.
		*file = newKey + oldKey
		if err := keys.Reload(); err != nil {
			t.Fatal(err)
		}
		if got := decision(t, newer); got != DecisionAllow {
			t.Fatalf("with the old key still loaded: %v, want %v", got, DecisionAllow)
		}
		resealed := sealTestSession(t, keys, role, "ASIARESEALED", "", cutoff, cutoff.Add(time.Hour))

		// Without the old key its tokens are no longer tokens of this
		// service, which the gateway reports as InvalidToken.
		*file = newKey
		if err := keys.Reload(); err != nil {
			t.Fatal(err)
		}
		for _, session := range []types.Session{older, newer} {
			requirePrivateError(t, p, DerivePath, deriveRequest(session.AccessKeyId, session.SessionToken), CodeInvalidToken, "")
			requirePrivateError(t, p, EvaluatePath, evaluateRequest(session.AccessKeyId, session.SessionToken), CodeInvalidToken, "")
		}
		if got := decision(t, resealed); got != DecisionAllow {
			t.Fatalf("session sealed with the remaining key: %v, want %v", got, DecisionAllow)
		}
	})
}

// A store that cannot answer for the role of a stateless session is a
// server error the gateway retries, never a verdict on the credential.
func TestPrivateAPIStatelessSessionStoreFailure(t *testing.T) {
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	keys, _ := newTestKeyring(t)
	role := createTestRole(t, store, "reader", "")
	now := time.Now().UTC().Truncate(time.Second)
	session := sealTestSession(t, keys, role, "ASIASEALEDSESSION", "", now, now.Add(time.Hour))

	// The session store being down is nothing to a stateless session, which
	// is never looked up in it. The role store being down is a failure.
	sessionsDown, err := New(faultyStore{Storer: store, sessionErr: errors.New("vault is sealed")}, testRoot, WithPrivateSessionTokenKeys(keys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if status, raw := postPrivate(t, sessionsDown, DerivePath, deriveRequest(session.AccessKeyId, session.SessionToken)); status != http.StatusOK {
		t.Fatalf("with the session store down: derive-signing-key status = %d, body=%s", status, raw)
	}

	p, err := New(faultyStore{Storer: store, roleErr: errors.New("vault is sealed")}, testRoot, WithPrivateSessionTokenKeys(keys))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, tt := range []struct {
		path string
		req  any
	}{
		{DerivePath, deriveRequest(session.AccessKeyId, session.SessionToken)},
		{EvaluatePath, evaluateRequest(session.AccessKeyId, session.SessionToken)},
	} {
		if status, raw := postPrivate(t, p, tt.path, tt.req); status != http.StatusInternalServerError {
			t.Errorf("%s status = %d, want %d; body=%s", tt.path, status, http.StatusInternalServerError, raw)
		}
	}
}
