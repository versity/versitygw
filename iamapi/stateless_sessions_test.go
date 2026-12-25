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

package iamapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/versity/versitygw/iamapi/internal/iamtest"
	"github.com/versity/versitygw/iamapi/internal/iamutil"
	"github.com/versity/versitygw/iamapi/storage"
	iamtypes "github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
)

const (
	sessionExpiredMessage = "The security token included in the request is expired"
	sessionInvalidMessage = "The security token included in the request is invalid."
)

// sessionCountingStore counts the sessions written to the store, which a
// stateless session never is. attempts counts the refused writes too.
type sessionCountingStore struct {
	storage.Storer
	created  int
	attempts int
}

func (s *sessionCountingStore) CreateSession(ctx context.Context, session iamtypes.Session) (*iamtypes.Session, error) {
	s.attempts++
	stored, err := s.Storer.CreateSession(ctx, session)
	if err == nil {
		s.created++
	}
	return stored, err
}

func newSessionCountingStore(t *testing.T) *sessionCountingStore {
	t.Helper()
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	return &sessionCountingStore{Storer: store}
}

// newTestSessionTokenKeys returns session token keys holding one new key,
// and the key file they read on Reload, for a test to rewrite.
func newTestSessionTokenKeys(t *testing.T) (*SessionTokenKeys, *string) {
	t.Helper()
	file := newTestSessionTokenKey(t)
	keys, err := NewSessionTokenKeys(func() ([]byte, error) { return []byte(file), nil })
	if err != nil {
		t.Fatalf("NewSessionTokenKeys: %v", err)
	}
	return keys, &file
}

func newTestSessionTokenKey(t *testing.T) string {
	t.Helper()
	key, err := sessiontoken.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key + "\n"
}

func newSessionTestServer(t *testing.T, store storage.Storer, opts ...Option) *IAMApiServer {
	t.Helper()
	server, err := New(store, testRoot, append([]Option{WithQuiet()}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return server
}

// newStatelessTestServer returns a server that issues stateless sessions,
// with its store and its keys.
func newStatelessTestServer(t *testing.T, opts ...Option) (*IAMApiServer, *sessionCountingStore, *SessionTokenKeys) {
	t.Helper()
	store := newSessionCountingStore(t)
	keys, _ := newTestSessionTokenKeys(t)
	server := newSessionTestServer(t, store, append([]Option{WithSessionTokenKeys(keys), WithStatelessSessions()}, opts...)...)
	return server, store, keys
}

// sealingKeyID returns the id of the key a sealed session token names.
func sealingKeyID(t *testing.T, token string) string {
	t.Helper()
	body, ok := strings.CutPrefix(token, sessiontoken.Prefix)
	if !ok {
		t.Fatalf("session token %q is not a sealed token", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) < 4 {
		t.Fatalf("session token %q: %v", token, err)
	}
	return hex.EncodeToString(raw[:4])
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

func sessionCaller(roleName, sessionName string, creds iamtypes.Credentials) testCaller {
	return testCaller{
		arn:    "arn:aws:sts::000000000000:assumed-role/" + roleName + "/" + sessionName,
		access: creds.AccessKeyId, secret: creds.SecretAccessKey, token: creds.SessionToken,
	}
}

func getCallerIdentityAs(t *testing.T, server *IAMApiServer, caller testCaller) *http.Response {
	t.Helper()
	return doSignedSTSAction(t, server, caller.access, caller.secret, caller.token, url.Values{"Action": {"GetCallerIdentity"}})
}

func requireCallerIdentity(t *testing.T, server *IAMApiServer, caller testCaller) {
	t.Helper()
	resp := getCallerIdentityAs(t, server, caller)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetCallerIdentity status = %d, body=%s", resp.StatusCode, body)
	}
	var out iamtypes.GetCallerIdentityResponse
	unmarshalXML(t, body, &out)
	if out.Result.Arn != caller.arn {
		t.Fatalf("GetCallerIdentity Arn = %q, want %q", out.Result.Arn, caller.arn)
	}
}

func requireInvalidSession(t *testing.T, server *IAMApiServer, caller testCaller) {
	t.Helper()
	requireSTSError(t, getCallerIdentityAs(t, server, caller), http.StatusForbidden, "Sender", "InvalidClientTokenId", sessionInvalidMessage)
}

func TestNewStatelessSessionsRequireKeys(t *testing.T) {
	store := newSessionCountingStore(t)
	if _, err := New(store, testRoot, WithQuiet(), WithStatelessSessions()); err == nil || !strings.Contains(err.Error(), "stateless sessions require session token keys") {
		t.Fatalf("New with stateless sessions and no keys: error = %v", err)
	}

	// Keys alone are fine: they open tokens and seal none.
	keys, _ := newTestSessionTokenKeys(t)
	server := newSessionTestServer(t, store, WithSessionTokenKeys(keys))
	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	role := createAssumeRoleTestRole(t, server, "reader", trustAllowing(`{"AWS":"`+testAccountRootArn+`"}`), nil)
	creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, server, alice, role.Arn, nil))
	if sessiontoken.IsSealed(creds.SessionToken) || store.created != 1 {
		t.Fatalf("with keys and stateless sessions off: token %q, %d sessions stored, want a stored session", creds.SessionToken, store.created)
	}
}

// TestStatelessAssumeRole covers a stateless AssumeRole session from end to
// end: nothing is stored for it, and its token alone lets it authenticate
// to STS and IAM, carry its session policy, and assume a further role.
func TestStatelessAssumeRole(t *testing.T) {
	server, store, keys := newStatelessTestServer(t)
	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	accountTrust := trustAllowing(`{"AWS":"` + testAccountRootArn + `"}`)
	role := createAssumeRoleTestRole(t, server, "admin", accountTrust, nil)
	putAssumeRoleTestRolePolicy(t, server, "admin", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)
	second := createAssumeRoleTestRole(t, server, "second", accountTrust, url.Values{"MaxSessionDuration": {"7200"}})

	before := time.Now().UTC().Truncate(time.Second)
	resp := assumeRoleAs(t, server, alice, role.Arn, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("AssumeRole status = %d, body=%s", resp.StatusCode, body)
	}
	var out iamtypes.AssumeRoleResponse
	unmarshalXML(t, body, &out)
	creds := out.Result.Credentials
	session := sessionCaller("admin", "session1", creds)

	if !strings.HasPrefix(creds.SessionToken, sessiontoken.Prefix) {
		t.Fatalf("session token %q is not a sealed token", creds.SessionToken)
	}
	if len(creds.SessionToken) > iamutil.MaxSessionTokenSize {
		t.Fatalf("session token is %d bytes", len(creds.SessionToken))
	}
	if got, want := sealingKeyID(t, creds.SessionToken), keys.KeyIDs()[0]; got != want {
		t.Fatalf("session token names key %s, want %s", got, want)
	}
	requireTokenSizeFields(t, creds.SessionToken,
		out.Result.PackedPolicySize, out.Result.SessionTokenSize, out.Result.SessionTokenUtilization)
	if !strings.HasPrefix(creds.AccessKeyId, "ASIA") || creds.SecretAccessKey == "" {
		t.Fatalf("Credentials = %#v", creds)
	}
	if want := before.Add(time.Hour); creds.Expiration.Before(want) || creds.Expiration.After(want.Add(5*time.Second)) {
		t.Fatalf("Expiration = %v, want about %v", creds.Expiration, want)
	}

	t.Run("nothing is stored", func(t *testing.T) {
		if store.attempts != 0 {
			t.Fatalf("%d session writes reached the store", store.attempts)
		}
		if _, err := store.GetSession(context.Background(), creds.AccessKeyId); !errors.Is(err, iamutil.ErrSessionNotFound) {
			t.Fatalf("GetSession = %v, want %v", err, iamutil.ErrSessionNotFound)
		}
	})

	t.Run("the token carries the whole session", func(t *testing.T) {
		opened, err := keys.Open(creds.SessionToken)
		if err != nil {
			t.Fatal(err)
		}
		want := iamtypes.Session{
			AccessKeyId:     creds.AccessKeyId,
			SecretAccessKey: creds.SecretAccessKey,
			SessionToken:    creds.SessionToken,
			RoleArn:         role.Arn,
			RoleName:        role.RoleName,
			RoleID:          role.RoleID,
			RoleSessionName: "session1",
			CreateDate:      creds.Expiration.Add(-time.Hour),
			Expiration:      creds.Expiration,
		}
		if *opened != want {
			t.Fatalf("token opens as %+v, want %+v", *opened, want)
		}
	})

	t.Run("authenticates to STS", func(t *testing.T) {
		requireCallerIdentity(t, server, session)
	})
	t.Run("authenticates to STS with a presigned request", func(t *testing.T) {
		req := querySignedSTSRequest(t, session.access, session.secret, session.token,
			"http://example.com/?Action=GetCallerIdentity&Version="+stsAPIVersion)
		resp, err := server.app.Test(req, iamtest.AppConfig)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("presigned GetCallerIdentity status = %d, body=%s", resp.StatusCode, readBody(t, resp))
		}
	})
	t.Run("authenticates to IAM", func(t *testing.T) {
		resp := doSignedIAMActionAs(t, server, session.access, session.secret, session.token,
			url.Values{"Action": {"GetRole"}, "RoleName": {"admin"}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GetRole status = %d, body=%s", resp.StatusCode, readBody(t, resp))
		}
	})

	t.Run("wrong secret", func(t *testing.T) {
		wrong := session
		wrong.secret = "wrongsecret"
		resp := getCallerIdentityAs(t, server, wrong)
		if body := readBody(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "<Code>SignatureDoesNotMatch</Code>") {
			t.Fatalf("status = %d, body=%s, want SignatureDoesNotMatch", resp.StatusCode, body)
		}
	})
	t.Run("changed token", func(t *testing.T) {
		wrong := session
		wrong.token = changedToken(session.token)
		requireInvalidSession(t, server, wrong)
	})
	t.Run("truncated token", func(t *testing.T) {
		wrong := session
		wrong.token = session.token[:len(session.token)-8]
		requireInvalidSession(t, server, wrong)
	})
	t.Run("token without its marker", func(t *testing.T) {
		wrong := session
		wrong.token = strings.TrimPrefix(session.token, sessiontoken.Prefix)
		requireInvalidSession(t, server, wrong)
	})
	t.Run("no token", func(t *testing.T) {
		wrong := session
		wrong.token = ""
		requireInvalidSession(t, server, wrong)
	})

	// A token is bound to its own access key: the valid token of one
	// session does not vouch for the access key of another, or for a
	// user's.
	other := sessionCaller("admin", "other", requireAssumeRoleCredentials(t,
		assumeRoleAs(t, server, alice, role.Arn, url.Values{"RoleSessionName": {"other"}})))
	t.Run("another session's token", func(t *testing.T) {
		wrong := session
		wrong.token = other.token
		requireInvalidSession(t, server, wrong)
	})
	t.Run("a user's access key with a session's token", func(t *testing.T) {
		wrong := alice
		wrong.token = session.token
		requireInvalidSession(t, server, wrong)
	})

	t.Run("the session policy travels in the token", func(t *testing.T) {
		const stsOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:*","Resource":"*"}]}`
		narrowed := sessionCaller("admin", "narrowed", requireAssumeRoleCredentials(t,
			assumeRoleAs(t, server, alice, role.Arn, url.Values{"RoleSessionName": {"narrowed"}, "Policy": {stsOnly}})))
		requireCallerIdentity(t, server, narrowed)
		resp := doSignedIAMActionAs(t, server, narrowed.access, narrowed.secret, narrowed.token,
			url.Values{"Action": {"GetRole"}, "RoleName": {"admin"}})
		if body := readBody(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "<Code>AccessDenied</Code>") {
			t.Fatalf("GetRole status = %d, body=%s, want AccessDenied", resp.StatusCode, body)
		}
	})

	t.Run("chaining", func(t *testing.T) {
		chained := sessionCaller("second", "chained", requireAssumeRoleCredentials(t,
			assumeRoleAs(t, server, session, second.Arn, url.Values{"RoleSessionName": {"chained"}})))
		if !strings.HasPrefix(chained.token, sessiontoken.Prefix) {
			t.Fatalf("chained session token %q is not a sealed token", chained.token)
		}
		requireCallerIdentity(t, server, chained)

		// A chained session is still limited to an hour.
		resp := assumeRoleAs(t, server, session, second.Arn, url.Values{"DurationSeconds": {"3601"}})
		requireSTSError(t, resp, http.StatusBadRequest, "Sender", "ValidationError",
			"The requested DurationSeconds exceeds the 1 hour session limit for roles assumed by role chaining.")
	})

	if store.attempts != 0 {
		t.Fatalf("%d session writes reached the store", store.attempts)
	}
}

// TestStatelessAssumeRoleMinimumSessionTokenSize covers padding a sealed
// token: the same sizes STS returns, with the padding part of what the key
// authenticates.
func TestStatelessAssumeRoleMinimumSessionTokenSize(t *testing.T) {
	server, _, _ := newStatelessTestServer(t)
	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	role := createAssumeRoleTestRole(t, server, "reader", trustAllowing(`{"AWS":"`+testAccountRootArn+`"}`), nil)

	natural := len(requireAssumeRoleCredentials(t, assumeRoleAs(t, server, alice, role.Arn, nil)).SessionToken)
	if natural < 200 || natural > 400 {
		t.Fatalf("an unpadded token is %d bytes, want a few hundred", natural)
	}
	roundedUp := (natural + 1 + 3) / 4 * 4

	tests := []struct {
		name     string
		minSize  string
		policy   string
		wantSize int
	}{
		{name: "zero", minSize: "0", wantSize: natural},
		{name: "below the token's size", minSize: "171", wantSize: natural},
		{name: "the token's own size", minSize: strconv.Itoa(natural), wantSize: natural},
		{name: "one more than the token's size", minSize: strconv.Itoa(natural + 1), wantSize: roundedUp},
		{name: "a multiple of 4", minSize: "1000", wantSize: 1000},
		{name: "rounded up to a multiple of 4", minSize: "1001", wantSize: 1004},
		{name: "rounded up to the maximum", minSize: "4093", wantSize: 4096},
		{name: "the maximum", minSize: "4096", wantSize: 4096},
		{name: "with a session policy", minSize: "2048", wantSize: 2048,
			policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extra := url.Values{"MinimumSessionTokenSize": {tt.minSize}}
			if tt.policy != "" {
				extra.Set("Policy", tt.policy)
			}
			resp := assumeRoleAs(t, server, alice, role.Arn, extra)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("AssumeRole status = %d, body=%s", resp.StatusCode, body)
			}
			var out iamtypes.AssumeRoleResponse
			unmarshalXML(t, body, &out)
			creds := out.Result.Credentials
			if len(creds.SessionToken) != tt.wantSize {
				t.Fatalf("session token is %d bytes, want %d", len(creds.SessionToken), tt.wantSize)
			}
			requireTokenSizeFields(t, creds.SessionToken,
				out.Result.PackedPolicySize, out.Result.SessionTokenSize, out.Result.SessionTokenUtilization)

			session := sessionCaller("reader", "session1", creds)
			requireCallerIdentity(t, server, session)

			// The padding is not optional: a padded token cut back to the
			// size it would have had without it is not a token.
			if tt.wantSize > natural && tt.policy == "" {
				session.token = session.token[:natural]
				requireInvalidSession(t, server, session)
			}
		})
	}
}

// TestStatelessSessionsAreNotCapped covers the cap a store puts on a role's
// stored sessions: stateless sessions have no record to count, so they
// neither hit the cap nor count towards it.
func TestStatelessSessionsAreNotCapped(t *testing.T) {
	orig := storage.MaxActiveSessionsPerRole
	storage.MaxActiveSessionsPerRole = 2
	t.Cleanup(func() { storage.MaxActiveSessionsPerRole = orig })

	store := newSessionCountingStore(t)
	keys, _ := newTestSessionTokenKeys(t)
	stored := newSessionTestServer(t, store, WithSessionTokenKeys(keys))
	stateless := newSessionTestServer(t, store, WithSessionTokenKeys(keys), WithStatelessSessions())

	alice := newAssumeRoleTestUser(t, stored, "alice", allowAssumeAnyRole)
	role := createAssumeRoleTestRole(t, stored, "reader", trustAllowing(`{"AWS":"`+testAccountRootArn+`"}`), nil)

	// Stateless sessions first: they leave the role's count at zero.
	var sessions []testCaller
	for range 5 {
		creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, stateless, alice, role.Arn, nil))
		sessions = append(sessions, sessionCaller("reader", "session1", creds))
	}
	if store.attempts != 0 {
		t.Fatalf("%d session writes reached the store", store.attempts)
	}

	for range 2 {
		creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, stored, alice, role.Arn, nil))
		sessions = append(sessions, sessionCaller("reader", "session1", creds))
	}
	requireSTSError(t, assumeRoleAs(t, stored, alice, role.Arn, nil), http.StatusBadRequest, "Sender", "Throttling", "Rate exceeded.")

	// The role is at its cap, and a stateless session is still issued.
	for range 5 {
		creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, stateless, alice, role.Arn, nil))
		sessions = append(sessions, sessionCaller("reader", "session1", creds))
	}
	if store.created != 2 || store.attempts != 3 {
		t.Fatalf("%d sessions were written to the store in %d attempts, want the 2 stored ones and the refused third", store.created, store.attempts)
	}
	for _, session := range sessions {
		requireCallerIdentity(t, stored, session)
		requireCallerIdentity(t, stateless, session)
	}
}

// TestSessionKindsCoexist covers instances of the service that share a
// store and keys but not a mode, which is also what turning the mode on or
// off looks like to the sessions already issued: every session resolves on
// every instance that has what it needs, whichever kind the instance issues.
func TestSessionKindsCoexist(t *testing.T) {
	store := newSessionCountingStore(t)
	keys, _ := newTestSessionTokenKeys(t)
	otherKeys, _ := newTestSessionTokenKeys(t)

	stored := newSessionTestServer(t, store, WithSessionTokenKeys(keys))
	stateless := newSessionTestServer(t, store, WithSessionTokenKeys(keys), WithStatelessSessions())
	noKeys := newSessionTestServer(t, store)
	foreign := newSessionTestServer(t, store, WithSessionTokenKeys(otherKeys), WithStatelessSessions())

	alice := newAssumeRoleTestUser(t, stored, "alice", allowAssumeAnyRole)
	accountTrust := trustAllowing(`{"AWS":"` + testAccountRootArn + `"}`)
	role := createAssumeRoleTestRole(t, stored, "chainer", accountTrust, nil)
	putAssumeRoleTestRolePolicy(t, stored, "chainer", allowAssumeAnyRole)

	storedSession := sessionCaller("chainer", "stored", requireAssumeRoleCredentials(t,
		assumeRoleAs(t, stored, alice, role.Arn, url.Values{"RoleSessionName": {"stored"}})))
	sealedSession := sessionCaller("chainer", "sealed", requireAssumeRoleCredentials(t,
		assumeRoleAs(t, stateless, alice, role.Arn, url.Values{"RoleSessionName": {"sealed"}})))
	if sessiontoken.IsSealed(storedSession.token) || !sessiontoken.IsSealed(sealedSession.token) {
		t.Fatalf("stored token %q, sealed token %q", storedSession.token, sealedSession.token)
	}

	for name, server := range map[string]*IAMApiServer{"issuing stored sessions": stored, "issuing stateless sessions": stateless} {
		t.Run("instance "+name, func(t *testing.T) {
			requireCallerIdentity(t, server, storedSession)
			requireCallerIdentity(t, server, sealedSession)
		})
	}

	// Each kind chains into the other: the instance issues its own kind,
	// whatever the caller's session is.
	t.Run("a stored session assumes a stateless one", func(t *testing.T) {
		creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, stateless, storedSession, role.Arn, url.Values{"RoleSessionName": {"chained"}}))
		if !sessiontoken.IsSealed(creds.SessionToken) {
			t.Fatalf("token %q is not sealed", creds.SessionToken)
		}
		requireCallerIdentity(t, stored, sessionCaller("chainer", "chained", creds))
	})
	t.Run("a stateless session assumes a stored one", func(t *testing.T) {
		creds := requireAssumeRoleCredentials(t, assumeRoleAs(t, stored, sealedSession, role.Arn, url.Values{"RoleSessionName": {"chained"}}))
		if sessiontoken.IsSealed(creds.SessionToken) {
			t.Fatalf("token %q is sealed", creds.SessionToken)
		}
		requireCallerIdentity(t, stateless, sessionCaller("chainer", "chained", creds))
	})

	// An instance without the key cannot open the token, and reports it as
	// it reports any token that is not its own. Stored sessions need no key.
	t.Run("instance with no keys", func(t *testing.T) {
		requireCallerIdentity(t, noKeys, storedSession)
		requireInvalidSession(t, noKeys, sealedSession)
	})
	t.Run("instance with other keys", func(t *testing.T) {
		requireCallerIdentity(t, foreign, storedSession)
		requireInvalidSession(t, foreign, sealedSession)
	})
}

// TestStatelessSessionKeyRotation runs the rotation an operator runs, on a
// live server: a new key is added behind the sealing key, moved in front of
// it, and the old key is removed once its sessions have expired.
func TestStatelessSessionKeyRotation(t *testing.T) {
	store := newSessionCountingStore(t)
	keys, file := newTestSessionTokenKeys(t)
	server := newSessionTestServer(t, store, WithSessionTokenKeys(keys), WithStatelessSessions())

	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	role := createAssumeRoleTestRole(t, server, "reader", trustAllowing(`{"AWS":"`+testAccountRootArn+`"}`), nil)
	assume := func(t *testing.T, name string) testCaller {
		t.Helper()
		return sessionCaller("reader", name, requireAssumeRoleCredentials(t,
			assumeRoleAs(t, server, alice, role.Arn, url.Values{"RoleSessionName": {name}})))
	}
	load := func(t *testing.T, keyFile string) {
		t.Helper()
		*file = keyFile
		if err := keys.Reload(); err != nil {
			t.Fatalf("Reload: %v", err)
		}
	}

	oldKey, newKey := *file, newTestSessionTokenKey(t)
	oldID := keys.KeyIDs()[0]
	first := assume(t, "first")

	load(t, oldKey+newKey)
	newID := keys.KeyIDs()[1]
	second := assume(t, "second")
	if got := sealingKeyID(t, second.token); got != oldID {
		t.Fatalf("with the new key added behind the old one, a token names key %s, want the old key %s", got, oldID)
	}
	requireCallerIdentity(t, server, first)

	load(t, newKey+oldKey)
	third := assume(t, "third")
	if got := sealingKeyID(t, third.token); got != newID {
		t.Fatalf("with the new key in front, a token names key %s, want the new key %s", got, newID)
	}
	for _, session := range []testCaller{first, second, third} {
		requireCallerIdentity(t, server, session)
	}

	// A reload that fails changes nothing.
	*file = "not a key\n"
	if err := keys.Reload(); err == nil {
		t.Fatal("Reload accepted a file that is not a key file")
	}
	for _, session := range []testCaller{first, second, third} {
		requireCallerIdentity(t, server, session)
	}
	if got := sealingKeyID(t, assume(t, "fourth").token); got != newID {
		t.Fatalf("after a failed reload, a token names key %s, want %s", got, newID)
	}

	load(t, newKey)
	requireInvalidSession(t, server, first)
	requireInvalidSession(t, server, second)
	requireCallerIdentity(t, server, third)

	if store.attempts != 0 {
		t.Fatalf("%d session writes reached the store", store.attempts)
	}
}

// TestStatelessExpiredSession covers a stateless session used after it
// expired. Its token says so itself, so the service answers as AWS does in
// the two cases a stored session cannot: with any access key, and however
// long ago the session expired.
func TestStatelessExpiredSession(t *testing.T) {
	server, store, keys := newStatelessTestServer(t)
	otherKeys, _ := newTestSessionTokenKeys(t)

	role := iamtypes.Role{
		Path:                     "/",
		RoleName:                 "my-role",
		RoleID:                   "AROAtESTROLE123456789",
		Arn:                      "arn:aws:iam::000000000000:role/my-role",
		CreateDate:               time.Now().UTC(),
		AssumeRolePolicyDocument: validTrustPolicy,
	}
	if _, err := store.CreateRole(context.Background(), role); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	seal := func(keys *SessionTokenKeys, accessKeyID, roleName string, expiration time.Time) testCaller {
		t.Helper()
		session := iamtypes.Session{
			AccessKeyId:     accessKeyID,
			SecretAccessKey: "sessionsecret",
			RoleArn:         "arn:aws:iam::000000000000:role/" + roleName,
			RoleName:        roleName,
			RoleID:          role.RoleID,
			RoleSessionName: "my-session",
			CreateDate:      expiration.Add(-time.Hour),
			Expiration:      expiration,
		}
		token, err := keys.Seal(session, 0)
		if err != nil {
			t.Fatal(err)
		}
		return testCaller{access: accessKeyID, secret: session.SecretAccessKey, token: token}
	}

	expired := seal(keys, "ASIAtESTEXPIRED1234567", "my-role", now.Add(-time.Minute))
	// A stored session is forgotten an hour after it expires. A sealed one
	// is recognised for as long as its key is loaded.
	longExpired := seal(keys, "ASIAtESTLONGEXPIRED123", "my-role", now.Add(-13*time.Hour))
	roleDeleted := seal(keys, "ASIAtESTROLEDELETED123", "deleted-role", now.Add(-time.Minute))
	foreign := seal(otherKeys, "ASIAtESTFOREIGNKEY1234", "my-role", now.Add(-time.Minute))
	aboutToExpire := seal(keys, "ASIAtESTABOUTTOEXPIRE1", "my-role", now.Add(2*time.Second))

	with := func(caller testCaller, change func(*testCaller)) testCaller {
		change(&caller)
		return caller
	}
	tests := []struct {
		name    string
		caller  testCaller
		code    string
		message string
	}{
		{name: "its own credentials", caller: expired, code: "ExpiredToken", message: sessionExpiredMessage},
		{name: "wrong secret", caller: with(expired, func(c *testCaller) { c.secret = "wrongsecret" }), code: "ExpiredToken", message: sessionExpiredMessage},
		{name: "another access key", caller: with(expired, func(c *testCaller) { c.access = "ASIAtESTSOMEOTHERKEY12" }), code: "ExpiredToken", message: sessionExpiredMessage},
		// A long-term key never has a session token, so one sent with any
		// token is refused before the token is looked at. AWS answers the
		// same for a user's key sent with an expired session token.
		{name: "a user's access key", caller: with(expired, func(c *testCaller) { c.access = "AKIAtESTSOMEUSERKEY123" }), code: "InvalidClientTokenId", message: sessionInvalidMessage},
		{name: "expired long ago", caller: longExpired, code: "ExpiredToken", message: sessionExpiredMessage},
		{name: "role deleted", caller: roleDeleted, code: "ExpiredToken", message: sessionExpiredMessage},
		{name: "changed token", caller: with(expired, func(c *testCaller) { c.token = changedToken(c.token) }), code: "InvalidClientTokenId", message: sessionInvalidMessage},
		{name: "sealed with a key that is not loaded", caller: foreign, code: "InvalidClientTokenId", message: sessionInvalidMessage},
	}
	for _, tt := range tests {
		t.Run("sts "+tt.name, func(t *testing.T) {
			requireSTSError(t, getCallerIdentityAs(t, server, tt.caller), http.StatusForbidden, "Sender", tt.code, tt.message)
		})
		t.Run("iam "+tt.name, func(t *testing.T) {
			resp := doSignedIAMActionAs(t, server, tt.caller.access, tt.caller.secret, tt.caller.token,
				url.Values{"Action": {"GetRole"}, "RoleName": {"my-role"}})
			requireIAMError(t, resp, http.StatusForbidden, "Sender", tt.code, tt.message)
		})
	}

	t.Run("sts AssumeRole", func(t *testing.T) {
		resp := assumeRoleAs(t, server, expired, role.Arn, url.Values{"RoleSessionName": {"chained"}})
		requireSTSError(t, resp, http.StatusForbidden, "Sender", "ExpiredToken", sessionExpiredMessage)
	})

	// The expiry in the token is the one enforced: the session works until
	// that second and not after it.
	t.Run("expires at the time its token says", func(t *testing.T) {
		aboutToExpire.arn = "arn:aws:sts::000000000000:assumed-role/my-role/my-session"
		requireCallerIdentity(t, server, aboutToExpire)
		time.Sleep(time.Until(now.Add(2*time.Second)) + 100*time.Millisecond)
		requireSTSError(t, getCallerIdentityAs(t, server, aboutToExpire), http.StatusForbidden, "Sender", "ExpiredToken", sessionExpiredMessage)
	})
}

// TestStatelessSessionOfDeletedRole covers the one thing a stateless
// session still depends on the store for: its role, read on every request.
// Deleting the role ends the session, and recreating a role under the same
// name does not bring it back.
func TestStatelessSessionOfDeletedRole(t *testing.T) {
	server, _, _ := newStatelessTestServer(t)
	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	accountTrust := trustAllowing(`{"AWS":"` + testAccountRootArn + `"}`)

	role := createAssumeRoleTestRole(t, server, "caller", accountTrust, nil)
	session := sessionCaller("caller", "session1", requireAssumeRoleCredentials(t, assumeRoleAs(t, server, alice, role.Arn, nil)))
	open := createAssumeRoleTestRole(t, server, "open", trustAllowing(`{"AWS":"*"}`), nil)

	requireCallerIdentity(t, server, session)
	requireAssumeRoleCredentials(t, assumeRoleAs(t, server, session, open.Arn, nil))

	if resp := doIAMAction(t, server, url.Values{"Action": {"DeleteRole"}, "RoleName": {"caller"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("DeleteRole status = %d, body=%s", resp.StatusCode, readBody(t, resp))
	}
	requireRejected := func(t *testing.T) {
		t.Helper()
		requireInvalidSession(t, server, session)
		requireSTSError(t, assumeRoleAs(t, server, session, open.Arn, nil), http.StatusForbidden, "Sender", "InvalidClientTokenId", sessionInvalidMessage)
		resp := doSignedIAMActionAs(t, server, session.access, session.secret, session.token,
			url.Values{"Action": {"GetRole"}, "RoleName": {"open"}})
		requireIAMError(t, resp, http.StatusForbidden, "Sender", "InvalidClientTokenId", sessionInvalidMessage)
	}
	t.Run("after the role was deleted", requireRejected)

	recreated := createAssumeRoleTestRole(t, server, "caller", accountTrust, nil)
	if recreated.RoleID == role.RoleID {
		t.Fatal("the recreated role has the old role's id")
	}
	t.Run("after the role was recreated", requireRejected)

	t.Run("a session of the recreated role", func(t *testing.T) {
		requireCallerIdentity(t, server, sessionCaller("caller", "session1",
			requireAssumeRoleCredentials(t, assumeRoleAs(t, server, alice, recreated.Arn, nil))))
	})
}

// A store that cannot answer for the role is a retryable server fault for a
// stateless session too, and never read as the session being invalid.
func TestStatelessSessionStoreFailure(t *testing.T) {
	store, err := storage.New(storage.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	faulty := &faultyStore{Storer: store}
	keys, _ := newTestSessionTokenKeys(t)
	server := newSessionTestServer(t, faulty, WithSessionTokenKeys(keys), WithStatelessSessions())

	alice := newAssumeRoleTestUser(t, server, "alice", allowAssumeAnyRole)
	role := createAssumeRoleTestRole(t, server, "reader", trustAllowing(`{"AWS":"`+testAccountRootArn+`"}`), nil)
	session := sessionCaller("reader", "session1", requireAssumeRoleCredentials(t, assumeRoleAs(t, server, alice, role.Arn, nil)))

	// The session store is never asked about a stateless session, so it
	// being down changes nothing.
	faulty.fail = func(method, _ string) error {
		if method == "GetSession" {
			return errStoreDown
		}
		return nil
	}
	requireCallerIdentity(t, server, session)

	faulty.fail = func(method, _ string) error {
		if method == "GetRole" {
			return errStoreDown
		}
		return nil
	}
	requireSTSError(t, getCallerIdentityAs(t, server, session), http.StatusInternalServerError, "Receiver", "InternalFailure", internalFailureMessage)
}

// testIdP is an OpenID Connect provider on loopback that signs the web
// identity tokens a test asks for.
type testIdP struct {
	issuer string
	key    *rsa.PrivateKey
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	idp := &testIdP{key: key}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": idp.issuer, "jwks_uri": idp.issuer + "/keys"})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
				"kty": "RSA",
				"kid": "k1",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	idp.issuer = server.URL
	return idp
}

func (idp *testIdP) token(t *testing.T, subject string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": idp.issuer,
		"aud": "versitygw",
		"sub": subject,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "k1"
	signed, err := token.SignedString(idp.key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

// TestStatelessAssumeRoleWithWebIdentity covers a stateless session minted
// from a web identity token, including the one session that can be too
// large for a token: one whose subject is.
func TestStatelessAssumeRoleWithWebIdentity(t *testing.T) {
	idp := newTestIdP(t)
	store := newSessionCountingStore(t)
	keys, _ := newTestSessionTokenKeys(t)
	oidc := []Option{WithOIDCAllowPrivateEndpoints(), WithOIDCAllowInsecureTransport(), WithSessionTokenKeys(keys)}
	server := newSessionTestServer(t, store, append(oidc, WithStatelessSessions())...)
	stored := newSessionTestServer(t, store, oidc...)

	providerArn := createTestOIDCProviderForTrust(t, server, idp.issuer, "versitygw")
	createTestRoleForTrust(t, server, "web-role",
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"`+providerArn+`"},`+
			`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"`+idp.issuer+`:aud":"versitygw"}}}]}`)

	assume := func(t *testing.T, server *IAMApiServer, subject string, extra url.Values) *http.Response {
		t.Helper()
		params := url.Values{
			"Action":           {"AssumeRoleWithWebIdentity"},
			"RoleArn":          {"arn:aws:iam::000000000000:role/web-role"},
			"RoleSessionName":  {"web-session"},
			"WebIdentityToken": {idp.token(t, subject)},
		}
		for key, values := range extra {
			params[key] = values
		}
		return doSTSAction(t, server, params)
	}
	requireCredentials := func(t *testing.T, resp *http.Response) iamtypes.AssumeRoleWithWebIdentityResult {
		t.Helper()
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("AssumeRoleWithWebIdentity status = %d, body=%s", resp.StatusCode, body)
		}
		var out iamtypes.AssumeRoleWithWebIdentityResponse
		unmarshalXML(t, body, &out)
		requireTokenSizeFields(t, out.Result.Credentials.SessionToken,
			out.Result.PackedPolicySize, out.Result.SessionTokenSize, out.Result.SessionTokenUtilization)
		return out.Result
	}

	const subject = "spiffe://example.org/ns/default/sa/versitygw"

	t.Run("session is sealed and resolves", func(t *testing.T) {
		result := requireCredentials(t, assume(t, server, subject, nil))
		creds := result.Credentials
		if !strings.HasPrefix(creds.SessionToken, sessiontoken.Prefix) {
			t.Fatalf("session token %q is not a sealed token", creds.SessionToken)
		}
		if result.SubjectFromWebIdentityToken != subject {
			t.Errorf("SubjectFromWebIdentityToken = %q", result.SubjectFromWebIdentityToken)
		}
		if store.attempts != 0 {
			t.Fatalf("%d session writes reached the store", store.attempts)
		}

		// What the store would have kept of the web identity is in the token.
		opened, err := keys.Open(creds.SessionToken)
		if err != nil {
			t.Fatal(err)
		}
		if opened.Provider != providerArn || opened.Audience != "versitygw" || opened.Subject != subject {
			t.Errorf("token carries provider %q, audience %q, subject %q", opened.Provider, opened.Audience, opened.Subject)
		}

		session := sessionCaller("web-role", "web-session", creds)
		requireCallerIdentity(t, server, session)
		requireCallerIdentity(t, stored, session)
	})

	t.Run("MinimumSessionTokenSize pads the session token", func(t *testing.T) {
		creds := requireCredentials(t, assume(t, server, subject, url.Values{"MinimumSessionTokenSize": {"3001"}})).Credentials
		if len(creds.SessionToken) != 3004 {
			t.Fatalf("session token is %d bytes, want 3004", len(creds.SessionToken))
		}
		requireCallerIdentity(t, server, sessionCaller("web-role", "web-session", creds))
	})

	// The subject of a web identity token has no bound, and it is the one
	// thing that can make a session too large to seal.
	longSubject := strings.Repeat("s", 3900)
	t.Run("a subject too long for a token", func(t *testing.T) {
		for _, extra := range []url.Values{nil, {"MinimumSessionTokenSize": {"4096"}}} {
			resp := assume(t, server, longSubject, extra)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "<Code>PackedPolicyTooLarge</Code>") {
				t.Fatalf("status = %d, body=%s, want PackedPolicyTooLarge", resp.StatusCode, body)
			}
			if !strings.Contains(body, "<Message>Serialized token too large for session. Token size of ") ||
				!strings.Contains(body, " bytes exceeds the maximum allowed limit of 4096 bytes.</Message>") {
				t.Fatalf("message: %s", body)
			}
		}
		if store.attempts != 0 {
			t.Fatalf("%d session writes reached the store", store.attempts)
		}
	})
	t.Run("the same subject in a stored session", func(t *testing.T) {
		creds := requireCredentials(t, assume(t, stored, longSubject, nil)).Credentials
		requireCallerIdentity(t, server, sessionCaller("web-role", "web-session", creds))
	})

	// The largest subject that still fits is sealed, and resolves.
	t.Run("a long subject that fits", func(t *testing.T) {
		creds := requireCredentials(t, assume(t, server, strings.Repeat("s", 2500), nil)).Credentials
		if len(creds.SessionToken) <= 2500 || len(creds.SessionToken) > iamutil.MaxSessionTokenSize {
			t.Fatalf("session token is %d bytes", len(creds.SessionToken))
		}
		requireCallerIdentity(t, server, sessionCaller("web-role", "web-session", creds))
	})
}
