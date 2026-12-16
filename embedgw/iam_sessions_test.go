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

package embedgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/versity/versitygw/iamapi/private"
	"github.com/versity/versitygw/iamapi/storage"
)

const sealedTokenPrefix = "vgw1."

// newSessionTokenKey returns one line of a session token key file, made
// the way the documentation tells an operator to make one.
func newSessionTokenKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key) + "\n"
}

// writeKeyFile replaces the key file at path in one step, so that a reload
// never reads half of it.
func writeKeyFile(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// sessionTestService is a running IAM service a test talks to over its
// public and private unix sockets.
type sessionTestService struct {
	t           *testing.T
	publicSock  string
	privateSock string
	sigHup      chan struct{}
	errCh       chan error
	cancel      context.CancelFunc
	stopped     bool
}

// startSessionTestService runs the IAM service on store with the session
// settings of cfg, and waits until both of its listeners accept.
func startSessionTestService(t *testing.T, store storage.Storer, cfg IAMConfig) *sessionTestService {
	t.Helper()

	// A unix socket path is limited to ~104 bytes on macOS, which t.TempDir()
	// can exceed once it embeds the test name.
	sockDir, err := os.MkdirTemp("", "vgw-iam")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })

	ctx, cancel := context.WithCancel(context.Background())
	svc := &sessionTestService{
		t:           t,
		publicSock:  filepath.Join(sockDir, "api.sock"),
		privateSock: filepath.Join(sockDir, "priv.sock"),
		sigHup:      make(chan struct{}),
		errCh:       make(chan error, 1),
		cancel:      cancel,
	}

	cfg.RootUserAccess, cfg.RootUserSecret = "root", "secret"
	cfg.Ports, cfg.PrivatePorts = []string{svc.publicSock}, []string{svc.privateSock}
	cfg.MaxConnections, cfg.MaxRequests = 64, 64
	cfg.Quiet = true
	cfg.Store = store
	cfg.SigHup = svc.sigHup
	go func() { svc.errCh <- RunIAMAPI(ctx, &cfg) }()
	t.Cleanup(svc.stop)

	deadline := time.Now().Add(10 * time.Second)
	for _, sock := range []string{svc.publicSock, svc.privateSock} {
		for {
			conn, err := net.Dial("unix", sock)
			if err == nil {
				conn.Close()
				break
			}
			select {
			case runErr := <-svc.errCh:
				svc.stopped = true
				t.Fatalf("RunIAMAPI exited early: %v", runErr)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %v", filepath.Base(sock), err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return svc
}

// stop shuts the service down and waits for it, as a restart does.
func (s *sessionTestService) stop() {
	if s.stopped {
		return
	}
	s.stopped = true
	s.cancel()
	select {
	case err := <-s.errCh:
		if err != nil {
			s.t.Errorf("RunIAMAPI: %v", err)
		}
	case <-time.After(15 * time.Second):
		s.t.Error("RunIAMAPI did not return after cancel")
	}
}

// reload sends the service a SIGHUP and returns once it has acted on it.
// The service takes one notification at a time, so it has finished with the
// first by the time it takes a second. The second reloads the same keys.
func (s *sessionTestService) reload() {
	s.t.Helper()
	for range 2 {
		select {
		case s.sigHup <- struct{}{}:
		case err := <-s.errCh:
			s.stopped = true
			s.t.Fatalf("RunIAMAPI exited: %v", err)
		case <-time.After(10 * time.Second):
			s.t.Fatal("RunIAMAPI is not receiving SIGHUP notifications")
		}
	}
}

func unixHTTPClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
}

func (s *sessionTestService) iamClient() *iam.Client {
	return iam.New(iam.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("root", "secret", ""),
		BaseEndpoint: aws.String("http://localhost"),
		HTTPClient:   unixHTTPClient(s.publicSock),
	})
}

func (s *sessionTestService) stsClient(access, secret, token string) *sts.Client {
	return sts.New(sts.Options{
		Region:           "us-east-1",
		Credentials:      credentials.NewStaticCredentialsProvider(access, secret, token),
		BaseEndpoint:     aws.String("http://localhost"),
		HTTPClient:       unixHTTPClient(s.publicSock),
		RetryMaxAttempts: 1,
	})
}

// sessionTestFixture is a user allowed to assume a role, and the role.
type sessionTestFixture struct {
	userAccess, userSecret string
	roleArn                string
}

// createSessionTestFixture creates the user and the role through the
// service's public API.
func (s *sessionTestService) createSessionTestFixture() sessionTestFixture {
	s.t.Helper()
	ctx := context.Background()
	client := s.iamClient()

	if _, err := client.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("alice")}); err != nil {
		s.t.Fatalf("CreateUser: %v", err)
	}
	if _, err := client.PutUserPolicy(ctx, &iam.PutUserPolicyInput{
		UserName:       aws.String("alice"),
		PolicyName:     aws.String("assume"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}`),
	}); err != nil {
		s.t.Fatalf("PutUserPolicy: %v", err)
	}
	key, err := client.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("alice")})
	if err != nil {
		s.t.Fatalf("CreateAccessKey: %v", err)
	}
	role, err := client.CreateRole(ctx, &iam.CreateRoleInput{
		RoleName:                 aws.String("reader"),
		AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}`),
	})
	if err != nil {
		s.t.Fatalf("CreateRole: %v", err)
	}
	return sessionTestFixture{
		userAccess: aws.ToString(key.AccessKey.AccessKeyId),
		userSecret: aws.ToString(key.AccessKey.SecretAccessKey),
		roleArn:    aws.ToString(role.Role.Arn),
	}
}

func (s *sessionTestService) assumeRole(fixture sessionTestFixture, sessionName string) ststypes.Credentials {
	s.t.Helper()
	out, err := s.stsClient(fixture.userAccess, fixture.userSecret, "").AssumeRole(context.Background(), &sts.AssumeRoleInput{
		RoleArn:         aws.String(fixture.roleArn),
		RoleSessionName: aws.String(sessionName),
	})
	if err != nil {
		s.t.Fatalf("AssumeRole %s: %v", sessionName, err)
	}
	return *out.Credentials
}

// publicError returns the error code the public API answers a
// GetCallerIdentity signed with creds, "" when it succeeds.
func (s *sessionTestService) publicError(creds ststypes.Credentials) string {
	s.t.Helper()
	_, err := s.stsClient(aws.ToString(creds.AccessKeyId), aws.ToString(creds.SecretAccessKey), aws.ToString(creds.SessionToken)).
		GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err == nil {
		return ""
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		s.t.Fatalf("GetCallerIdentity: %v", err)
	}
	return apiErr.ErrorCode()
}

// privateError returns the error code the private listener answers the S3
// gateway asking for the signing key of creds, "" when it hands one out.
func (s *sessionTestService) privateError(creds ststypes.Credentials) string {
	s.t.Helper()
	body, err := json.Marshal(private.DeriveSigningKeyRequest{
		AccessKeyID:  aws.ToString(creds.AccessKeyId),
		SessionToken: aws.ToString(creds.SessionToken),
		Date:         time.Now().UTC().Format("20060102"),
		Region:       "us-east-1",
		Service:      "s3",
	})
	if err != nil {
		s.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost"+private.DerivePath, bytes.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(private.ProtocolHeader, strconv.Itoa(private.ProtocolVersion))
	hash := sha256.Sum256(body)
	if err := awsv4.NewSigner().SignHTTP(context.Background(),
		aws.Credentials{AccessKeyID: "root", SecretAccessKey: "secret"},
		req, hex.EncodeToString(hash[:]), "iam", "us-east-1", time.Now().UTC(),
	); err != nil {
		s.t.Fatalf("sign derive-signing-key request: %v", err)
	}
	resp, err := unixHTTPClient(s.privateSock).Do(req)
	if err != nil {
		s.t.Fatalf("derive-signing-key: %v", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		var out private.DeriveSigningKeyResponse
		if err := json.Unmarshal(respBody, &out); err != nil || len(out.DerivedKey) == 0 {
			s.t.Fatalf("derive-signing-key response %s: %v", respBody, err)
		}
		return ""
	}
	var errBody struct{ Code string }
	if err := json.Unmarshal(respBody, &errBody); err != nil || errBody.Code == "" {
		s.t.Fatalf("derive-signing-key status %d: %s", resp.StatusCode, respBody)
	}
	return errBody.Code
}

// requireSessions checks how the service answers for each session on both
// of its listeners: resolved, or refused as a token that is not its own.
func (s *sessionTestService) requireSessions(when string, valid, invalid []ststypes.Credentials) {
	s.t.Helper()
	for _, creds := range valid {
		if code := s.publicError(creds); code != "" {
			s.t.Fatalf("%s: session %s on the public API: %s", when, aws.ToString(creds.AccessKeyId), code)
		}
		if code := s.privateError(creds); code != "" {
			s.t.Fatalf("%s: session %s on the private listener: %s", when, aws.ToString(creds.AccessKeyId), code)
		}
	}
	for _, creds := range invalid {
		if code := s.publicError(creds); code != "InvalidClientTokenId" {
			s.t.Fatalf("%s: session %s on the public API: %q, want InvalidClientTokenId", when, aws.ToString(creds.AccessKeyId), code)
		}
		if code := s.privateError(creds); code != private.CodeInvalidToken {
			s.t.Fatalf("%s: session %s on the private listener: %q, want %s", when, aws.ToString(creds.AccessKeyId), code, private.CodeInvalidToken)
		}
	}
}

// sealingKeyID returns the id of the key a sealed session token names.
func sealingKeyID(t *testing.T, creds ststypes.Credentials) string {
	t.Helper()
	body, ok := strings.CutPrefix(aws.ToString(creds.SessionToken), sealedTokenPrefix)
	if !ok {
		t.Fatalf("session token %q is not a sealed token", aws.ToString(creds.SessionToken))
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) < 4 {
		t.Fatalf("session token %q: %v", aws.ToString(creds.SessionToken), err)
	}
	return hex.EncodeToString(raw[:4])
}

func isSealed(creds ststypes.Credentials) bool {
	return strings.HasPrefix(aws.ToString(creds.SessionToken), sealedTokenPrefix)
}

func TestRunIAMAPIValidatesSessionConfig(t *testing.T) {
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "good.keys")
	writeKeyFile(t, goodFile, "# session token keys\n"+newSessionTokenKey(t))
	emptyFile := filepath.Join(dir, "empty.keys")
	writeKeyFile(t, emptyFile, "# no key yet\n\n")
	shortFile := filepath.Join(dir, "short.keys")
	writeKeyFile(t, shortFile, base64.StdEncoding.EncodeToString(make([]byte, 16))+"\n")
	secret := newSessionTokenKey(t)
	repeatedFile := filepath.Join(dir, "repeated.keys")
	writeKeyFile(t, repeatedFile, secret+secret)

	tests := []struct {
		name    string
		mutate  func(*IAMConfig)
		wantErr string
	}{
		{
			name:    "stateless sessions without keys",
			mutate:  func(cfg *IAMConfig) { cfg.StatelessSessions = true },
			wantErr: "stateless sessions require session token keys",
		},
		{
			name: "keys from a file and from code",
			mutate: func(cfg *IAMConfig) {
				cfg.SessionTokenKeyFile = goodFile
				cfg.SessionTokenKeys = func() ([]byte, error) { return nil, nil }
			},
			wantErr: "SessionTokenKeyFile and SessionTokenKeys are both set",
		},
		{
			name:    "key file missing",
			mutate:  func(cfg *IAMConfig) { cfg.SessionTokenKeyFile = filepath.Join(dir, "missing.keys") },
			wantErr: "load session token keys",
		},
		{
			name:    "key file with no key",
			mutate:  func(cfg *IAMConfig) { cfg.SessionTokenKeyFile = emptyFile },
			wantErr: "no key found",
		},
		{
			name:    "key of the wrong size",
			mutate:  func(cfg *IAMConfig) { cfg.SessionTokenKeyFile = shortFile },
			wantErr: "line 1: a key is 32 bytes in base64, this is 16 bytes",
		},
		{
			name:    "the same key twice",
			mutate:  func(cfg *IAMConfig) { cfg.SessionTokenKeyFile = repeatedFile },
			wantErr: "line 2 repeats the key on line 1",
		},
		{
			name: "keys from code that cannot be fetched",
			mutate: func(cfg *IAMConfig) {
				cfg.SessionTokenKeys = func() ([]byte, error) { return nil, errors.New("secret manager is down") }
			},
			wantErr: "secret manager is down",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := IAMConfig{
				RootUserAccess: "root",
				RootUserSecret: "secret",
				Ports:          []string{"127.0.0.1:0"},
				MaxConnections: 1,
				MaxRequests:    1,
				IAMDir:         t.TempDir(),
				Quiet:          true,
			}
			tt.mutate(&cfg)

			err := RunIAMAPI(context.Background(), &cfg)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %q, want substring %q", err, tt.wantErr)
			}
			// A refused key file is described by its line, never quoted.
			if strings.Contains(err.Error(), strings.TrimSpace(secret)) {
				t.Fatalf("error quotes a key: %q", err)
			}
		})
	}
}

// TestRunIAMAPIRotatesSessionTokenKeysOnSigHup runs the key rotation the
// documentation gives an operator against a running service: edit the key
// file, send SIGHUP. Sessions are checked on the public API and on the
// private listener the S3 gateway uses, which share the keys.
func TestRunIAMAPIRotatesSessionTokenKeysOnSigHup(t *testing.T) {
	store, err := storage.NewInternal(t.TempDir())
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "session-token.keys")
	oldKey, newKey := newSessionTokenKey(t), newSessionTokenKey(t)
	writeKeyFile(t, keyFile, "# sealing key\n"+oldKey)

	svc := startSessionTestService(t, store, IAMConfig{SessionTokenKeyFile: keyFile, StatelessSessions: true})
	fixture := svc.createSessionTestFixture()

	first := svc.assumeRole(fixture, "first")
	if !isSealed(first) {
		t.Fatalf("session token %q is not a sealed token", aws.ToString(first.SessionToken))
	}
	if _, err := store.GetSession(context.Background(), aws.ToString(first.AccessKeyId)); err == nil {
		t.Fatal("a stateless session was written to the store")
	}
	oldID := sealingKeyID(t, first)
	svc.requireSessions("before the rotation", []ststypes.Credentials{first}, nil)

	// Step 1: the new key goes below the sealing key. It opens tokens and
	// seals none, so instances that have not been given it yet are never
	// handed a token they cannot open.
	writeKeyFile(t, keyFile, oldKey+newKey)
	svc.reload()
	second := svc.assumeRole(fixture, "second")
	if got := sealingKeyID(t, second); got != oldID {
		t.Fatalf("with the new key below the old one, a token names key %s, want the old key %s", got, oldID)
	}
	svc.requireSessions("with the new key added", []ststypes.Credentials{first, second}, nil)

	// Step 2: the new key moves to the top and seals. The old key stays and
	// goes on opening the tokens it sealed.
	writeKeyFile(t, keyFile, newKey+oldKey)
	svc.reload()
	third := svc.assumeRole(fixture, "third")
	newID := sealingKeyID(t, third)
	if newID == oldID {
		t.Fatalf("with the new key on top, a token still names the old key %s", oldID)
	}
	svc.requireSessions("with the new key sealing", []ststypes.Credentials{first, second, third}, nil)

	// A key file that cannot be used changes nothing, whatever is wrong
	// with it: the keys already loaded stay.
	for name, content := range map[string]string{
		"not a key":    "this is not a key\n",
		"no key":       "# every key removed\n",
		"a short key":  newKey + base64.StdEncoding.EncodeToString(make([]byte, 16)) + "\n",
		"a key twice":  newKey + newKey,
		"missing file": "",
	} {
		if name == "missing file" {
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
		} else {
			writeKeyFile(t, keyFile, content)
		}
		svc.reload()
		svc.requireSessions("after a failed reload ("+name+")", []ststypes.Credentials{first, second, third}, nil)
		if got := sealingKeyID(t, svc.assumeRole(fixture, "after-failed-reload")); got != newID {
			t.Fatalf("after a failed reload (%s), a token names key %s, want %s", name, got, newID)
		}
	}

	// Step 3: the old key is removed, which an operator does once the last
	// session it sealed has expired. Removing it earlier, as here, is also
	// how the sessions of a leaked key are ended.
	writeKeyFile(t, keyFile, newKey)
	svc.reload()
	svc.requireSessions("with the old key removed", []ststypes.Credentials{third}, []ststypes.Credentials{first, second})
	fourth := svc.assumeRole(fixture, "fourth")
	if got := sealingKeyID(t, fourth); got != newID {
		t.Fatalf("with the old key removed, a token names key %s, want %s", got, newID)
	}
	svc.requireSessions("with the old key removed", []ststypes.Credentials{fourth}, nil)
}

// TestRunIAMAPISwitchesSessionMode restarts the service with stateless
// sessions turned on and then off again, on the same store and keys: every
// session issued before a restart keeps working after it. The keys come
// from code here, as an embedder with a secret manager supplies them.
func TestRunIAMAPISwitchesSessionMode(t *testing.T) {
	store, err := storage.NewInternal(t.TempDir())
	if err != nil {
		t.Fatalf("init store: %v", err)
	}

	var mu sync.Mutex
	keys, fetchErr := newSessionTokenKey(t), error(nil)
	fetches := 0
	source := func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		return []byte(keys), fetchErr
	}

	// Stored sessions, with the keys already in place.
	svc := startSessionTestService(t, store, IAMConfig{SessionTokenKeys: source})
	fixture := svc.createSessionTestFixture()
	stored := svc.assumeRole(fixture, "stored")
	if isSealed(stored) {
		t.Fatalf("with stateless sessions off, the session token %q is sealed", aws.ToString(stored.SessionToken))
	}
	if _, err := store.GetSession(context.Background(), aws.ToString(stored.AccessKeyId)); err != nil {
		t.Fatalf("stored session is not in the store: %v", err)
	}
	svc.requireSessions("stored mode", []ststypes.Credentials{stored}, nil)
	svc.stop()

	// Stateless sessions turned on.
	svc = startSessionTestService(t, store, IAMConfig{SessionTokenKeys: source, StatelessSessions: true})
	sealed := svc.assumeRole(fixture, "sealed")
	if !isSealed(sealed) {
		t.Fatalf("with stateless sessions on, the session token %q is not sealed", aws.ToString(sealed.SessionToken))
	}
	if _, err := store.GetSession(context.Background(), aws.ToString(sealed.AccessKeyId)); err == nil {
		t.Fatal("a stateless session was written to the store")
	}
	svc.requireSessions("stateless mode", []ststypes.Credentials{stored, sealed}, nil)

	// The keys are fetched again on SIGHUP, and a fetch that fails leaves
	// the keys in place.
	mu.Lock()
	before := fetches
	fetchErr = errors.New("secret manager is down")
	mu.Unlock()
	svc.reload()
	mu.Lock()
	if fetches == before {
		t.Fatal("SIGHUP did not fetch the session token keys again")
	}
	fetchErr = nil
	mu.Unlock()
	svc.requireSessions("after a failed fetch", []ststypes.Credentials{stored, sealed}, nil)
	svc.stop()

	// Stateless sessions turned off again: the sealed session lives on for
	// as long as the keys stay.
	svc = startSessionTestService(t, store, IAMConfig{SessionTokenKeys: source})
	again := svc.assumeRole(fixture, "stored-again")
	if isSealed(again) {
		t.Fatalf("with stateless sessions off again, the session token %q is sealed", aws.ToString(again.SessionToken))
	}
	svc.requireSessions("stored mode again", []ststypes.Credentials{stored, sealed, again}, nil)
	svc.stop()

	// With the keys taken away too, only the stored sessions are left.
	svc = startSessionTestService(t, store, IAMConfig{})
	svc.requireSessions("without keys", []ststypes.Credentials{stored, again}, []ststypes.Credentials{sealed})
}
