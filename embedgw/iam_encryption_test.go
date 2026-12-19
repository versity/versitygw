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
	"context"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
)

// newIAMEncryptionKey returns a fresh key as a line of a key file.
func newIAMEncryptionKey(t *testing.T) string {
	t.Helper()
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(material)
}

// Encryption keys are for the internal IAM service alone: the gateway does
// not start with them and any other IAM service, where they would encrypt
// nothing.
func TestRunVersityGWRefusesIAMEncryptionWithOtherIAMServices(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "iam-encryption.keys")
	writeKeyFile(t, keyFile, newIAMEncryptionKey(t)+"\n")
	const want = "only supported with the internal IAM service (--iam-dir)"

	for name, cfg := range map[string]Config{
		"single account mode": {},
		"LDAP":                {LDAPServerURL: "ldap://127.0.0.1:1"},
		"S3":                  {S3IAMEndpoint: "http://127.0.0.1:1"},
		"Azure":               {AzureIAMContainer: "iam"},
		"Vault":               {VaultEndpointURL: "http://127.0.0.1:1"},
		"FreeIPA":             {IpaHost: "https://127.0.0.1:1"},
		"standalone":          {StandaloneIAMEndpoint: "/nonexistent/iam.sock", IAMDir: t.TempDir()},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.RootUserAccess, cfg.RootUserSecret = "root", "secret"
			cfg.Ports = []string{"127.0.0.1:0"}
			cfg.MaxConnections, cfg.MaxRequests, cfg.MultipartMaxParts = 1, 1, 1
			cfg.IAMEncryptionKeyFile = keyFile

			err := RunVersityGW(context.Background(), backend.BackendUnsupported{}, &cfg)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("RunVersityGW() = %v, want an error with %q", err, want)
			}
		})
	}

	// An IAMService supplied prebuilt is used as it is, so with IAM
	// encryption set it has to be one that encrypts its accounts.
	plain, err := auth.NewInternal(auth.Account{Access: "root", Secret: "secret", Role: auth.RoleAdmin}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"a supplied internal service that does not encrypt": {IAMService: plain, IAMEncryptionKeyFile: keyFile},
		"a supplied single account service":                 {IAMService: auth.NewIAMServiceSingle(auth.Account{Access: "root"}), IAMEncryptionMigrate: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.RootUserAccess, cfg.RootUserSecret = "root", "secret"
			cfg.Ports = []string{"127.0.0.1:0"}
			cfg.MaxConnections, cfg.MaxRequests, cfg.MultipartMaxParts = 1, 1, 1
			cfg.IAMDir = t.TempDir()

			err := RunVersityGW(context.Background(), backend.BackendUnsupported{}, &cfg)
			if err == nil || !strings.Contains(err.Error(), "the IAMService supplied does not encrypt its accounts") {
				t.Fatalf("RunVersityGW() = %v", err)
			}
		})
	}

	t.Run("migration without keys", func(t *testing.T) {
		cfg := Config{
			RootUserAccess:       "root",
			RootUserSecret:       "secret",
			Ports:                []string{"127.0.0.1:0"},
			MaxConnections:       1,
			MaxRequests:          1,
			MultipartMaxParts:    1,
			IAMDir:               t.TempDir(),
			IAMEncryptionMigrate: true,
		}
		err := RunVersityGW(context.Background(), backend.BackendUnsupported{}, &cfg)
		if err == nil || !strings.Contains(err.Error(), "requires IAM encryption keys") {
			t.Fatalf("RunVersityGW() = %v", err)
		}
	})
}

// A SIGHUP makes the gateway read the IAM encryption keys again and encrypt
// the accounts file with the first of them, and a key file it cannot use
// changes nothing. So it is with an IAM service the gateway builds, and with
// one built from IamOpts and supplied to it, as vgwrdma does.
func TestRunVersityGWReloadsIAMEncryptionKeysOnSigHup(t *testing.T) {
	t.Run("built by the gateway", func(t *testing.T) { testIAMEncryptionKeysReloadOnSigHup(t, false) })
	t.Run("supplied", func(t *testing.T) { testIAMEncryptionKeysReloadOnSigHup(t, true) })
}

func testIAMEncryptionKeysReloadOnSigHup(t *testing.T, supplied bool) {
	root := auth.Account{Access: "root", Secret: "secret", Role: auth.RoleAdmin}
	alice := auth.Account{Access: "alice-access", Secret: "alice-secret", Role: auth.RoleUser}
	iamDir := t.TempDir()
	usersFile := filepath.Join(iamDir, "users.json")
	keyDir := t.TempDir()
	keyFile := filepath.Join(keyDir, "iam-encryption.keys")
	oldKey, newKey := newIAMEncryptionKey(t), newIAMEncryptionKey(t)
	writeKeyFile(t, keyFile, oldKey+"\n")

	// opensWith reports whether the accounts file is one a gateway holding
	// only key reads alice from.
	opensWith := func(key string) bool {
		t.Helper()
		path := filepath.Join(keyDir, "probe.keys")
		writeKeyFile(t, path, key+"\n")
		iam, err := auth.NewInternal(root, iamDir, auth.WithInternalEncryption(auth.InternalEncryption{KeyFile: path}))
		if err != nil {
			return false
		}
		got, err := iam.GetUserAccount(alice.Access)
		return err == nil && got == alice
	}

	// The directory a gateway has been running on, encrypted with the old key.
	seed, err := auth.NewInternal(root, iamDir, auth.WithInternalEncryption(auth.InternalEncryption{KeyFile: keyFile}))
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.CreateAccount(alice); err != nil {
		t.Fatal(err)
	}
	if !opensWith(oldKey) || opensWith(newKey) {
		t.Fatal("the accounts file is not encrypted with the old key alone")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	sigHup := make(chan struct{})
	cfg := Config{
		RootUserAccess:       root.Access,
		RootUserSecret:       root.Secret,
		Ports:                []string{port},
		MaxConnections:       1,
		MaxRequests:          1,
		MultipartMaxParts:    1,
		Quiet:                true,
		IAMDir:               iamDir,
		IAMEncryptionKeyFile: keyFile,
		SigHup:               sigHup,
	}
	if supplied {
		iam, err := auth.New(cfg.IamOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer iam.Shutdown()
		cfg.IAMService = iam
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- RunVersityGW(ctx, backend.BackendUnsupported{}, &cfg) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := http.Get("http://" + port + "/")
		if err == nil {
			_ = response.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-runDone
			t.Fatalf("gateway did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// reload sends the gateway a SIGHUP and returns once it has acted on
	// it. The gateway takes one notification at a time, so it has finished
	// with the first by the time it takes a second, which reloads the same
	// keys.
	reload := func() {
		t.Helper()
		for range 2 {
			select {
			case sigHup <- struct{}{}:
			case err := <-runDone:
				t.Fatalf("RunVersityGW exited: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("RunVersityGW is not receiving SIGHUP notifications")
			}
		}
	}

	// The new key in front: the file moves to it.
	writeKeyFile(t, keyFile, newKey+"\n"+oldKey+"\n")
	reload()
	if !opensWith(newKey) || opensWith(oldKey) {
		t.Error("after the reload the accounts file is not encrypted with the new key alone")
	}

	// A key file without the key in use, then one that is no key file:
	// both are refused, and the file stays as it is.
	before, err := os.ReadFile(usersFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"a key file without the key in use": oldKey + "\n",
		"a file that is not a key file":     "not a key\n",
	} {
		writeKeyFile(t, keyFile, content)
		reload()
		after, err := os.ReadFile(usersFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Errorf("%s: the accounts file was rewritten", name)
		}
	}

	// The old key removed.
	writeKeyFile(t, keyFile, newKey+"\n")
	reload()
	if !opensWith(newKey) {
		t.Error("after the old key was removed the accounts file is not read with the new key")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("RunVersityGW() = %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("gateway did not stop after cancellation")
	}
}
