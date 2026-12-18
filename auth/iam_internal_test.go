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
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var internalTestRoot = Account{Access: "root", Secret: "rootsecret", Role: RoleAdmin}

// encryptionKeyLine returns the key made of 32 bytes counting up from first,
// as a line of a key file.
func encryptionKeyLine(first byte) string {
	material := make([]byte, 32)
	for i := range material {
		material[i] = first + byte(i)
	}
	return base64.StdEncoding.EncodeToString(material)
}

// writeEncryptionKeys writes a key file holding lines and returns its path.
func writeEncryptionKeys(t *testing.T, path string, lines ...string) string {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "iam-encryption.keys")
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// encryptedWithKey checks that the IAM file name in dir is one line in the
// encrypted format, and returns the id of the key that encrypted it, read
// from the file's cleartext header. The format leaves room for nothing but
// the key id and the output of XAES-256-GCM.
func encryptedWithKey(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	line, ended := strings.CutSuffix(string(data), "\n")
	body, prefixed := strings.CutPrefix(line, "vgwiam1.")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if !ended || !prefixed || strings.ContainsAny(body, "\r\n") || err != nil || len(raw) < 4+24+16 {
		t.Fatalf("%s is not an encrypted accounts file: %q", name, data)
	}
	return hex.EncodeToString(raw[:4])
}

// keyIDInSummary returns the id of the key a ReloadEncryptionKeys summary
// says the accounts file is encrypted with.
func keyIDInSummary(t *testing.T, summary string) string {
	t.Helper()
	_, after, ok := strings.Cut(summary, "users.json is encrypted with key ")
	if !ok || len(after) < 8 {
		t.Fatalf("summary %q names no key", summary)
	}
	return after[:8]
}

// wantAccounts checks that the accounts file name in dir holds the accounts
// want, read as a gateway reads users.json: encrypted with the keys of
// keyFile, in the format encryptedWithKey checks, or as JSON when keyFile is
// empty. It reads a copy of the file, so nothing is written in dir.
func wantAccounts(t *testing.T, dir, name, keyFile string, want ...Account) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var opts []InternalOption
	if keyFile != "" {
		encryptedWithKey(t, dir, name)
		opts = append(opts, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	}

	probe := t.TempDir()
	if err := os.WriteFile(filepath.Join(probe, iamFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	iam, err := NewInternal(internalTestRoot, probe, opts...)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if got, err := iam.ListUserAccounts(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%s holds %+v, %v, want %+v", name, got, err, want)
	}
}

func TestInternalIAMEncrypted(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeEncryptionKeys(t, "", encryptionKeyLine(1))

	iam, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	if err != nil {
		t.Fatalf("NewInternal: %v", err)
	}

	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser, UserID: 1001, GroupID: 1002, ProjectID: 1003}
	bob := Account{Access: "bob-access", Secret: "bob-secret", Role: RoleUserPlus}
	for _, acct := range []Account{alice, bob} {
		if err := iam.CreateAccount(acct); err != nil {
			t.Fatalf("CreateAccount(%s): %v", acct.Access, err)
		}
	}
	if err := iam.CreateAccount(alice); !errors.Is(err, ErrUserExists) {
		t.Errorf("CreateAccount of an existing account: %v, want ErrUserExists", err)
	}

	got, err := iam.GetUserAccount(alice.Access)
	if err != nil || got != alice {
		t.Errorf("GetUserAccount = %+v, %v, want %+v", got, err, alice)
	}
	if got, err := iam.GetUserAccount(internalTestRoot.Access); err != nil || got != internalTestRoot {
		t.Errorf("GetUserAccount of root = %+v, %v", got, err)
	}
	if _, err := iam.GetUserAccount("nobody"); err != ErrNoSuchUser {
		t.Errorf("GetUserAccount of an unknown account: %v, want ErrNoSuchUser", err)
	}

	newSecret := "alice-rotated-secret"
	if err := iam.UpdateUserAccount(alice.Access, MutableProps{Secret: &newSecret, Role: RoleAdmin}); err != nil {
		t.Fatalf("UpdateUserAccount: %v", err)
	}
	aliceBefore := alice
	alice.Secret, alice.Role = newSecret, RoleAdmin

	accounts, err := iam.ListUserAccounts()
	if err != nil || !reflect.DeepEqual(accounts, []Account{alice, bob}) {
		t.Errorf("ListUserAccounts = %+v, %v", accounts, err)
	}
	missing, err := iam.ResolveAccounts([]string{alice.Access, "nobody", bob.Access})
	if err != nil || !reflect.DeepEqual(missing, []string{"nobody"}) {
		t.Errorf("ResolveAccounts = %v, %v", missing, err)
	}

	// Both files are encrypted as a whole, so they say nothing about the
	// accounts: not their secrets, and not their names or roles either.
	// The backup holds the accounts before the last change.
	wantAccounts(t, dir, iamFile, keyFile, alice, bob)
	wantAccounts(t, dir, iamBackupFile, keyFile, aliceBefore, bob)

	// Another instance with the same keys reads what this one wrote.
	again, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	if err != nil {
		t.Fatalf("NewInternal on an encrypted directory: %v", err)
	}
	if got, err := again.GetUserAccount(alice.Access); err != nil || got != alice {
		t.Errorf("GetUserAccount from another instance = %+v, %v", got, err)
	}

	if err := iam.DeleteUserAccount(bob.Access); err != nil {
		t.Fatalf("DeleteUserAccount: %v", err)
	}
	if _, err := again.GetUserAccount(bob.Access); err != ErrNoSuchUser {
		t.Errorf("GetUserAccount of a deleted account: %v, want ErrNoSuchUser", err)
	}

	// Without the keys the directory is refused, and says why.
	_, err = NewInternal(internalTestRoot, dir)
	if err == nil || !strings.Contains(err.Error(), "--iam-encryption-keys") || !strings.Contains(err.Error(), iamFile) {
		t.Errorf("NewInternal without keys on an encrypted directory: %v", err)
	}
	// And so it is with keys that did not encrypt it.
	_, err = NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{
		KeyFile: writeEncryptionKeys(t, "", encryptionKeyLine(101)),
	}))
	if id := encryptedWithKey(t, dir, iamFile); err == nil || !strings.Contains(err.Error(), "encrypted with key "+id) {
		t.Errorf("NewInternal with other keys: %v, want an error naming key %s", err, id)
	}
}

func TestInternalIAMEncryptionMigration(t *testing.T) {
	dir := t.TempDir()
	keyFile := writeEncryptionKeys(t, "", encryptionKeyLine(1))
	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser}
	bob := Account{Access: "bob-access", Secret: "bob-secret", Role: RoleAdmin}

	// A directory that has been in use without encryption.
	plain, err := NewInternal(internalTestRoot, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range []Account{alice, bob} {
		if err := plain.CreateAccount(acct); err != nil {
			t.Fatal(err)
		}
	}
	wantAccounts(t, dir, iamFile, "", alice, bob)
	wantAccounts(t, dir, iamBackupFile, "", alice)
	before, err := os.ReadFile(filepath.Join(dir, iamFile))
	if err != nil {
		t.Fatal(err)
	}

	// Turning the keys on is not enough: the file is refused as it is, and
	// the error says how to have it encrypted.
	_, err = NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	if err == nil || !strings.Contains(err.Error(), "is not encrypted") || !strings.Contains(err.Error(), "--iam-encryption-migrate") {
		t.Fatalf("NewInternal with keys on an unencrypted directory: %v", err)
	}
	if after, err := os.ReadFile(filepath.Join(dir, iamFile)); err != nil || !bytes.Equal(after, before) {
		t.Errorf("the refused accounts file was changed: %v", err)
	}

	migrated, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile, Migrate: true}))
	if err != nil {
		t.Fatalf("NewInternal with Migrate: %v", err)
	}
	wantAccounts(t, dir, iamFile, keyFile, alice, bob)
	wantAccounts(t, dir, iamBackupFile, keyFile, alice)
	accounts, err := migrated.ListUserAccounts()
	if err != nil || !reflect.DeepEqual(accounts, []Account{alice, bob}) {
		t.Errorf("ListUserAccounts after the migration = %+v, %v", accounts, err)
	}
	if summary := migrated.encryptionSummary(); !strings.Contains(summary, "turn it off (--iam-encryption-migrate)") {
		t.Errorf("summary with Migrate on = %q", summary)
	}

	// From then on the directory starts without Migrate.
	iam, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	if err != nil {
		t.Fatalf("NewInternal after the migration: %v", err)
	}
	if got, err := iam.GetUserAccount(bob.Access); err != nil || got != bob {
		t.Errorf("GetUserAccount after the migration = %+v, %v", got, err)
	}
	if summary := iam.encryptionSummary(); strings.Contains(summary, "migrat") {
		t.Errorf("summary with Migrate off = %q", summary)
	}
}

func TestInternalIAMReloadEncryptionKeys(t *testing.T) {
	dir := t.TempDir()
	a, b := encryptionKeyLine(1), encryptionKeyLine(101)
	keyFile := writeEncryptionKeys(t, "", a)
	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser}

	iam, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keyFile}))
	if err != nil {
		t.Fatal(err)
	}
	if err := iam.CreateAccount(alice); err != nil {
		t.Fatal(err)
	}
	if err := iam.CreateAccount(Account{Access: "bob-access", Secret: "bob-secret", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}
	idA := encryptedWithKey(t, dir, iamFile)
	if summary := iam.encryptionSummary(); keyIDInSummary(t, summary) != idA || !strings.Contains(summary, "(file: "+keyFile+")") {
		t.Errorf("summary = %q, want key %s from file %s", summary, idA, keyFile)
	}
	reload := func(lines ...string) string {
		t.Helper()
		writeEncryptionKeys(t, keyFile, lines...)
		summary, err := iam.ReloadEncryptionKeys()
		if err != nil {
			t.Fatalf("ReloadEncryptionKeys: %v", err)
		}
		return summary
	}
	stillReads := func(name string) {
		t.Helper()
		if got, err := iam.GetUserAccount(alice.Access); err != nil || got != alice {
			t.Errorf("%s: GetUserAccount = %+v, %v", name, got, err)
		}
	}

	// The new key in front: both files move to it, and the old key still
	// decrypts.
	summary := reload(b, a)
	idB := keyIDInSummary(t, summary)
	if idB == idA || !strings.Contains(summary, "also decrypting with key "+idA) {
		t.Errorf("summary after the new key was put in front = %q", summary)
	}
	for _, name := range []string{iamFile, iamBackupFile} {
		if got := encryptedWithKey(t, dir, name); got != idB {
			t.Errorf("%s is encrypted with key %s, want %s", name, got, idB)
		}
	}
	stillReads("with both keys")

	// The old key removed.
	if summary := reload(b); keyIDInSummary(t, summary) != idB || strings.Contains(summary, idA) {
		t.Errorf("summary after the old key was removed = %q", summary)
	}
	stillReads("with the new key alone")

	// A key file that lost the key in use is refused, and so is one that
	// is not a key file. The accounts stay readable through both.
	writeEncryptionKeys(t, keyFile, a)
	if _, err := iam.ReloadEncryptionKeys(); err == nil || !strings.Contains(err.Error(), "encrypted with key "+idB) {
		t.Errorf("ReloadEncryptionKeys without the key in use: %v, want an error naming key %s", err, idB)
	}
	stillReads("after a refused reload")
	writeEncryptionKeys(t, keyFile, "not a key")
	if _, err := iam.ReloadEncryptionKeys(); err == nil {
		t.Error("ReloadEncryptionKeys accepted a file that is not a key file")
	}
	stillReads("after a reload of a bad file")
	if err := iam.CreateAccount(Account{Access: "carol-access", Secret: "carol-secret", Role: RoleUser}); err != nil {
		t.Errorf("CreateAccount after refused reloads: %v", err)
	}
	if got := encryptedWithKey(t, dir, iamFile); got != idB {
		t.Errorf("%s is encrypted with key %s after refused reloads, want %s", iamFile, got, idB)
	}

	// A service that is not encrypting says so, and has nothing to reload.
	if !iam.EncryptsAccounts() {
		t.Error("EncryptsAccounts of an encrypting service = false")
	}
	plain, err := NewInternal(internalTestRoot, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if plain.EncryptsAccounts() {
		t.Error("EncryptsAccounts without encryption = true")
	}
	if summary, err := plain.ReloadEncryptionKeys(); summary != "" || err != nil {
		t.Errorf("ReloadEncryptionKeys without encryption = %q, %v", summary, err)
	}
}

// The keys can come from code instead of a file.
func TestInternalIAMEncryptionKeySource(t *testing.T) {
	dir := t.TempDir()
	keys := encryptionKeyLine(1)
	source := func() ([]byte, error) { return []byte(keys), nil }

	iam, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{Keys: source}))
	if err != nil {
		t.Fatalf("NewInternal: %v", err)
	}
	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser}
	if err := iam.CreateAccount(alice); err != nil {
		t.Fatal(err)
	}
	wantAccounts(t, dir, iamFile, writeEncryptionKeys(t, "", keys), alice)
	if summary := iam.encryptionSummary(); !strings.Contains(summary, "(supplied by the embedder)") {
		t.Errorf("summary = %q", summary)
	}

	keys = encryptionKeyLine(101) + "\n" + keys
	summary, err := iam.ReloadEncryptionKeys()
	if err != nil {
		t.Fatalf("ReloadEncryptionKeys: %v", err)
	}
	if got := encryptedWithKey(t, dir, iamFile); got != keyIDInSummary(t, summary) {
		t.Errorf("%s is encrypted with key %s, the summary says %q", iamFile, got, summary)
	}

	for name, enc := range map[string]InternalEncryption{
		"no keys at all":             {},
		"a key file and a source":    {KeyFile: writeEncryptionKeys(t, "", keys), Keys: source},
		"a key file that is missing": {KeyFile: filepath.Join(t.TempDir(), "missing")},
		"a key file with no key":     {KeyFile: writeEncryptionKeys(t, "", "# none")},
		"a source that fails":        {Keys: func() ([]byte, error) { return nil, fmt.Errorf("secret manager down") }},
	} {
		if _, err := NewInternal(internalTestRoot, t.TempDir(), WithInternalEncryption(enc)); err == nil {
			t.Errorf("NewInternal with %s succeeded", name)
		}
	}
}

// Encryption keys are for the internal IAM service alone. With any other one
// nothing would be encrypted, so the keys are refused before the service is
// set up.
func TestNewRefusesEncryptionWithOtherIAMServices(t *testing.T) {
	keyFile := writeEncryptionKeys(t, "", encryptionKeyLine(1))
	const want = "only supported with the internal IAM service (--iam-dir)"

	for name, opts := range map[string]Opts{
		"single account mode":       {},
		"LDAP":                      {LDAPServerURL: "ldap://127.0.0.1:1"},
		"S3":                        {S3Endpoint: "http://127.0.0.1:1"},
		"Azure":                     {AzureContainer: "iam"},
		"Vault":                     {VaultEndpointURL: "http://127.0.0.1:1"},
		"FreeIPA":                   {IpaHost: "https://127.0.0.1:1"},
		"standalone":                {StandaloneIAMEndpoint: "/nonexistent/iam.sock"},
		"standalone ahead of a dir": {StandaloneIAMEndpoint: "/nonexistent/iam.sock", Dir: t.TempDir()},
	} {
		opts.RootAccount = internalTestRoot

		withFile := opts
		withFile.EncryptionKeyFile = keyFile
		if _, err := New(&withFile); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s with a key file: %v, want an error with %q", name, err, want)
		}

		withSource := opts
		withSource.EncryptionKeys = func() ([]byte, error) { return []byte(encryptionKeyLine(1)), nil }
		withSource.EncryptionMigrate = true
		if _, err := New(&withSource); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s with a key source: %v, want an error with %q", name, err, want)
		}
	}

	// Migration is nothing without keys, whichever service is configured.
	for name, opts := range map[string]Opts{
		"single account mode": {},
		"internal":            {Dir: t.TempDir()},
		"LDAP":                {LDAPServerURL: "ldap://127.0.0.1:1"},
	} {
		opts.RootAccount = internalTestRoot
		opts.EncryptionMigrate = true
		if _, err := New(&opts); err == nil || !strings.Contains(err.Error(), "requires IAM encryption keys (--iam-encryption-keys)") {
			t.Errorf("%s with migration and no keys: %v", name, err)
		}
	}
}

func TestNewInternalIAMWithEncryption(t *testing.T) {
	a, b := encryptionKeyLine(1), encryptionKeyLine(101)
	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser}

	for _, cacheDisable := range []bool{false, true} {
		dir := t.TempDir()
		keyFile := writeEncryptionKeys(t, "", a)
		// The internal service is selected ahead of the ones below it, and
		// then takes the keys.
		iam, err := New(&Opts{
			RootAccount:       internalTestRoot,
			Dir:               dir,
			EncryptionKeyFile: keyFile,
			LDAPServerURL:     "ldap://127.0.0.1:1",
			CacheDisable:      cacheDisable,
			CacheTTL:          60,
			CachePrune:        60,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := iam.CreateAccount(alice); err != nil {
			t.Fatal(err)
		}
		wantAccounts(t, dir, iamFile, keyFile, alice)
		idA := encryptedWithKey(t, dir, iamFile)

		// The keys are reloaded through the cache in front of the service
		// as well as on the service itself.
		reloader, ok := iam.(EncryptionKeyReloader)
		if !ok || !reloader.EncryptsAccounts() {
			t.Fatalf("%T does not report that it encrypts its accounts", iam)
		}
		writeEncryptionKeys(t, keyFile, b, a)
		summary, err := reloader.ReloadEncryptionKeys()
		if err != nil {
			t.Fatalf("ReloadEncryptionKeys: %v", err)
		}
		if got := encryptedWithKey(t, dir, iamFile); got == idA || got != keyIDInSummary(t, summary) {
			t.Errorf("%s is encrypted with key %s after the reload, the summary says %q", iamFile, got, summary)
		}
		if got, err := iam.GetUserAccount(alice.Access); err != nil || got != alice {
			t.Errorf("GetUserAccount after the reload = %+v, %v", got, err)
		}
		if err := iam.Shutdown(); err != nil {
			t.Error(err)
		}
	}

	// A cache in front of a service that encrypts nothing says so, and
	// reloads nothing.
	plain, err := NewInternal(internalTestRoot, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, service := range map[string]IAMService{
		"a single account service":        NewIAMServiceSingle(internalTestRoot),
		"an internal service unencrypted": plain,
	} {
		cache := NewCache(service, 60, 60)
		if cache.EncryptsAccounts() {
			t.Errorf("EncryptsAccounts on a cache of %s = true", name)
		}
		if summary, err := cache.ReloadEncryptionKeys(); summary != "" || err != nil {
			t.Errorf("ReloadEncryptionKeys on a cache of %s = %q, %v", name, summary, err)
		}
		cache.Shutdown()
	}
}

func TestEncryptAndDecryptInternalIAM(t *testing.T) {
	dir := t.TempDir()
	a, b := encryptionKeyLine(1), encryptionKeyLine(101)
	keysOf := func(lines ...string) string {
		return writeEncryptionKeys(t, "", lines...)
	}
	alice := Account{Access: "alice-access", Secret: "alice-secret", Role: RoleUser}
	bob := Account{Access: "bob-access", Secret: "bob-secret", Role: RoleAdmin}

	plain, err := NewInternal(internalTestRoot, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range []Account{alice, bob} {
		if err := plain.CreateAccount(acct); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(filepath.Join(dir, iamFile))
	if err != nil {
		t.Fatal(err)
	}

	var logged []string
	logf := func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }

	if err := EncryptInternalIAM(dir, keysOf(a), logf); err != nil {
		t.Fatalf("EncryptInternalIAM: %v", err)
	}
	wantAccounts(t, dir, iamFile, keysOf(a), alice, bob)
	wantAccounts(t, dir, iamBackupFile, keysOf(a), alice)
	if len(logged) != 2 {
		t.Errorf("EncryptInternalIAM logged %q", logged)
	}
	idA := encryptedWithKey(t, dir, iamFile)

	// A gateway given the keys starts on the directory with no migration.
	iam, err := NewInternal(internalTestRoot, dir, WithInternalEncryption(InternalEncryption{KeyFile: keysOf(a)}))
	if err != nil {
		t.Fatalf("NewInternal on a directory EncryptInternalIAM encrypted: %v", err)
	}
	if accounts, err := iam.ListUserAccounts(); err != nil || !reflect.DeepEqual(accounts, []Account{alice, bob}) {
		t.Errorf("ListUserAccounts = %+v, %v", accounts, err)
	}

	// A backup it cannot read is an error, and once it can, running it
	// again finishes the backup.
	backupPath := filepath.Join(dir, iamBackupFile)
	saved, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(backupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := EncryptInternalIAM(dir, keysOf(b, a), logf); err == nil || !strings.Contains(err.Error(), iamBackupFile) {
		t.Errorf("EncryptInternalIAM with a backup it cannot read: %v, want an error naming %s", err, iamBackupFile)
	}
	if err := os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	// With a new key in front it moves both files to that key.
	if err := EncryptInternalIAM(dir, keysOf(b, a), logf); err != nil {
		t.Fatalf("EncryptInternalIAM with a new key: %v", err)
	}
	for _, name := range []string{iamFile, iamBackupFile} {
		if got := encryptedWithKey(t, dir, name); got == idA {
			t.Errorf("%s is still encrypted with key %s", name, idA)
		}
	}

	// The key that no longer encrypts the files does not decrypt them.
	if err := DecryptInternalIAM(dir, keysOf(a), logf); err == nil {
		t.Error("DecryptInternalIAM with the old key alone succeeded")
	}
	wantAccounts(t, dir, iamFile, keysOf(b), alice, bob)

	if err := DecryptInternalIAM(dir, keysOf(b), logf); err != nil {
		t.Fatalf("DecryptInternalIAM: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, iamFile)); err != nil || !bytes.Equal(got, original) {
		t.Errorf("decrypted accounts file = %q, %v, want %q", got, err, original)
	}
	wantAccounts(t, dir, iamBackupFile, "", alice)
	// A gateway without keys starts on the directory again.
	if _, err := NewInternal(internalTestRoot, dir); err != nil {
		t.Errorf("NewInternal on a decrypted directory: %v", err)
	}

	empty := t.TempDir()
	for name, convert := range map[string]func(string, string, func(string, ...any)) error{
		"EncryptInternalIAM": EncryptInternalIAM,
		"DecryptInternalIAM": DecryptInternalIAM,
	} {
		if err := convert(empty, keysOf(a), nil); err == nil || !strings.Contains(err.Error(), "holds no "+iamFile) {
			t.Errorf("%s of a directory with no accounts file: %v", name, err)
		}
		if err := convert(dir, keysOf("not a key"), nil); err == nil {
			t.Errorf("%s with a bad key file succeeded", name)
		}
		if err := convert(dir, filepath.Join(empty, "missing"), nil); err == nil {
			t.Errorf("%s with a missing key file succeeded", name)
		}
		if err := convert(dir, "", nil); err == nil {
			t.Errorf("%s with no key file succeeded", name)
		}
	}
	if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
		t.Errorf("a directory with no accounts file was written to: %v, %v", entries, err)
	}
}
