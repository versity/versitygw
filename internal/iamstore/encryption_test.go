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

package iamstore

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const (
	testFile   = "users.json"
	testBackup = "users.json.backup"

	// The JSON an engine writes for alice, and for alice and bob.
	aliceJSON    = `{"users":{"alice":"alice-secret"}}`
	aliceBobJSON = `{"users":{"alice":"alice-secret","bob":"bob-secret"}}`
)

// keyLine returns the key made of 32 bytes counting up from first, as a key
// file line.
func keyLine(first byte) string {
	material := make([]byte, 32)
	for i := range material {
		material[i] = first + byte(i)
	}
	return base64.StdEncoding.EncodeToString(material)
}

// keyFile is a key file a test rewrites.
type keyFile struct {
	mu   sync.Mutex
	data string
	err  error
}

func (f *keyFile) set(lines ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data, f.err = strings.Join(lines, "\n"), nil
}

func (f *keyFile) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *keyFile) read() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []byte(f.data), f.err
}

// testKeys returns keys read from a key file holding lines, and the file.
func testKeys(t *testing.T, lines ...string) (*Keys, *keyFile) {
	t.Helper()
	file := &keyFile{}
	file.set(lines...)
	keys, err := NewKeys(file.read)
	if err != nil {
		t.Fatalf("NewKeys: %v", err)
	}
	return keys, file
}

// keyIDOf returns the id of the key on a key file line.
func keyIDOf(t *testing.T, line string) string {
	t.Helper()
	keys, _ := testKeys(t, line)
	return keys.IDs()[0]
}

// logLines collects what an engine logs.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

func newTestEngine(dir string, opts ...Option) (*Engine[testConfig], error) {
	return New(dir, testFile, testBackup, testConfig{Users: map[string]string{}}, func(conf *testConfig) {
		if conf.Users == nil {
			conf.Users = map[string]string{}
		}
	}, opts...)
}

// setUser stores user in the engine's IAM file.
func setUser(t *testing.T, engine *Engine[testConfig], user, value string) {
	t.Helper()
	if err := trySetUser(engine, user, value); err != nil {
		t.Fatalf("StoreIAM: %v", err)
	}
}

func trySetUser(engine *Engine[testConfig], user, value string) error {
	return engine.StoreIAM(func(data []byte) ([]byte, error) {
		conf, err := engine.ParseIAM(data)
		if err != nil {
			return nil, err
		}
		conf.Users[user] = value
		return json.Marshal(conf)
	})
}

// wantUsers checks what the engine reads from its IAM file.
func wantUsers(t *testing.T, engine *Engine[testConfig], want map[string]string) {
	t.Helper()
	conf, err := engine.GetIAM()
	if err != nil {
		t.Fatalf("GetIAM: %v", err)
	}
	if !reflect.DeepEqual(conf.Users, want) {
		t.Fatalf("users = %v, want %v", conf.Users, want)
	}
}

func readFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fileKeyID returns the id of the key that encrypted the file, read from the
// file's cleartext header.
func fileKeyID(t *testing.T, dir, name string) string {
	t.Helper()
	data := readFile(t, dir, name)
	body, ok := bytes.CutPrefix(data, []byte(encryptedPrefix))
	if !ok {
		t.Fatalf("%s is not encrypted: %q", name, data)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(body)))
	if err != nil || len(raw) < 4 {
		t.Fatalf("%s has no key id: %v", name, err)
	}
	return hex.EncodeToString(raw[:4])
}

// wantEncrypted checks that the file is one line in the encrypted format,
// encrypted with the key that has the id wantID, and that keys decrypt it to
// want. The format leaves no room for anything but the key id and the
// output of XAES-256-GCM, so that is all the file holds.
func wantEncrypted(t *testing.T, dir, name string, keys *Keys, wantID, want string) {
	t.Helper()
	data := readFile(t, dir, name)
	body, prefixed := bytes.CutPrefix(data, []byte(encryptedPrefix))
	body, ended := bytes.CutSuffix(body, []byte("\n"))
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(body))
	if !prefixed || !ended || bytes.ContainsAny(body, "\r\n") || err != nil {
		t.Fatalf("%s is not an encrypted IAM file: %q", name, data)
	}
	if wantLen := 4 + 24 + len(want) + 16; len(raw) != wantLen {
		t.Errorf("%s holds %d bytes, want a key id, a nonce, %d bytes of ciphertext and a tag: %d", name, len(raw), len(want), wantLen)
	}
	if got := fileKeyID(t, dir, name); got != wantID {
		t.Errorf("%s is encrypted with key %s, want %s", name, got, wantID)
	}
	plaintext, _, err := decrypt(keys.ring.Keys(), data)
	if err != nil || string(plaintext) != want {
		t.Errorf("%s decrypts to %s, %v, want %s", name, plaintext, err, want)
	}
}

func TestEncryptedEngineStoresNothingInTheClear(t *testing.T) {
	dir := t.TempDir()
	a := keyLine(1)
	keys, _ := testKeys(t, a)
	idA := keys.IDs()[0]

	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// The file a new engine creates is encrypted from the start.
	wantEncrypted(t, dir, testFile, keys, idA, `{"users":{}}`)
	wantUsers(t, engine, map[string]string{})

	setUser(t, engine, "alice", "alice-secret")
	wantEncrypted(t, dir, testFile, keys, idA, aliceJSON)
	wantUsers(t, engine, map[string]string{"alice": "alice-secret"})

	setUser(t, engine, "bob", "bob-secret")
	wantEncrypted(t, dir, testFile, keys, idA, aliceBobJSON)
	wantUsers(t, engine, map[string]string{"alice": "alice-secret", "bob": "bob-secret"})

	// The backup is the file before the last change, encrypted like it.
	wantEncrypted(t, dir, testBackup, keys, idA, aliceJSON)

	for _, name := range []string{testFile, testBackup} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("%s has mode %o", name, perm)
		}
	}

	// A second engine with the same keys reads what the first one wrote.
	reopened, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatalf("New on an encrypted file: %v", err)
	}
	wantUsers(t, reopened, map[string]string{"alice": "alice-secret", "bob": "bob-secret"})
}

// The same accounts are a different file every time they are written.
func TestEncryptionIsRandomized(t *testing.T) {
	keys, _ := testKeys(t, keyLine(1))
	set := keys.ring.Keys()

	seen := make(map[string]bool)
	for range 16 {
		file, err := encrypt(set, []byte(`{"users":{}}`))
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(file)] {
			t.Fatal("two encryptions of the same file are the same")
		}
		seen[string(file)] = true
		if !bytes.HasPrefix(file, []byte("vgwiam1.")) || !bytes.HasSuffix(file, []byte("\n")) {
			t.Fatalf("encrypted file = %q", file)
		}
	}
}

func TestEncryptedEngineRefusesUnencryptedFile(t *testing.T) {
	dir := t.TempDir()
	plain := []byte(`{"users":{"alice":"alice-secret"}}`)
	oldBackup := []byte(`{"users":{}}`)
	writeFile(t, dir, testFile, plain)
	writeFile(t, dir, testBackup, oldBackup)

	keys, _ := testKeys(t, keyLine(1))
	idA := keys.IDs()[0]
	logs := &logLines{}

	// Without Migrate the file is refused, and nothing is changed.
	_, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Logf: logs.logf}))
	if !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("New on an unencrypted file: %v, want ErrNotEncrypted", err)
	}
	if !strings.Contains(err.Error(), filepath.Join(dir, testFile)) {
		t.Errorf("error %q does not name the file", err)
	}
	if got := readFile(t, dir, testFile); !bytes.Equal(got, plain) {
		t.Errorf("the refused file was changed to %q", got)
	}
	if got := readFile(t, dir, testBackup); !bytes.Equal(got, oldBackup) {
		t.Errorf("the backup of the refused file was changed to %q", got)
	}
	if lines := logs.take(); len(lines) != 0 {
		t.Errorf("logged %q", lines)
	}

	// With Migrate both files are encrypted, and hold what they held.
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: true, Logf: logs.logf}))
	if err != nil {
		t.Fatalf("New with Migrate: %v", err)
	}
	wantEncrypted(t, dir, testFile, keys, idA, string(plain))
	wantEncrypted(t, dir, testBackup, keys, idA, string(oldBackup))
	wantUsers(t, engine, map[string]string{"alice": "alice-secret"})
	lines := logs.take()
	if len(lines) != 2 || !strings.Contains(lines[0], "it was not encrypted") || !strings.Contains(lines[0], idA) {
		t.Errorf("logged %q", lines)
	}

	// Once encrypted, the file needs no Migrate, and Migrate changes nothing.
	for _, migrate := range []bool{false, true} {
		before := readFile(t, dir, testFile)
		if _, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: migrate, Logf: logs.logf})); err != nil {
			t.Fatalf("New with Migrate=%t on an encrypted file: %v", migrate, err)
		}
		if got := readFile(t, dir, testFile); !bytes.Equal(got, before) {
			t.Errorf("New with Migrate=%t rewrote a file encrypted with the first key", migrate)
		}
		if lines := logs.take(); len(lines) != 0 {
			t.Errorf("logged %q", lines)
		}
	}
}

// An unencrypted file that appears while the engine runs is never read, with
// or without Migrate: whoever can write the directory could otherwise hand
// the engine accounts of their own.
func TestEncryptedEngineNeverReadsUnencryptedFile(t *testing.T) {
	for _, migrate := range []bool{false, true} {
		dir := t.TempDir()
		keys, _ := testKeys(t, keyLine(1))
		engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: migrate}))
		if err != nil {
			t.Fatal(err)
		}
		setUser(t, engine, "alice", "alice-secret")
		setUser(t, engine, "bob", "bob-secret")
		backup := readFile(t, dir, testBackup)

		planted := []byte(`{"users":{"mallory":"known-secret"}}`)
		writeFile(t, dir, testFile, planted)

		if _, err := engine.GetIAM(); !errors.Is(err, ErrNotEncrypted) {
			t.Errorf("Migrate=%t: GetIAM of a planted file: %v, want ErrNotEncrypted", migrate, err)
		}
		if err := trySetUser(engine, "carol", "carol-secret"); !errors.Is(err, ErrNotEncrypted) {
			t.Errorf("Migrate=%t: StoreIAM over a planted file: %v, want ErrNotEncrypted", migrate, err)
		}
		// Neither file was written: the planted one is not blessed with
		// the key, and the backup still holds the real accounts.
		if got := readFile(t, dir, testFile); !bytes.Equal(got, planted) {
			t.Errorf("Migrate=%t: StoreIAM rewrote the planted file", migrate)
		}
		if got := readFile(t, dir, testBackup); !bytes.Equal(got, backup) {
			t.Errorf("Migrate=%t: StoreIAM replaced the backup with the planted file", migrate)
		}
		if err := engine.ReloadKeys(); !errors.Is(err, ErrNotEncrypted) {
			t.Errorf("Migrate=%t: ReloadKeys over a planted file: %v, want ErrNotEncrypted", migrate, err)
		}
		if got := readFile(t, dir, testFile); !bytes.Equal(got, planted) {
			t.Errorf("Migrate=%t: ReloadKeys encrypted the planted file", migrate)
		}
	}
}

func TestUnencryptedEngineRefusesEncryptedFile(t *testing.T) {
	dir := t.TempDir()
	keys, _ := testKeys(t, keyLine(1))
	encrypted, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, encrypted, "alice", "alice-secret")
	stored := readFile(t, dir, testFile)

	// It does not start on an encrypted file.
	if _, err := newTestEngine(dir); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("New without keys on an encrypted file: %v, want ErrEncrypted", err)
	}

	// And one that was running when the file became encrypted reads
	// nothing from it and writes nothing over it.
	other := t.TempDir()
	plain, err := newTestEngine(other)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, other, testFile, stored)
	if _, err := plain.GetIAM(); !errors.Is(err, ErrEncrypted) {
		t.Errorf("GetIAM without keys: %v, want ErrEncrypted", err)
	}
	if err := trySetUser(plain, "bob", "bob-secret"); !errors.Is(err, ErrEncrypted) {
		t.Errorf("StoreIAM without keys: %v, want ErrEncrypted", err)
	}
	if got := readFile(t, other, testFile); !bytes.Equal(got, stored) {
		t.Error("StoreIAM without keys rewrote the encrypted file")
	}
	if err := plain.ReloadKeys(); err != nil {
		t.Errorf("ReloadKeys without keys: %v", err)
	}
}

func TestEncryptedEngineRejectsChangedFile(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	keys, _ := testKeys(t, a)
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")
	setUser(t, engine, "bob", "bob-secret")
	stored := readFile(t, dir, testFile)
	want := map[string]string{"alice": "alice-secret", "bob": "bob-secret"}

	body := bytes.TrimSuffix(bytes.TrimPrefix(stored, []byte(encryptedPrefix)), []byte("\n"))
	raw, err := base64.RawURLEncoding.DecodeString(string(body))
	if err != nil {
		t.Fatal(err)
	}
	respell := func(raw []byte) []byte {
		return []byte(encryptedPrefix + base64.RawURLEncoding.EncodeToString(raw) + "\n")
	}
	flipped := func(i int) []byte {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		return respell(changed)
	}

	otherKeys, _ := testKeys(t, b)
	foreign, err := encrypt(otherKeys.ring.Keys(), []byte(`{"users":{"mallory":"known-secret"}}`))
	if err != nil {
		t.Fatal(err)
	}
	// A file of the attacker's own, relabelled with the id of a key the
	// engine does hold.
	foreignRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(string(foreign), encryptedPrefix)))
	if err != nil {
		t.Fatal(err)
	}
	relabelled := bytes.Clone(foreignRaw)
	copy(relabelled, raw[:4])

	for _, tc := range []struct {
		name string
		file []byte
		want string
	}{
		{"a changed key id", flipped(0), "which is not among the IAM encryption keys"},
		{"a changed nonce", flipped(4), "does not open it"},
		{"a changed ciphertext", flipped(4 + 24), "does not open it"},
		{"a changed tag", flipped(len(raw) - 1), "does not open it"},
		{"a file cut short", respell(raw[:len(raw)-1]), "does not open it"},
		{"a file cut to its header", respell(raw[:4+24]), "cut short"},
		{"the marker alone", []byte(encryptedPrefix), "cut short"},
		{"a body that is not base64", []byte(encryptedPrefix + "not base64!\n"), "cut short"},
		{"a file of another format version", []byte("vgwiam2." + string(body) + "\n"), `not in the "vgwiam1." format`},
		{"a file encrypted with a key the engine does not hold", foreign, "which is not among the IAM encryption keys"},
		{"that file relabelled with a key the engine holds", respell(relabelled), "does not open it"},
	} {
		writeFile(t, dir, testFile, tc.file)
		_, err := engine.GetIAM()
		if !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: GetIAM: %v, want ErrUndecryptable with %q", tc.name, err, tc.want)
		}
		if err := trySetUser(engine, "carol", "carol-secret"); !errors.Is(err, ErrUndecryptable) {
			t.Errorf("%s: StoreIAM: %v, want ErrUndecryptable", tc.name, err)
		}
		if got := readFile(t, dir, testFile); !bytes.Equal(got, tc.file) {
			t.Errorf("%s: StoreIAM rewrote a file it could not read", tc.name)
		}
		if _, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: true})); !errors.Is(err, ErrUndecryptable) {
			t.Errorf("%s: New: %v, want ErrUndecryptable", tc.name, err)
		}
	}

	// The file as it was written still opens, however its line ends.
	for name, file := range map[string][]byte{
		"as written":            stored,
		"without its line end":  bytes.TrimSuffix(stored, []byte("\n")),
		"with a CRLF line end":  append(bytes.TrimSuffix(stored, []byte("\n")), "\r\n"...),
		"with trailing space":   append(bytes.Clone(stored), " \t\n"...),
		"wrapped at 76 columns": []byte(encryptedPrefix + string(body[:76]) + "\n" + string(body[76:]) + "\n"),
	} {
		writeFile(t, dir, testFile, file)
		conf, err := engine.GetIAM()
		if err != nil || !reflect.DeepEqual(conf.Users, want) {
			t.Errorf("%s: GetIAM = %v, %v", name, conf.Users, err)
		}
	}
}

// The rotation an operator performs on one engine: the new key goes in front
// of the old one, and the old one is removed once the files are encrypted
// with the new one.
func TestReloadKeysRotation(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idA, idB := keyIDOf(t, a), keyIDOf(t, b)
	keys, file := testKeys(t, a)
	logs := &logLines{}

	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Logf: logs.logf}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")
	setUser(t, engine, "bob", "bob-secret")
	want := map[string]string{"alice": "alice-secret", "bob": "bob-secret"}
	reload := func(lines ...string) {
		t.Helper()
		file.set(lines...)
		if err := engine.ReloadKeys(); err != nil {
			t.Fatalf("ReloadKeys: %v", err)
		}
	}

	// The new key is added behind the old one: it decrypts, and does not
	// encrypt, so nothing is rewritten.
	before := readFile(t, dir, testFile)
	reload(a, b)
	if got := keys.IDs(); !reflect.DeepEqual(got, []string{idA, idB}) {
		t.Errorf("IDs = %v", got)
	}
	if got := readFile(t, dir, testFile); !bytes.Equal(got, before) {
		t.Error("ReloadKeys rewrote a file encrypted with the first key")
	}
	if lines := logs.take(); len(lines) != 0 {
		t.Errorf("logged %q", lines)
	}

	// The new key is moved in front: both files are encrypted with it.
	reload(b, a)
	wantEncrypted(t, dir, testFile, keys, idB, aliceBobJSON)
	wantEncrypted(t, dir, testBackup, keys, idB, aliceJSON)
	wantUsers(t, engine, want)
	lines := logs.take()
	if len(lines) != 2 || !strings.Contains(lines[0], "encrypted with key "+idA) || !strings.Contains(lines[0], "with key "+idB) {
		t.Errorf("logged %q", lines)
	}

	// The old key is removed: nothing needs it any more.
	reload(b)
	wantUsers(t, engine, want)
	setUser(t, engine, "carol", "carol-secret")
	wantEncrypted(t, dir, testFile, keys, idB, `{"users":{"alice":"alice-secret","bob":"bob-secret","carol":"carol-secret"}}`)
	wantEncrypted(t, dir, testBackup, keys, idB, aliceBobJSON)

	// An engine holding only the old key is cut off.
	oldKeys, _ := testKeys(t, a)
	if _, err := newTestEngine(dir, WithEncryption(Encryption{Keys: oldKeys})); !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), idB) {
		t.Errorf("New with the removed key: %v, want ErrUndecryptable naming key %s", err, idB)
	}
}

// An engine started with the new key in front encrypts the files with it,
// like one that reloaded its keys.
func TestNewEncryptsWithFirstKey(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idB := keyIDOf(t, b)
	keys, _ := testKeys(t, a)
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")
	setUser(t, engine, "bob", "bob-secret")

	// With the new key behind, nothing changes.
	behind, _ := testKeys(t, a, b)
	before := readFile(t, dir, testFile)
	if _, err := newTestEngine(dir, WithEncryption(Encryption{Keys: behind})); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, dir, testFile); !bytes.Equal(got, before) {
		t.Error("New rewrote a file encrypted with the first key")
	}

	inFront, _ := testKeys(t, b, a)
	rotated, err := newTestEngine(dir, WithEncryption(Encryption{Keys: inFront}))
	if err != nil {
		t.Fatalf("New with the new key in front: %v", err)
	}
	wantEncrypted(t, dir, testFile, inFront, idB, aliceBobJSON)
	wantEncrypted(t, dir, testBackup, inFront, idB, aliceJSON)
	wantUsers(t, rotated, map[string]string{"alice": "alice-secret", "bob": "bob-secret"})

	// The engine still running with the old key alone no longer reads it.
	if _, err := engine.GetIAM(); !errors.Is(err, ErrUndecryptable) {
		t.Errorf("GetIAM with the old key alone: %v, want ErrUndecryptable", err)
	}
}

func TestReloadKeysKeepsKeysWhenRefused(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idA := keyIDOf(t, a)
	keys, file := testKeys(t, a)

	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")
	stored := readFile(t, dir, testFile)

	stillWorks := func(name string) {
		t.Helper()
		if got := keys.IDs(); !reflect.DeepEqual(got, []string{idA}) {
			t.Errorf("%s: IDs = %v, want [%s]", name, got, idA)
		}
		if got := readFile(t, dir, testFile); !bytes.Equal(got, stored) {
			t.Errorf("%s: the file was rewritten", name)
		}
		conf, err := engine.GetIAM()
		if err != nil || conf.Users["alice"] != "alice-secret" {
			t.Errorf("%s: GetIAM = %v, %v", name, conf.Users, err)
		}
	}

	readErr := errors.New("key file unreadable")
	file.fail(readErr)
	if err := engine.ReloadKeys(); !errors.Is(err, readErr) {
		t.Errorf("ReloadKeys with a failing source: %v", err)
	}
	stillWorks("after a failed read")

	for name, lines := range map[string][]string{
		"an empty file":           nil,
		"a truncated key":         {a[:30]},
		"a new key and a bad one": {b, "garbage"},
		"a repeated key":          {a, a},
	} {
		file.set(lines...)
		if err := engine.ReloadKeys(); err == nil {
			t.Errorf("ReloadKeys of %s succeeded", name)
		}
		stillWorks("after " + name)
	}

	// The key that encrypted the file was replaced in one step, with no
	// reload in between that would have encrypted the file with the new one.
	file.set(b)
	err = engine.ReloadKeys()
	if !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), idA) {
		t.Errorf("ReloadKeys without the key in use: %v, want ErrUndecryptable naming key %s", err, idA)
	}
	stillWorks("after the key in use was removed")

	// And a good file after all that is picked up.
	file.set(b, a)
	if err := engine.ReloadKeys(); err != nil {
		t.Fatalf("ReloadKeys of a valid file: %v", err)
	}
	wantEncrypted(t, dir, testFile, keys, keyIDOf(t, b), aliceJSON)
	wantUsers(t, engine, map[string]string{"alice": "alice-secret"})
}

// A backup the engine cannot keep, one that is not encrypted while Migrate
// is off or one the keys do not decrypt, does not stop the engine. It is
// replaced with a copy of the IAM file, and what it held is not encrypted.
func TestBackupThatCannotBeKeptIsReplaced(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	idA := keyIDOf(t, a)
	planted := []byte(`{"users":{"mallory":"known-secret"}}`)
	otherKeys, _ := testKeys(t, b)
	foreign, err := encrypt(otherKeys.ring.Keys(), planted)
	if err != nil {
		t.Fatal(err)
	}

	for _, migrate := range []bool{false, true} {
		for name, backup := range map[string][]byte{
			"not encrypted":                  planted,
			"encrypted with a key long gone": foreign,
		} {
			name := fmt.Sprintf("%s, Migrate=%t", name, migrate)
			dir := t.TempDir()
			keys, file := testKeys(t, a)
			logs := &logLines{}
			engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
			if err != nil {
				t.Fatal(err)
			}
			setUser(t, engine, "alice", "alice-secret")
			stored := readFile(t, dir, testFile)

			writeFile(t, dir, testBackup, backup)
			engine, err = newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: migrate, Logf: logs.logf}))
			if err != nil {
				t.Fatalf("%s: New: %v", name, err)
			}
			lines := logs.take()
			if migrate && !IsEncrypted(backup) {
				// Migrate vouches for what the directory holds
				// unencrypted, the backup as well as the IAM file.
				wantEncrypted(t, dir, testBackup, keys, idA, string(planted))
				if len(lines) != 1 || !strings.Contains(lines[0], "it was not encrypted") {
					t.Errorf("%s: logged %q", name, lines)
				}
				continue
			}
			if got := readFile(t, dir, testBackup); !bytes.Equal(got, stored) {
				t.Errorf("%s: New left the backup as %q, want a copy of the IAM file", name, got)
			}
			replaced := "replaced " + filepath.Join(dir, testBackup) + " with a copy of " + testFile
			if len(lines) != 1 || !strings.Contains(lines[0], replaced) {
				t.Errorf("%s: logged %q", name, lines)
			}

			// A reload does the same, Migrate or not.
			writeFile(t, dir, testBackup, backup)
			file.set(a)
			if err := engine.ReloadKeys(); err != nil {
				t.Fatalf("%s: ReloadKeys: %v", name, err)
			}
			if got := readFile(t, dir, testBackup); !bytes.Equal(got, stored) {
				t.Errorf("%s: ReloadKeys left the backup as %q, want a copy of the IAM file", name, got)
			}
			if lines := logs.take(); len(lines) != 1 || !strings.Contains(lines[0], replaced) {
				t.Errorf("%s: ReloadKeys logged %q", name, lines)
			}
		}
	}
}

// An error on the backup is returned: what returned it would otherwise
// report the backup encrypted while it is not. Running the same again
// finishes the backup, and needs no Migrate for it.
func TestBackupErrorsAreReturned(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idA, idB := keyIDOf(t, a), keyIDOf(t, b)
	writeFile(t, dir, testFile, []byte(aliceJSON))
	backupPath := filepath.Join(dir, testBackup)
	// A backup that cannot be read: a directory where the file goes.
	unreadable := func() {
		t.Helper()
		if err := os.RemoveAll(backupPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(backupPath, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	unreadable()

	keys, file := testKeys(t, a)
	_, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: true}))
	if err == nil || !strings.Contains(err.Error(), testBackup) {
		t.Fatalf("New with a backup it cannot read: %v, want an error naming the backup", err)
	}
	if err := EncryptFiles(dir, testFile, testBackup, keys, nil); err == nil || !strings.Contains(err.Error(), testBackup) {
		t.Errorf("EncryptFiles with a backup it cannot read: %v, want an error naming the backup", err)
	}
	// The IAM file was encrypted before the backup failed.
	wantEncrypted(t, dir, testFile, keys, idA, aliceJSON)

	// The backup as the failed start left it, unencrypted, is replaced at
	// the next start, which needs no Migrate.
	if err := os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, testBackup, []byte(`{"users":{}}`))
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatalf("New after the failed start: %v", err)
	}
	if got := readFile(t, dir, testBackup); !bytes.Equal(got, readFile(t, dir, testFile)) {
		t.Errorf("the backup left unencrypted is %q, want a copy of the IAM file", got)
	}

	// A reload that cannot finish the backup puts the new keys in use, as
	// the IAM file is encrypted with them, and says so.
	unreadable()
	file.set(b, a)
	err = engine.ReloadKeys()
	if err == nil || !strings.Contains(err.Error(), "the new keys are in use") || !strings.Contains(err.Error(), testBackup) {
		t.Errorf("ReloadKeys with a backup it cannot read: %v", err)
	}
	if got := keys.IDs(); !reflect.DeepEqual(got, []string{idB, idA}) {
		t.Errorf("IDs = %v, want [%s %s]", got, idB, idA)
	}
	wantEncrypted(t, dir, testFile, keys, idB, aliceJSON)
	if err := os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "bob", "bob-secret")
	wantEncrypted(t, dir, testFile, keys, idB, aliceBobJSON)
	wantEncrypted(t, dir, testBackup, keys, idB, aliceJSON)
}

// A reload that cannot write the IAM file leaves the keys loaded before in
// use, as its error says: the IAM file is still encrypted with them, and so
// is what is written next.
func TestReloadKeysKeepsKeysWhenIAMFileCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory that refuses new files to its owner")
	}
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idA, idB := keyIDOf(t, a), keyIDOf(t, b)
	keys, file := testKeys(t, a)
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")

	file.set(b, a)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err = engine.ReloadKeys()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err == nil || !strings.Contains(err.Error(), "the keys loaded before stay in use") {
		t.Errorf("ReloadKeys that cannot write the IAM file: %v", err)
	}
	if got := keys.IDs(); !reflect.DeepEqual(got, []string{idA}) {
		t.Errorf("IDs = %v, want [%s]", got, idA)
	}
	setUser(t, engine, "bob", "bob-secret")
	wantEncrypted(t, dir, testFile, keys, idA, aliceBobJSON)

	if err := engine.ReloadKeys(); err != nil {
		t.Fatalf("ReloadKeys once the IAM file can be written: %v", err)
	}
	wantEncrypted(t, dir, testFile, keys, idB, aliceBobJSON)
	wantEncrypted(t, dir, testBackup, keys, idB, aliceJSON)
}

func TestEncryptAndDecryptFiles(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	idA, idB := keyIDOf(t, a), keyIDOf(t, b)
	plain := []byte(aliceJSON)
	plainBackup := []byte(`{"users":{}}`)
	writeFile(t, dir, testFile, plain)
	writeFile(t, dir, testBackup, plainBackup)

	keys, _ := testKeys(t, a)
	logs := &logLines{}
	if err := EncryptFiles(dir, testFile, testBackup, keys, logs.logf); err != nil {
		t.Fatalf("EncryptFiles: %v", err)
	}
	wantEncrypted(t, dir, testFile, keys, idA, string(plain))
	wantEncrypted(t, dir, testBackup, keys, idA, string(plainBackup))
	if lines := logs.take(); len(lines) != 2 {
		t.Errorf("EncryptFiles logged %q", lines)
	}

	// An engine reads the files with no Migrate.
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatalf("New on files EncryptFiles wrote: %v", err)
	}
	wantUsers(t, engine, map[string]string{"alice": "alice-secret"})

	// Again with the same key nothing changes, and with a new key in front
	// the files move to it.
	before := readFile(t, dir, testFile)
	if err := EncryptFiles(dir, testFile, testBackup, keys, logs.logf); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, dir, testFile); !bytes.Equal(got, before) || len(logs.take()) != 0 {
		t.Error("EncryptFiles rewrote a file encrypted with the first key")
	}
	rotated, _ := testKeys(t, b, a)
	if err := EncryptFiles(dir, testFile, testBackup, rotated, logs.logf); err != nil {
		t.Fatal(err)
	}
	wantEncrypted(t, dir, testFile, rotated, idB, string(plain))
	wantEncrypted(t, dir, testBackup, rotated, idB, string(plainBackup))
	logs.take()

	// The old key alone decrypts neither file, and leaves both as they are.
	before = readFile(t, dir, testFile)
	beforeBackup := readFile(t, dir, testBackup)
	if err := DecryptFiles(dir, testFile, testBackup, keys, logs.logf); !errors.Is(err, ErrUndecryptable) {
		t.Errorf("DecryptFiles with the wrong key: %v, want ErrUndecryptable", err)
	}
	if !bytes.Equal(readFile(t, dir, testFile), before) || !bytes.Equal(readFile(t, dir, testBackup), beforeBackup) {
		t.Error("DecryptFiles with the wrong key rewrote a file")
	}

	if err := DecryptFiles(dir, testFile, testBackup, rotated, logs.logf); err != nil {
		t.Fatalf("DecryptFiles: %v", err)
	}
	if got := readFile(t, dir, testFile); !bytes.Equal(got, plain) {
		t.Errorf("decrypted file = %q, want %q", got, plain)
	}
	if got := readFile(t, dir, testBackup); !bytes.Equal(got, plainBackup) {
		t.Errorf("decrypted backup = %q, want %q", got, plainBackup)
	}
	if lines := logs.take(); len(lines) != 2 {
		t.Errorf("DecryptFiles logged %q", lines)
	}
	info, err := os.Stat(filepath.Join(dir, testFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("decrypted file has mode %o", perm)
	}

	// Decrypting what is not encrypted changes nothing.
	if err := DecryptFiles(dir, testFile, testBackup, rotated, logs.logf); err != nil || len(logs.take()) != 0 {
		t.Errorf("DecryptFiles of unencrypted files: %v", err)
	}
	// A backup the keys do not decrypt is replaced with a copy of the
	// decrypted IAM file.
	foreign, err := encrypt(keys.ring.Keys(), plainBackup)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, testBackup, foreign)
	otherKeys, _ := testKeys(t, keyLine(201))
	if err := DecryptFiles(dir, testFile, testBackup, otherKeys, logs.logf); err != nil {
		t.Fatalf("DecryptFiles with a backup the keys do not decrypt: %v", err)
	}
	if got := readFile(t, dir, testBackup); !bytes.Equal(got, plain) {
		t.Errorf("backup = %q, want a copy of the decrypted file %q", got, plain)
	}
	if lines := logs.take(); len(lines) != 1 || !strings.Contains(lines[0], "with a copy of "+testFile) {
		t.Errorf("DecryptFiles logged %q", lines)
	}
	// An engine without keys reads the files again.
	unencrypted, err := newTestEngine(dir)
	if err != nil {
		t.Fatalf("New on decrypted files: %v", err)
	}
	wantUsers(t, unencrypted, map[string]string{"alice": "alice-secret"})

	// A missing backup is left missing, both ways.
	if err := os.Remove(filepath.Join(dir, testBackup)); err != nil {
		t.Fatal(err)
	}
	if err := EncryptFiles(dir, testFile, testBackup, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := DecryptFiles(dir, testFile, testBackup, keys, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, testBackup)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing backup was created: %v", err)
	}
}

// A backup with no IAM file next to it may hold the only copy of the
// accounts. An engine with encryption does not start on it, whether or not
// its keys decrypt it, and leaves it as it is.
func TestEncryptedEngineRefusesLoneBackup(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	keys, _ := testKeys(t, a)
	idA := keys.IDs()[0]
	otherKeys, _ := testKeys(t, b)
	sealed := func(k *Keys) []byte {
		t.Helper()
		file, err := encrypt(k.ring.Keys(), []byte(aliceJSON))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}

	for name, backup := range map[string][]byte{
		"a backup the keys do not decrypt": sealed(otherKeys),
		"a backup the keys decrypt":        sealed(keys),
		"a backup that is not encrypted":   []byte(aliceJSON),
	} {
		for _, migrate := range []bool{false, true} {
			dir := t.TempDir()
			writeFile(t, dir, testBackup, backup)
			_, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: migrate}))
			if err == nil || !strings.Contains(err.Error(), "may hold the only copy of the accounts") {
				t.Errorf("%s, Migrate=%t: New = %v", name, migrate, err)
			}
			if got := readFile(t, dir, testBackup); !bytes.Equal(got, backup) {
				t.Errorf("%s, Migrate=%t: the backup was rewritten", name, migrate)
			}
			if _, err := os.Stat(filepath.Join(dir, testFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s, Migrate=%t: an IAM file was created: %v", name, migrate, err)
			}
		}
	}

	// The backup put back in place of the IAM file is read.
	dir := t.TempDir()
	writeFile(t, dir, testFile, sealed(keys))
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatalf("New on the backup put back: %v", err)
	}
	wantUsers(t, engine, map[string]string{"alice": "alice-secret"})
	wantEncrypted(t, dir, testFile, keys, idA, aliceJSON)
}

// StoreIAM writes neither file before it has read the IAM file and applied
// the update to it, so the backup keeps the accounts before the last change
// that was made.
func TestStoreIAMWritesNothingUntilTheUpdateIsMade(t *testing.T) {
	keys, _ := testKeys(t, keyLine(1))
	idA := keys.IDs()[0]

	// An update that is refused.
	dir := t.TempDir()
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")
	setUser(t, engine, "bob", "bob-secret")
	file, backup := readFile(t, dir, testFile), readFile(t, dir, testBackup)
	refused := errors.New("refused")
	if err := engine.StoreIAM(func([]byte) ([]byte, error) { return nil, refused }); !errors.Is(err, refused) {
		t.Errorf("StoreIAM of a refused update: %v", err)
	}
	if !bytes.Equal(readFile(t, dir, testFile), file) || !bytes.Equal(readFile(t, dir, testBackup), backup) {
		t.Error("a refused update rewrote a file")
	}

	// With no IAM file, one removed while the engine runs, there is nothing
	// to back up: an update that makes one leaves the backup as it is.
	if err := os.Remove(filepath.Join(dir, testFile)); err != nil {
		t.Fatal(err)
	}
	if err := engine.StoreIAM(func([]byte) ([]byte, error) { return []byte(`{"users":{}}`), nil }); err != nil {
		t.Fatalf("StoreIAM with no IAM file: %v", err)
	}
	if !bytes.Equal(readFile(t, dir, testBackup), backup) {
		t.Error("StoreIAM with no IAM file rewrote the backup")
	}
	wantEncrypted(t, dir, testFile, keys, idA, `{"users":{}}`)

	// An engine without keys that is still running while another one
	// migrates the directory.
	dir = t.TempDir()
	plain, err := newTestEngine(dir)
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, plain, "alice", "alice-secret")
	setUser(t, plain, "bob", "bob-secret")
	if _, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys, Migrate: true})); err != nil {
		t.Fatalf("New with Migrate: %v", err)
	}
	file, backup = readFile(t, dir, testFile), readFile(t, dir, testBackup)
	if err := trySetUser(plain, "carol", "carol-secret"); !errors.Is(err, ErrEncrypted) {
		t.Errorf("StoreIAM without keys on a migrated file: %v, want ErrEncrypted", err)
	}
	if _, err := plain.ReadIAMData(); !errors.Is(err, ErrEncrypted) {
		t.Errorf("ReadIAMData without keys on a migrated file: %v, want ErrEncrypted", err)
	}
	if !bytes.Equal(readFile(t, dir, testFile), file) || !bytes.Equal(readFile(t, dir, testBackup), backup) {
		t.Error("StoreIAM without keys rewrote a migrated file")
	}
	wantEncrypted(t, dir, testBackup, keys, idA, aliceJSON)
}

// Reads and writes run while the keys are reloaded. Run with -race.
func TestEncryptedEngineConcurrentReload(t *testing.T) {
	dir := t.TempDir()
	a, b := keyLine(1), keyLine(101)
	keys, file := testKeys(t, a, b)
	engine, err := newTestEngine(dir, WithEncryption(Encryption{Keys: keys}))
	if err != nil {
		t.Fatal(err)
	}
	setUser(t, engine, "alice", "alice-secret")

	// The engine leaves it to its caller to keep writers apart.
	var mu sync.RWMutex
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				mu.RLock()
				conf, err := engine.GetIAM()
				mu.RUnlock()
				// Both keys stay loaded throughout, whichever is in front.
				if err != nil || conf.Users["alice"] != "alice-secret" {
					t.Errorf("GetIAM = %v, %v", conf.Users, err)
					return
				}
			}
		})
	}
	for i := range 100 {
		if i%2 == 0 {
			file.set(b, a)
		} else {
			file.set(a, b)
		}
		mu.Lock()
		err := engine.ReloadKeys()
		if err == nil {
			err = trySetUser(engine, "bob", fmt.Sprint(i))
		}
		mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}
