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

package sessiontoken

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/versity/versitygw/internal/keyring"
)

// keyLine returns the key made of 32 bytes counting up from first, as a key
// file line.
func keyLine(first byte) string {
	material := make([]byte, KeySize)
	for i := range material {
		material[i] = first + byte(i)
	}
	return base64.StdEncoding.EncodeToString(material)
}

func TestParseKeys(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	idA, err := ParseKeys([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	idB, err := ParseKeys([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(idA) != 1 || len(idB) != 1 || idA[0] == idB[0] {
		t.Fatalf("key ids %v and %v", idA, idB)
	}
	if raw, err := hex.DecodeString(idA[0]); err != nil || len(raw) != keyIDSize {
		t.Errorf("key id %q is not %d bytes in hex", idA[0], keyIDSize)
	}

	rawStd := strings.TrimRight(a, "=")
	urlSafe := strings.NewReplacer("+", "-", "/", "_").Replace(a)
	for _, tc := range []struct {
		name string
		file string
		want []string
	}{
		{"one key", a, idA},
		{"one key and a newline", a + "\n", idA},
		{"two keys, in file order", a + "\n" + b + "\n", []string{idA[0], idB[0]}},
		{"the other order", b + "\n" + a + "\n", []string{idB[0], idA[0]}},
		{"comments, blank lines and indentation", "# session token keys\n\n  " + a + "  \n\t# previous\n" + b + "\n\n", []string{idA[0], idB[0]}},
		{"CRLF line ends", a + "\r\n" + b + "\r\n", []string{idA[0], idB[0]}},
		{"unpadded base64", rawStd, idA},
		{"URL-safe base64", urlSafe, idA},
		{"unpadded URL-safe base64", strings.TrimRight(urlSafe, "="), idA},
	} {
		got, err := ParseKeys([]byte(tc.file))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: key ids %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseKeysRejects(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	long := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1, 2}, 17))
	inHex := hex.EncodeToString(bytes.Repeat([]byte{1, 2}, 16))

	for _, tc := range []struct {
		name string
		file string
		want string
	}{
		{"empty file", "", "no key found"},
		{"only comments", "# nothing here\n\n", "no key found"},
		{"31-byte key", short, "line 1: a key is 32 bytes in base64, this is 31 bytes"},
		{"34-byte key", a + "\n" + long, "line 2: a key is 32 bytes in base64, this is 34 bytes"},
		{"hex key", inHex, "line 1: a key is 32 bytes in base64, this is 48 bytes"},
		{"not base64", "this is not a key!", "line 1: not a base64-encoded key"},
		{"key id in front of the key", "k1 " + a, "line 1: not a base64-encoded key"},
		{"comment after the key", a + " # current", "line 1: not a base64-encoded key"},
		{"key cut short", a[:20], "line 1"},
		{"same key twice", a + "\n# again\n" + a, "line 3 repeats the key on line 1"},
		{"same key in another spelling", a + "\n" + strings.TrimRight(a, "="), "line 2 repeats the key on line 1"},
		{"placeholder key", base64.StdEncoding.EncodeToString(make([]byte, 32)), "line 1: not a random key"},
		{"valid key, then garbage", b + "\ngarbage\n", "line 2: not a base64-encoded key"},
	} {
		ids, err := ParseKeys([]byte(tc.file))
		if err == nil {
			t.Errorf("%s: ParseKeys returned %v", tc.name, ids)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.want)
		}
		// An error is logged, so it must not carry the file's contents.
		for _, line := range strings.Fields(tc.file) {
			if len(line) >= 16 && strings.Contains(err.Error(), line) {
				t.Errorf("%s: error %q quotes the key file", tc.name, err)
			}
		}
	}
}

func TestGenerateKey(t *testing.T) {
	seen := make(map[string]bool)
	for range 16 {
		line, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if seen[line] {
			t.Fatalf("key %q generated twice", line)
		}
		seen[line] = true
		if material, err := base64.StdEncoding.DecodeString(line); err != nil || len(material) != KeySize {
			t.Errorf("GenerateKey returned %q", line)
		}
		if _, err := ParseKeys([]byte(line)); err != nil {
			t.Errorf("ParseKeys of a generated key: %v", err)
		}
	}
}

// keySource is a key file a test rewrites.
type keySource struct {
	mu   sync.Mutex
	data string
	err  error
}

func (s *keySource) set(lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data, s.err = strings.Join(lines, "\n"), nil
}

func (s *keySource) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *keySource) read() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []byte(s.data), s.err
}

// The rotation an operator performs: a new key is added behind the one in
// use, then moved in front of it, and the old one is removed once its
// tokens have expired. No token stops opening before its key is removed.
func TestKeyringRotation(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	idA, _ := ParseKeys([]byte(a))
	idB, _ := ParseKeys([]byte(b))

	source := &keySource{}
	source.set(a)
	ring, err := NewKeyring(source.read)
	if err != nil {
		t.Fatal(err)
	}
	reload := func(lines ...string) {
		t.Helper()
		source.set(lines...)
		if err := ring.Reload(); err != nil {
			t.Fatalf("Reload: %v", err)
		}
	}
	seal := func() string {
		t.Helper()
		token, err := ring.Seal(testSession(), 0)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		return token
	}
	opens := func(name, token string, want bool) {
		t.Helper()
		_, err := ring.Open(token)
		if want && err != nil {
			t.Errorf("%s: Open: %v", name, err)
		}
		if !want && !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: Open: %v, want ErrInvalidToken", name, err)
		}
	}

	first := seal()
	if got := tokenKeyID(t, first); got != idA[0] {
		t.Fatalf("token sealed with key %s, want %s", got, idA[0])
	}

	// The new key is added behind the old one: it opens, and does not seal.
	reload(a, b)
	if got := ring.KeyIDs(); !reflect.DeepEqual(got, []string{idA[0], idB[0]}) {
		t.Errorf("KeyIDs = %v", got)
	}
	second := seal()
	if got := tokenKeyID(t, second); got != idA[0] {
		t.Errorf("with the new key added behind, a token was sealed with key %s, want %s", got, idA[0])
	}
	// An instance that already seals with the new key: its tokens open here.
	ahead, err := NewKeyring(func() ([]byte, error) { return []byte(b + "\n" + a), nil })
	if err != nil {
		t.Fatal(err)
	}
	fromAhead, err := ahead.Seal(testSession(), 0)
	if err != nil {
		t.Fatal(err)
	}
	opens("a token another instance sealed with the new key", fromAhead, true)

	// The new key is moved in front: it seals, and both open.
	reload(b, a)
	third := seal()
	if got := tokenKeyID(t, third); got != idB[0] {
		t.Errorf("with the new key in front, a token was sealed with key %s, want %s", got, idB[0])
	}
	for name, token := range map[string]string{"first": first, "second": second, "third": third} {
		opens(name+" token with both keys loaded", token, true)
	}

	// The old key is removed: its tokens are invalid, the new key's open.
	reload(b)
	opens("old key's token after the key was removed", first, false)
	opens("old key's token after the key was removed", second, false)
	opens("new key's token", third, true)
	opens("new key's token from the other instance", fromAhead, true)
}

func TestKeyringKeepsKeysWhenReloadFails(t *testing.T) {
	a := keyLine(1)
	source := &keySource{}
	source.set(a)
	ring, err := NewKeyring(source.read)
	if err != nil {
		t.Fatal(err)
	}
	ids := ring.KeyIDs()
	token, err := ring.Seal(testSession(), 0)
	if err != nil {
		t.Fatal(err)
	}

	stillWorks := func(name string) {
		t.Helper()
		if got := ring.KeyIDs(); !reflect.DeepEqual(got, ids) {
			t.Errorf("%s: KeyIDs = %v, want %v", name, got, ids)
		}
		if _, err := ring.Open(token); err != nil {
			t.Errorf("%s: Open: %v", name, err)
		}
		again, err := ring.Seal(testSession(), 0)
		if err != nil {
			t.Errorf("%s: Seal: %v", name, err)
		} else if got := tokenKeyID(t, again); got != ids[0] {
			t.Errorf("%s: sealed with key %s, want %s", name, got, ids[0])
		}
	}

	readErr := errors.New("key file unreadable")
	source.fail(readErr)
	if err := ring.Reload(); !errors.Is(err, readErr) {
		t.Errorf("Reload with a failing source: %v", err)
	}
	stillWorks("after a failed read")

	for name, lines := range map[string][]string{
		"an empty file":           nil,
		"a file of comments":      {"# no keys"},
		"a truncated key":         {a[:30]},
		"a new key and a bad one": {keyLine(101), "garbage"},
		"a repeated key":          {a, a},
	} {
		source.set(lines...)
		if err := ring.Reload(); err == nil {
			t.Errorf("Reload of %s succeeded", name)
		}
		stillWorks("after " + name)
	}

	// And a good file after all that is picked up.
	source.set(keyLine(101), a)
	if err := ring.Reload(); err != nil {
		t.Fatalf("Reload of a valid file: %v", err)
	}
	if got := ring.KeyIDs(); len(got) != 2 || got[1] != ids[0] {
		t.Errorf("KeyIDs after a valid reload = %v", got)
	}
}

func TestNewKeyringFailsWithoutKeys(t *testing.T) {
	for name, source := range map[string]func() ([]byte, error){
		"failing source": func() ([]byte, error) { return nil, errors.New("no file") },
		"empty file":     func() ([]byte, error) { return nil, nil },
		"bad key":        func() ([]byte, error) { return []byte("garbage"), nil },
	} {
		if ring, err := NewKeyring(source); err == nil {
			t.Errorf("%s: NewKeyring returned a keyring with keys %v", name, ring.KeyIDs())
		}
	}
}

func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session-token-keys")
	a, b := keyLine(1), keyLine(101)
	if err := os.WriteFile(path, []byte("# keys\n"+a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ring, err := NewKeyring(FileSource(path))
	if err != nil {
		t.Fatal(err)
	}
	token, err := ring.Seal(testSession(), 0)
	if err != nil {
		t.Fatal(err)
	}

	// The file is read again on Reload, and only then.
	if err := os.WriteFile(path, []byte(b+"\n"+a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ring.KeyIDs(); len(got) != 1 {
		t.Errorf("KeyIDs before Reload = %v", got)
	}
	if err := ring.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := ring.KeyIDs(); len(got) != 2 {
		t.Errorf("KeyIDs after Reload = %v", got)
	}
	if _, err := ring.Open(token); err != nil {
		t.Errorf("Open after Reload: %v", err)
	}

	// A file that went missing, or that is not a key file at all, leaves
	// the keys in place.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ring.Reload(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Reload of a missing file: %v", err)
	}
	if err := os.WriteFile(path, make([]byte, keyring.MaxKeyFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ring.Reload(); err == nil || !strings.Contains(err.Error(), "not a key file") {
		t.Errorf("Reload of an oversized file: %v", err)
	}
	if _, err := ring.Open(token); err != nil {
		t.Errorf("Open after failed reloads: %v", err)
	}

	if _, err := NewKeyring(FileSource(filepath.Join(dir, "missing"))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("NewKeyring of a missing file: %v", err)
	}
}

// Seal and Open run while the keys are reloaded. Run with -race.
func TestKeyringConcurrentReload(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	source := &keySource{}
	source.set(a, b)
	ring, err := NewKeyring(source.read)
	if err != nil {
		t.Fatal(err)
	}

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
				token, err := ring.Seal(testSession(), 0)
				if err != nil {
					t.Errorf("Seal: %v", err)
					return
				}
				// Both keys stay loaded throughout, whichever is in front.
				if _, err := ring.Open(token); err != nil {
					t.Errorf("Open: %v", err)
					return
				}
			}
		})
	}
	for i := range 200 {
		if i%2 == 0 {
			source.set(b, a)
		} else {
			source.set(a, b)
		}
		if err := ring.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}
