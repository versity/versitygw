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

package keyring

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

func TestParse(t *testing.T) {
	a, b := keyLine(1), keyLine(101)

	set, err := Parse("test", []byte("# keys\n"+a+"\n\n"+b+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	ids := set.IDs()
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("IDs = %v", ids)
	}
	if got := set.First().ID().String(); got != ids[0] {
		t.Errorf("First is key %s, want %s", got, ids[0])
	}
	for _, id := range ids {
		found := false
		for _, key := range set.keys {
			if key.ID().String() != id {
				continue
			}
			if got, ok := set.Lookup(key.ID()); !ok || got != key {
				t.Errorf("Lookup(%s) = %v, %v", id, got, ok)
			}
			found = true
		}
		if !found {
			t.Errorf("no key has id %s", id)
		}
	}
	if _, ok := set.Lookup(ID{}); ok {
		t.Error("Lookup found a key with the zero id")
	}

	// The id is the key's own: the same in any file, whatever its place.
	alone, err := Parse("test", []byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if got := alone.IDs(); !reflect.DeepEqual(got, ids[1:]) {
		t.Errorf("IDs of the second key alone = %v, want %v", got, ids[1:])
	}
}

// One key has unrelated ids under two labels, and an error says which keys
// it is about.
func TestParseLabel(t *testing.T) {
	a := keyLine(1)
	one, err := Parse("one", []byte(a))
	if err != nil {
		t.Fatal(err)
	}
	two, err := Parse("two", []byte(a))
	if err != nil {
		t.Fatal(err)
	}
	if one.IDs()[0] == two.IDs()[0] {
		t.Errorf("key has id %s under both labels", one.IDs()[0])
	}

	// What one sealed, the other opens: the label names the key, and is no
	// part of the key.
	sealed, err := one.First().Seal([]byte("message"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := two.First().Open(sealed, nil); err != nil || string(got) != "message" {
		t.Errorf("Open under the other label = %q, %v", got, err)
	}

	for file, want := range map[string]string{
		"":             "one keys: no key found",
		"garbage":      "one keys: line 1: not a base64-encoded key",
		a + "\n" + a:   "one keys: line 2 repeats the key on line 1",
		a[:20] + "\n":  "one keys: line 1",
		"\n\n" + a[:8]: "one keys: line 3",
	} {
		_, err := Parse("one", []byte(file))
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("Parse(%q): %v, want an error starting with %q", file, err, want)
		}
	}
}

// An id is stored as text, next to what its key sealed.
func TestIDText(t *testing.T) {
	set, err := Parse("test", []byte(keyLine(1)))
	if err != nil {
		t.Fatal(err)
	}
	id := set.First().ID()

	text, err := id.MarshalText()
	if err != nil || string(text) != id.String() || len(text) != 2*IDSize {
		t.Fatalf("MarshalText = %q, %v, want %q", text, err, id)
	}
	for _, text := range []string{id.String(), strings.ToUpper(id.String())} {
		var got ID
		if err := got.UnmarshalText([]byte(text)); err != nil || got != id {
			t.Errorf("UnmarshalText(%q) = %s, %v, want %s", text, got, err, id)
		}
	}

	stored, err := json.Marshal(map[string]ID{"id": id})
	if err != nil || string(stored) != `{"id":"`+id.String()+`"}` {
		t.Fatalf("id in JSON = %s, %v", stored, err)
	}
	var read map[string]ID
	if err := json.Unmarshal(stored, &read); err != nil || read["id"] != id {
		t.Errorf("id from JSON = %v, %v, want %s", read, err, id)
	}

	for _, text := range []string{"", "0", "001122", "0011223", "0011223344", "0011223g", " 00112233", "00112233\n", "0x112233"} {
		got := id
		if err := got.UnmarshalText([]byte(text)); err == nil || got != id {
			t.Errorf("UnmarshalText(%q) = %s, %v, want an error and the id as it was", text, got, err)
		}
	}
}

func TestKeySealOpen(t *testing.T) {
	set, err := Parse("test", []byte(keyLine(1)+"\n"+keyLine(101)))
	if err != nil {
		t.Fatal(err)
	}
	first, second := set.keys[0], set.keys[1]
	plaintext, additionalData := []byte("a message"), []byte("header")

	sealed, err := first.Seal(plaintext, additionalData)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != len(plaintext)+Overhead {
		t.Errorf("sealed is %d bytes, want %d", len(sealed), len(plaintext)+Overhead)
	}
	if bytes.Contains(sealed, plaintext) {
		t.Error("sealed contains the plaintext")
	}
	got, err := first.Open(sealed, additionalData)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Open = %q, %v", got, err)
	}

	if _, err := first.Open(sealed, []byte("other")); !errors.Is(err, ErrOpen) {
		t.Errorf("Open with other additional data: %v", err)
	}
	if _, err := second.Open(sealed, additionalData); !errors.Is(err, ErrOpen) {
		t.Errorf("Open with another key: %v", err)
	}
	if _, err := first.Open(sealed[:len(sealed)-1], additionalData); !errors.Is(err, ErrOpen) {
		t.Errorf("Open of a truncated message: %v", err)
	}
}

// Load reads the keys without putting them in use, and Use does that, so a
// caller can check the new keys in between.
func TestKeyringLoadThenUse(t *testing.T) {
	a, b := keyLine(1), keyLine(101)
	file := a
	var readErr error
	ring, err := New("test", func() ([]byte, error) { return []byte(file), readErr })
	if err != nil {
		t.Fatal(err)
	}
	before := ring.Keys()

	file = b + "\n" + a
	loaded, err := ring.Load()
	if err != nil {
		t.Fatal(err)
	}
	if ring.Keys() != before {
		t.Error("Load changed the keyring's keys")
	}
	if got := loaded.IDs(); len(got) != 2 || got[1] != before.IDs()[0] {
		t.Errorf("loaded keys %v, keyring has %v", got, before.IDs())
	}

	ring.Use(loaded)
	if ring.Keys() != loaded {
		t.Error("Use did not put the loaded keys in place")
	}

	// A source that fails, or keys that are refused, change nothing.
	readErr = errors.New("key file unreadable")
	if _, err := ring.Load(); !errors.Is(err, readErr) {
		t.Errorf("Load with a failing source: %v", err)
	}
	if err := ring.Reload(); !errors.Is(err, readErr) {
		t.Errorf("Reload with a failing source: %v", err)
	}
	readErr, file = nil, "garbage"
	if err := ring.Reload(); err == nil {
		t.Error("Reload accepted a file that is not a key file")
	}
	if ring.Keys() != loaded {
		t.Error("a failed reload changed the keyring's keys")
	}

	file = a
	if err := ring.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := ring.Keys().IDs(); !reflect.DeepEqual(got, before.IDs()) {
		t.Errorf("keys after Reload = %v, want %v", got, before.IDs())
	}
}

func TestNewFailsWithoutKeys(t *testing.T) {
	for name, source := range map[string]func() ([]byte, error){
		"failing source": func() ([]byte, error) { return nil, errors.New("no file") },
		"empty file":     func() ([]byte, error) { return nil, nil },
		"bad key":        func() ([]byte, error) { return []byte("garbage"), nil },
	} {
		if ring, err := New("test", source); err == nil {
			t.Errorf("%s: New returned a keyring with keys %v", name, ring.Keys().IDs())
		}
	}
}

func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys")
	a, b := keyLine(1), keyLine(101)
	if err := os.WriteFile(path, []byte("# keys\n"+a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ring, err := New("test", FileSource(path))
	if err != nil {
		t.Fatal(err)
	}

	// The file is read again on Reload, and only then.
	if err := os.WriteFile(path, []byte(b+"\n"+a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ring.Keys().IDs(); len(got) != 1 {
		t.Errorf("IDs before Reload = %v", got)
	}
	if err := ring.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := ring.Keys().IDs(); len(got) != 2 {
		t.Errorf("IDs after Reload = %v", got)
	}

	if err := os.WriteFile(path, make([]byte, MaxKeyFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ring.Reload(); err == nil || !strings.Contains(err.Error(), "not a key file") {
		t.Errorf("Reload of an oversized file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := ring.Reload(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Reload of a missing file: %v", err)
	}
	if got := ring.Keys().IDs(); len(got) != 2 {
		t.Errorf("IDs after failed reloads = %v", got)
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
		if _, err := Parse("test", []byte(line)); err != nil {
			t.Errorf("Parse of a generated key: %v", err)
		}
	}
}
