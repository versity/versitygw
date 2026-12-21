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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/versity/versitygw/internal/keyring"
)

// An encrypted IAM file is
//
//	"vgwiam1." || base64url( key id || nonce || ciphertext || tag ) || "\n"
//
// with no base64 padding. "vgwiam1." marks the file as encrypted and names
// the format, version 1. The 4-byte key id names the key that encrypted the
// file, so that keys can be rotated. The 24-byte nonce, the ciphertext and
// the 16-byte tag are XAES-256-GCM (see package keyring) of the JSON the
// file would otherwise hold, with the marker and the key id as additional
// data.
//
// So the whole file is encrypted, account names and roles included, and all
// of it is authenticated: a file that was changed, cut short or put together
// from parts of others does not open. Nothing ties a file to its place or
// time, though, so an older copy of the file put back in its place opens
// like the current one.
//
// The JSON of an IAM file starts with "{", so the first bytes of a file tell
// the two kinds apart before any key is involved.
const (
	// encryptedFamily starts an encrypted IAM file of any format version.
	encryptedFamily = "vgwiam"
	// encryptedPrefix starts an encrypted IAM file of this format version.
	encryptedPrefix = encryptedFamily + "1."

	// keysLabel names the keys in the errors of a key file, and is part of
	// what a key's id is derived from.
	keysLabel = "iam encryption"
)

var (
	// ErrEncrypted is returned for an encrypted IAM file by an Engine that
	// has no encryption keys.
	ErrEncrypted = errors.New("the IAM file is encrypted, and reading it takes the IAM encryption keys (--iam-encryption-keys)")
	// ErrNotEncrypted is returned for an IAM file that is not encrypted by
	// an Engine that has encryption keys. Such an Engine never reads the
	// file as it is: whoever can write the file could otherwise replace the
	// accounts in it.
	ErrNotEncrypted = errors.New("the IAM file is not encrypted")
	// ErrUndecryptable is returned for an encrypted IAM file that the
	// encryption keys do not open: one of another format version, one that
	// was changed or cut short, or one encrypted with a key that is not
	// among them.
	ErrUndecryptable = errors.New("the IAM file cannot be decrypted")
)

// encoding is the base64 of an encrypted IAM file.
var encoding = base64.RawURLEncoding

// Keys encrypt and decrypt an IAM file. The first key encrypts, and every
// key decrypts, so a key can be replaced without a moment in which the file
// cannot be read: see Engine.ReloadKeys.
type Keys struct {
	ring *keyring.Keyring
}

// NewKeys loads IAM encryption keys from source, which returns the contents
// of a key file: one key on each line, 32 random bytes in base64, with blank
// lines and lines starting with "#" ignored. source is called again each
// time the keys are reloaded.
func NewKeys(source func() ([]byte, error)) (*Keys, error) {
	ring, err := keyring.New(keysLabel, source)
	if err != nil {
		return nil, err
	}
	return &Keys{ring: ring}, nil
}

// KeyFile is a NewKeys source that reads the key file at path.
func KeyFile(path string) func() ([]byte, error) {
	return keyring.FileSource(path)
}

// IDs returns the id of every key, in the order they were supplied. The
// first is the key that encrypts.
func (k *Keys) IDs() []string {
	return k.ring.Keys().IDs()
}

// Encryption says how an Engine encrypts the IAM file and its backup.
type Encryption struct {
	// Keys encrypt and decrypt the two files.
	Keys *Keys
	// Migrate makes New encrypt an IAM file that it finds unencrypted,
	// where it otherwise refuses to start. It is meant for the one start
	// that turns encryption on for a file that already holds accounts.
	Migrate bool
	// Logf, when set, is told each time a file is encrypted with another
	// key than before, and each time a backup is replaced with a copy of
	// the IAM file.
	Logf func(format string, args ...any)
}

func (enc *Encryption) logf(format string, args ...any) {
	if enc.Logf != nil {
		enc.Logf(format, args...)
	}
}

// IsEncrypted reports whether data claims to be an encrypted IAM file of any
// format version, as opposed to the JSON of an unencrypted one. It says
// nothing about whether the file can be decrypted.
func IsEncrypted(data []byte) bool {
	return bytes.HasPrefix(data, []byte(encryptedFamily))
}

// EncryptFiles encrypts the IAM file iamFile in dir, and its backup
// iamBackupFile, with the first of keys, as New does with Migrate set: a
// file encrypted with another of the keys is encrypted again, one encrypted
// with the first key is left as it is, and one that does not exist is left
// missing. A backup the keys do not decrypt is replaced with a copy of the
// IAM file. logf, when set, is told about each file that was changed.
//
// An error leaves the files as they were, except that the IAM file may be
// encrypted already when writing the backup fails: running it again then
// finishes the backup.
func EncryptFiles(dir, iamFile, iamBackupFile string, keys *Keys, logf func(format string, args ...any)) error {
	enc := &Encryption{Keys: keys, Migrate: true, Logf: logf}
	return enc.encryptFiles(dir, iamFile, iamBackupFile, keys.ring.Keys())
}

// DecryptFiles replaces the IAM file iamFile in dir, and its backup
// iamBackupFile, with what they hold decrypted. A file that is not
// encrypted is left as it is, and one that does not exist is left missing.
// A backup the keys do not decrypt is replaced with a copy of the decrypted
// IAM file. logf, when set, is told about each file that was changed.
//
// An IAM file the keys do not decrypt is an error that changes nothing.
// When writing the backup fails, the IAM file may be decrypted already:
// running it again then finishes the backup.
func DecryptFiles(dir, iamFile, iamBackupFile string, keys *Keys, logf func(format string, args ...any)) error {
	enc := &Encryption{Keys: keys, Logf: logf}
	set := keys.ring.Keys()

	fname := filepath.Join(dir, iamFile)
	stored, err := os.ReadFile(fname)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case IsEncrypted(stored):
		plaintext, _, err := decrypt(set, stored)
		if err != nil {
			return fmt.Errorf("%s: %w", fname, err)
		}
		if err := writeUsingTempFile(dir, iamFile, plaintext, fname); err != nil {
			return fmt.Errorf("write %s: %w", fname, err)
		}
		enc.logf("decrypted %s", fname)
		stored = plaintext
	}

	bname := filepath.Join(dir, iamBackupFile)
	backup, err := os.ReadFile(bname)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !IsEncrypted(backup)) {
		return nil
	}
	if err != nil {
		return err
	}
	plaintext, _, err := decrypt(set, backup)
	if err != nil {
		return enc.replaceBackup(dir, iamBackupFile, iamFile, stored, err)
	}
	if err := writeUsingTempFile(dir, iamBackupFile, plaintext, bname); err != nil {
		return fmt.Errorf("write %s: %w", bname, err)
	}
	enc.logf("decrypted %s", bname)
	return nil
}

// encryptFiles leaves the IAM file iamFile in dir, and its backup
// iamBackupFile, encrypted with the first key of set.
func (enc *Encryption) encryptFiles(dir, iamFile, iamBackupFile string, set *keyring.Set) error {
	stored, err := enc.encryptIAMFile(dir, iamFile, set)
	if err != nil {
		return err
	}
	return enc.encryptBackup(dir, iamBackupFile, iamFile, set, stored)
}

// encryptIAMFile leaves the IAM file name in dir encrypted with the first
// key of set, and returns what the file then holds, which is nil when there
// is no such file. A file encrypted with another of the keys is encrypted
// again. One that is not encrypted at all is encrypted when Migrate is set,
// and is ErrNotEncrypted otherwise, and one the keys do not decrypt is
// ErrUndecryptable. On error the file is left as it was.
func (enc *Encryption) encryptIAMFile(dir, name string, set *keyring.Set) ([]byte, error) {
	fname := filepath.Join(dir, name)

	data, err := os.ReadFile(fname)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	switch {
	case IsEncrypted(data):
		plaintext, id, err := decrypt(set, data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fname, err)
		}
		if id == set.First().ID() {
			return data, nil
		}
		return enc.writeEncrypted(dir, name, set, plaintext, "encrypted with key "+id.String())
	case enc.Migrate:
		return enc.writeEncrypted(dir, name, set, data, "not encrypted")
	default:
		return nil, fmt.Errorf("%s: %w", fname, ErrNotEncrypted)
	}
}

// encryptBackup leaves the backup name in dir encrypted with the first key
// of set. iamStored is what the IAM file iamFile holds, encrypted with that
// key.
//
// A backup encrypted with another of the keys is encrypted again, and one
// that is not encrypted at all is encrypted when Migrate is set, like the
// IAM file. Any other is replaced with a copy of the IAM file, which is what
// the next change of the IAM file writes there anyway. What it held is never
// encrypted, so a backup written without the keys does not become one they
// open, and since the engine never reads the backup, it does not stop the
// engine either.
func (enc *Encryption) encryptBackup(dir, name, iamFile string, set *keyring.Set, iamStored []byte) error {
	fname := filepath.Join(dir, name)

	data, err := os.ReadFile(fname)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	if !IsEncrypted(data) && enc.Migrate {
		_, err := enc.writeEncrypted(dir, name, set, data, "not encrypted")
		return err
	}
	plaintext, id, err := decrypt(set, data)
	switch {
	case err != nil:
		return enc.replaceBackup(dir, name, iamFile, iamStored, err)
	case id == set.First().ID():
		return nil
	default:
		_, err := enc.writeEncrypted(dir, name, set, plaintext, "encrypted with key "+id.String())
		return err
	}
}

// writeEncrypted writes plaintext, encrypted with the first key of set, to
// the file name in dir, and returns what it wrote. was says what the file
// was before, for the log.
func (enc *Encryption) writeEncrypted(dir, name string, set *keyring.Set, plaintext []byte, was string) ([]byte, error) {
	fname := filepath.Join(dir, name)

	encrypted, err := encrypt(set, plaintext)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fname, err)
	}
	if err := writeUsingTempFile(dir, name, encrypted, fname); err != nil {
		return nil, fmt.Errorf("write %s: %w", fname, err)
	}
	enc.logf("encrypted %s with key %s, it was %s", fname, set.First().ID(), was)
	return encrypted, nil
}

// replaceBackup replaces the backup name in dir with iamStored, what the IAM
// file iamFile holds, because of why: the reason the backup cannot be kept.
func (enc *Encryption) replaceBackup(dir, name, iamFile string, iamStored []byte, why error) error {
	fname := filepath.Join(dir, name)
	if iamStored == nil {
		return fmt.Errorf("%s: %w, and there is no %s to replace it with", fname, why, iamFile)
	}
	if err := writeUsingTempFile(dir, name, iamStored, fname); err != nil {
		return fmt.Errorf("write %s: %w", fname, err)
	}
	enc.logf("replaced %s with a copy of %s: %v", fname, iamFile, why)
	return nil
}

// additionalData is what a file encrypted with key authenticates besides its
// ciphertext: the format marker and the key id, the two parts of the file
// that are not encrypted. Both have a fixed length, so the two joined cannot
// be read as any other pair.
func additionalData(key *keyring.Key) []byte {
	id := key.ID()
	return append([]byte(encryptedPrefix), id[:]...)
}

// encrypt returns plaintext as an encrypted IAM file, encrypted with the
// first key of set.
func encrypt(set *keyring.Set, plaintext []byte) ([]byte, error) {
	key := set.First()
	sealed, err := key.Seal(plaintext, additionalData(key))
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}

	id := key.ID()
	raw := make([]byte, 0, keyring.IDSize+len(sealed))
	raw = append(raw, id[:]...)
	raw = append(raw, sealed...)

	file := make([]byte, 0, len(encryptedPrefix)+encoding.EncodedLen(len(raw))+1)
	file = append(file, encryptedPrefix...)
	file = encoding.AppendEncode(file, raw)
	return append(file, '\n'), nil
}

// decrypt returns what the encrypted IAM file data holds, and the id of the
// key of set that encrypted it. A file that is not encrypted is
// ErrNotEncrypted, and one that the keys do not open is ErrUndecryptable.
func decrypt(set *keyring.Set, data []byte) ([]byte, keyring.ID, error) {
	if !IsEncrypted(data) {
		return nil, keyring.ID{}, ErrNotEncrypted
	}
	body, ok := bytes.CutPrefix(data, []byte(encryptedPrefix))
	if !ok {
		return nil, keyring.ID{}, fmt.Errorf("%w: it is not in the %q format, the only one this version reads", ErrUndecryptable, encryptedPrefix)
	}
	// The decoder skips line breaks, so the one that ends the file, and any
	// that copying the file around added, need no care. Other whitespace at
	// the end is taken off here.
	raw, err := encoding.AppendDecode(nil, bytes.TrimRight(body, " \t\r\n"))
	if err != nil || len(raw) < keyring.IDSize+keyring.Overhead {
		return nil, keyring.ID{}, fmt.Errorf("%w: it is cut short or is not base64", ErrUndecryptable)
	}

	id := keyring.ID(raw[:keyring.IDSize])
	key, ok := set.Lookup(id)
	if !ok {
		return nil, keyring.ID{}, fmt.Errorf("%w: it is encrypted with key %s, which is not among the IAM encryption keys", ErrUndecryptable, id)
	}
	plaintext, err := key.Open(raw[keyring.IDSize:], additionalData(key))
	if err != nil {
		return nil, keyring.ID{}, fmt.Errorf("%w: key %s does not open it, so it was changed after that key encrypted it", ErrUndecryptable, id)
	}
	return plaintext, id, nil
}
