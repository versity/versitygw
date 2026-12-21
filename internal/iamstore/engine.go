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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	iamMode  = 0600
	backoff  = 100 * time.Millisecond
	maxretry = 300
)

// UpdateFunc accepts the current JSON data and returns the new JSON data to store.
type UpdateFunc func([]byte) ([]byte, error)

type NormalizeFunc[T any] func(*T)

type Engine[T any] struct {
	dir           string
	iamFile       string
	iamBackupFile string
	defaultConfig T
	normalize     NormalizeFunc[T]
	// enc is nil when the IAM file is kept as the JSON it holds.
	enc *Encryption
}

// Option configures an Engine.
type Option func(*options)

type options struct {
	enc *Encryption
}

// WithEncryption makes the engine keep the IAM file and its backup
// encrypted. Everything the engine hands out and takes in stays the JSON of
// the IAM file: it decrypts what it reads and encrypts what it writes.
//
// New then leaves both files encrypted with the first key, encrypting again
// a file that another of the keys encrypted. It refuses an IAM file that is
// not encrypted unless enc.Migrate is set, and one that the keys do not
// decrypt. A backup that the keys do not decrypt, or that is not encrypted
// while enc.Migrate is not set, is replaced with a copy of the IAM file. A
// file it cannot write is an error too, and New run again finishes what it
// left undone. A backup with no IAM file next to it is refused, and left as
// it is.
func WithEncryption(enc Encryption) Option {
	return func(o *options) {
		o.enc = &enc
	}
}

func New[T any](dir, iamFile, iamBackupFile string, defaultConfig T, normalize NormalizeFunc[T], opts ...Option) (*Engine[T], error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	engine := &Engine[T]{
		dir:           dir,
		iamFile:       iamFile,
		iamBackupFile: iamBackupFile,
		defaultConfig: defaultConfig,
		normalize:     normalize,
		enc:           o.enc,
	}

	if err := engine.InitIAM(); err != nil {
		return nil, err
	}

	return engine, nil
}

func (e *Engine[T]) InitIAM() error {
	fname := filepath.Join(e.dir, e.iamFile)

	b, err := os.ReadFile(fname)
	if errors.Is(err, fs.ErrNotExist) {
		if e.enc != nil {
			if err := e.refuseLoneBackup(fname); err != nil {
				return err
			}
		}
		b, err := json.Marshal(e.defaultConfig)
		if err != nil {
			return fmt.Errorf("marshal default iam: %w", err)
		}
		if e.enc != nil {
			b, err = encrypt(e.enc.Keys.ring.Keys(), b)
			if err != nil {
				return fmt.Errorf("write default iam: %w", err)
			}
		}
		err = os.WriteFile(fname, b, iamMode)
		if err != nil {
			return fmt.Errorf("write default iam: %w", err)
		}
	}

	if e.enc != nil {
		return e.enc.encryptFiles(e.dir, e.iamFile, e.iamBackupFile, e.enc.Keys.ring.Keys())
	}
	// Refused here, where it stops the service from starting, and not only
	// by every read that follows.
	if err == nil && IsEncrypted(b) {
		return fmt.Errorf("%s: %w", fname, ErrEncrypted)
	}

	return nil
}

// ReloadKeys reads the encryption keys again, puts them in use, and leaves
// the IAM file and its backup encrypted with the first of them. It does
// nothing for an Engine without encryption.
//
// This is how a key is replaced: the new key is put first in the key file
// with the old one below it, the keys are reloaded, which encrypts the files
// with the new key, and the old key is then taken out of the key file.
// Engines that share the IAM file are given the new key below the old one
// first, so that none of them meets a file it has no key for.
//
// The new keys are put in use once the IAM file is encrypted with the first
// of them. Until then an error changes nothing: a key file that cannot be
// read or is not valid, keys that do not decrypt the IAM file, and a failure
// to write it all leave the keys loaded before in use, so a key taken out
// too early does not cut the engine off from its accounts. Only the backup
// is encrypted after the new keys are in use, and an error there says so.
func (e *Engine[T]) ReloadKeys() error {
	if e.enc == nil {
		return nil
	}
	ring := e.enc.Keys.ring
	// Migrate is for New alone: an IAM file found unencrypted while the
	// engine runs was not written by it, and is refused.
	enc := *e.enc
	enc.Migrate = false

	set, err := ring.Load()
	var stored []byte
	if err == nil {
		stored, err = enc.encryptIAMFile(e.dir, e.iamFile, set)
	}
	if err != nil {
		return fmt.Errorf("%w; the keys loaded before stay in use", err)
	}
	ring.Use(set)

	if err := enc.encryptBackup(e.dir, e.iamBackupFile, e.iamFile, set, stored); err != nil {
		return fmt.Errorf("the new keys are in use, but %s is not encrypted with the first of them: %w", e.iamBackupFile, err)
	}
	return nil
}

func (e *Engine[T]) GetIAM() (T, error) {
	b, err := e.ReadIAMData()
	if err != nil {
		var zero T
		return zero, err
	}

	return e.ParseIAM(b)
}

func (e *Engine[T]) ParseIAM(b []byte) (T, error) {
	return ParseIAM(b, e.normalize)
}

func ParseIAM[T any](b []byte, normalize NormalizeFunc[T]) (T, error) {
	var conf T
	// Reached only by an Engine without encryption keys: one with keys has
	// decrypted the file by now.
	if IsEncrypted(b) {
		return conf, ErrEncrypted
	}
	if err := json.Unmarshal(b, &conf); err != nil {
		return conf, fmt.Errorf("failed to parse the config file: %w", err)
	}

	if normalize != nil {
		normalize(&conf)
	}

	return conf, nil
}

func (e *Engine[T]) ReadIAMData() ([]byte, error) {
	// We are going to be racing with other running gateways without any
	// coordination. So we might find the file does not exist at times.
	// For this case we need to retry for a while assuming the other gateway
	// will eventually write the file. If it doesn't after the max retries,
	// then we will return the error.

	retries := 0

	for {
		b, err := os.ReadFile(filepath.Join(e.dir, e.iamFile))
		if errors.Is(err, fs.ErrNotExist) {
			// racing with someone else updating
			// keep retrying after backoff
			retries++
			if retries < maxretry {
				time.Sleep(backoff)
				continue
			}
			return nil, fmt.Errorf("read iam file: %w", err)
		}
		if err != nil {
			return nil, err
		}

		return e.decrypt(b)
	}
}

func (e *Engine[T]) StoreIAM(update UpdateFunc) error {
	// We are going to be racing with other running gateways without any
	// coordination. So the strategy here is to read the current file data,
	// update the data, write back out to a temp file, then rename the
	// temp file to the original file. This rename will replace the
	// original file with the new file. This is atomic and should always
	// allow for a consistent view of the data. There is a small
	// window where the file could be read and then updated by
	// another process. In this case any updates the other process did
	// will be lost. This is a limitation of the internal IAM service.
	// This should be rare, and even when it does happen should result
	// in a valid IAM file, just without the other process's updates.

	iamFname := filepath.Join(e.dir, e.iamFile)
	backupFname := filepath.Join(e.dir, e.iamBackupFile)

	stored, err := os.ReadFile(iamFname)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read iam file: %w", err)
	}
	exists := err == nil

	// Neither file is written until the IAM file is read and the update is
	// applied to it, so a file this engine cannot read, such as one another
	// engine encrypted, and an update that is refused leave both as they
	// were: the backup keeps the accounts before the last change made.
	var b []byte
	if exists {
		b, err = e.decrypt(stored)
		if err != nil {
			return fmt.Errorf("read iam file: %w", err)
		}
	}

	b, err = update(b)
	if err != nil {
		return fmt.Errorf("update iam data: %w", err)
	}

	if e.enc != nil {
		b, err = encrypt(e.enc.Keys.ring.Keys(), b)
		if err != nil {
			return fmt.Errorf("write iam file: %w", err)
		}
	}

	// The backup is the IAM file as it was stored, so with encryption it is
	// encrypted like it. With no IAM file there is nothing to back up, and
	// the backup is left as it is.
	if exists {
		err = e.writeUsingTempFile(stored, backupFname)
		if err != nil {
			return fmt.Errorf("write backup iam file: %w", err)
		}
	}

	err = e.writeUsingTempFile(b, iamFname)
	if err != nil {
		return fmt.Errorf("write iam file: %w", err)
	}

	return nil
}

// decrypt returns the JSON of the IAM file from what is stored in it, which
// is the same thing for an Engine without encryption. That Engine refuses an
// encrypted file here, and not only when it parses what it got.
func (e *Engine[T]) decrypt(stored []byte) ([]byte, error) {
	fname := filepath.Join(e.dir, e.iamFile)
	if e.enc == nil {
		if IsEncrypted(stored) {
			return nil, fmt.Errorf("%s: %w", fname, ErrEncrypted)
		}
		return stored, nil
	}
	b, _, err := decrypt(e.enc.Keys.ring.Keys(), stored)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fname, err)
	}
	return b, nil
}

// refuseLoneBackup refuses to start an Engine with encryption on a
// directory that holds a backup but no IAM file, fname. The backup may hold
// the only copy of the accounts, and one the keys do not decrypt would
// otherwise be replaced with the new, empty IAM file.
func (e *Engine[T]) refuseLoneBackup(fname string) error {
	bname := filepath.Join(e.dir, e.iamBackupFile)
	_, err := os.Lstat(bname)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s does not exist, but its backup %s does, and may hold the only copy of the accounts: rename the backup to %s to start from it, or remove it to start with no accounts", fname, bname, e.iamFile)
}

func (e *Engine[T]) writeUsingTempFile(b []byte, fname string) error {
	return writeUsingTempFile(e.dir, e.iamFile, b, fname)
}

// writeUsingTempFile writes b to fname by way of a temporary file in dir
// named after pattern, so that fname holds either all of what it held before
// or all of b.
func writeUsingTempFile(dir, pattern string, b []byte, fname string) error {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer os.Remove(f.Name())

	_, err = f.Write(b)
	f.Close()
	if err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}

	err = os.Rename(f.Name(), fname)
	if err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}
