// Copyright 2023 Versity Software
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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/versity/versitygw/internal/iamstore"
)

const (
	iamFile       = "users.json"
	iamBackupFile = "users.json.backup"
)

// IAMServiceInternal manages the internal IAM service
type IAMServiceInternal struct {
	// This mutex will help with racing updates to the IAM data
	// from multiple requests to this gateway instance, but
	// will not help with racing updates to multiple load balanced
	// gateway instances. This is a limitation of the internal
	// IAM service. All account updates should be sent to a single
	// gateway instance if possible.
	sync.RWMutex
	engine  *iamstore.Engine[iAMConfig]
	rootAcc Account
	// encryption is nil when the accounts file is not encrypted.
	encryption *internalEncryption
}

// internalEncryption is the encryption of the accounts file in use.
type internalEncryption struct {
	keys *iamstore.Keys
	// origin says where the keys come from, for the log.
	origin string
	// migrate is InternalEncryption.Migrate.
	migrate bool
}

// iAMConfig stores all internal IAM accounts
type iAMConfig struct {
	AccessAccounts map[string]Account `json:"accessAccounts"`
}

var (
	_ IAMService            = &IAMServiceInternal{}
	_ EncryptionKeyReloader = &IAMServiceInternal{}
)

// InternalOption configures the internal IAM service.
type InternalOption func(*internalOptions)

type internalOptions struct {
	encryption *InternalEncryption
}

// InternalEncryption says how the internal IAM service encrypts its
// accounts file, users.json, and the backup it keeps of it.
//
// Both files are encrypted as a whole with XAES-256-GCM, so that neither the
// secret keys nor the names and roles of the accounts can be read from the
// directory, from a copy of it or from a backup of it, and a file that was
// changed without the key is refused instead of read. The accounts are held
// in the clear only in memory.
//
// The keys come from a key file: one key on each line, 32 random bytes in
// base64 (openssl rand -base64 32), with blank lines and lines starting with
// "#" ignored. The first key encrypts, and every key decrypts. Whoever holds
// a key and the directory reads every secret in it, so the key file belongs
// on other storage than the directory, and a lost key file loses the
// accounts.
//
// To replace a key, put the new one first in the key file, with the old one
// below it, and reload the keys (ReloadEncryptionKeys) or restart. That
// encrypts both files with the new key, after which the old key is taken
// out of the key file. When several gateways share the directory, give each
// of them the new key below the old one first, so that none of them meets a
// file it has no key for.
type InternalEncryption struct {
	// KeyFile is the path of the key file.
	KeyFile string
	// Keys supplies the contents of a key file from code instead of from
	// KeyFile, for an embedder that keeps the keys somewhere other than a
	// file, such as a secret manager. It is called again each time the
	// keys are reloaded. Set at most one of the two.
	Keys func() ([]byte, error)
	// Migrate encrypts an accounts file that is found unencrypted when the
	// service starts, where the service otherwise refuses to start. It is
	// for the one start that turns encryption on for a directory that
	// already holds accounts, and is to be turned off again after it:
	// while it is on, whoever can write the directory can have an accounts
	// file of their own read at the next start.
	Migrate bool
}

// WithInternalEncryption makes the internal IAM service keep its accounts
// file encrypted.
func WithInternalEncryption(enc InternalEncryption) InternalOption {
	return func(o *internalOptions) {
		o.encryption = &enc
	}
}

// NewInternal creates a new instance for the Internal IAM service
func NewInternal(rootAcc Account, dir string, opts ...InternalOption) (*IAMServiceInternal, error) {
	var o internalOptions
	for _, opt := range opts {
		opt(&o)
	}

	i := &IAMServiceInternal{
		rootAcc: rootAcc,
	}

	var engineOpts []iamstore.Option
	if o.encryption != nil {
		keys, origin, err := loadInternalEncryptionKeys(o.encryption.KeyFile, o.encryption.Keys)
		if err != nil {
			return nil, fmt.Errorf("init iam: %w", err)
		}
		i.encryption = &internalEncryption{
			keys:    keys,
			origin:  origin,
			migrate: o.encryption.Migrate,
		}
		engineOpts = append(engineOpts, iamstore.WithEncryption(iamstore.Encryption{
			Keys:    keys,
			Migrate: o.encryption.Migrate,
			Logf:    logInternalEncryption,
		}))
	}

	engine, err := iamstore.New(dir, iamFile, iamBackupFile, defaultIAMConfig(), normalizeIAMConfig, engineOpts...)
	if err != nil {
		if errors.Is(err, iamstore.ErrNotEncrypted) {
			err = fmt.Errorf("%w: to encrypt it, start the gateway once with IAM encryption migration (--iam-encryption-migrate)", err)
		}
		return nil, fmt.Errorf("init iam: %w", err)
	}
	i.engine = engine

	return i, nil
}

// CreateAccount creates a new IAM account. Returns an error if the account
// already exists.
func (s *IAMServiceInternal) CreateAccount(account Account) error {
	if account.Access == s.rootAcc.Access {
		return ErrUserExists
	}

	s.Lock()
	defer s.Unlock()

	return s.engine.StoreIAM(func(data []byte) ([]byte, error) {
		conf, err := parseIAM(data)
		if err != nil {
			return nil, fmt.Errorf("get iam data: %w", err)
		}

		_, ok := conf.AccessAccounts[account.Access]
		if ok {
			return nil, ErrUserExists
		}
		conf.AccessAccounts[account.Access] = account

		b, err := json.Marshal(conf)
		if err != nil {
			return nil, fmt.Errorf("failed to serialize iam: %w", err)
		}

		return b, nil
	})
}

// GetUserAccount retrieves account info for the requested user. Returns
// ErrNoSuchUser if the account does not exist.
func (s *IAMServiceInternal) GetUserAccount(access string) (Account, error) {
	if access == s.rootAcc.Access {
		return s.rootAcc, nil
	}

	s.RLock()
	defer s.RUnlock()

	conf, err := s.engine.GetIAM()
	if err != nil {
		return Account{}, fmt.Errorf("get iam data: %w", err)
	}

	acct, ok := conf.AccessAccounts[access]
	if !ok {
		return Account{}, ErrNoSuchUser
	}

	return acct, nil
}

// ResolveAccounts returns the subset of accessKeyIDs that do not exist.
func (s *IAMServiceInternal) ResolveAccounts(accessKeyIDs []string) ([]string, error) {
	return resolveAccountsByLookup(accessKeyIDs, s.GetUserAccount)
}

// UpdateUserAccount updates the specified user account fields. Returns
// ErrNoSuchUser if the account does not exist.
func (s *IAMServiceInternal) UpdateUserAccount(access string, props MutableProps) error {
	s.Lock()
	defer s.Unlock()

	return s.engine.StoreIAM(func(data []byte) ([]byte, error) {
		conf, err := parseIAM(data)
		if err != nil {
			return nil, fmt.Errorf("get iam data: %w", err)
		}

		acc, found := conf.AccessAccounts[access]
		if !found {
			return nil, ErrNoSuchUser
		}

		updateAcc(&acc, props)
		conf.AccessAccounts[access] = acc

		b, err := json.Marshal(conf)
		if err != nil {
			return nil, fmt.Errorf("failed to serialize iam: %w", err)
		}

		return b, nil
	})
}

// DeleteUserAccount deletes the specified user account. Does not check if
// account exists.
func (s *IAMServiceInternal) DeleteUserAccount(access string) error {
	s.Lock()
	defer s.Unlock()

	return s.engine.StoreIAM(func(data []byte) ([]byte, error) {
		conf, err := parseIAM(data)
		if err != nil {
			return nil, fmt.Errorf("get iam data: %w", err)
		}

		delete(conf.AccessAccounts, access)

		b, err := json.Marshal(conf)
		if err != nil {
			return nil, fmt.Errorf("failed to serialize iam: %w", err)
		}

		return b, nil
	})
}

// ListUserAccounts lists all the user accounts stored.
func (s *IAMServiceInternal) ListUserAccounts() ([]Account, error) {
	s.RLock()
	defer s.RUnlock()

	conf, err := s.engine.GetIAM()
	if err != nil {
		return []Account{}, fmt.Errorf("get iam data: %w", err)
	}

	keys := make([]string, 0, len(conf.AccessAccounts))
	for k := range conf.AccessAccounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var accs []Account
	for _, k := range keys {
		accs = append(accs, Account{
			Access:    k,
			Secret:    conf.AccessAccounts[k].Secret,
			Role:      conf.AccessAccounts[k].Role,
			UserID:    conf.AccessAccounts[k].UserID,
			GroupID:   conf.AccessAccounts[k].GroupID,
			ProjectID: conf.AccessAccounts[k].ProjectID,
		})
	}

	return accs, nil
}

// EncryptsAccounts implements EncryptionKeyReloader.
func (s *IAMServiceInternal) EncryptsAccounts() bool {
	return s.encryption != nil
}

// ReloadEncryptionKeys implements EncryptionKeyReloader: it reads the
// encryption keys again and encrypts the accounts file and its backup with
// the first of them. Keys that do not decrypt the accounts file are refused,
// and the keys loaded before stay in use. The new keys are put in use once
// the accounts file is encrypted with the first of them, and an error after
// that, encrypting the backup, says so.
func (s *IAMServiceInternal) ReloadEncryptionKeys() (string, error) {
	if s.encryption == nil {
		return "", nil
	}

	s.Lock()
	defer s.Unlock()

	if err := s.engine.ReloadKeys(); err != nil {
		return "", err
	}
	return s.encryptionSummary(), nil
}

// Shutdown graceful termination of service
func (s *IAMServiceInternal) Shutdown() error {
	return nil
}

// EncryptInternalIAM encrypts the accounts file of the internal IAM service
// in dir, and its backup, with the first key of the key file at keyFile, as
// a gateway started with IAM encryption migration does. A file encrypted
// with another key of the key file is encrypted again with the first, and a
// backup the keys do not decrypt is replaced with a copy of the accounts
// file. It is meant for a directory no gateway is running on. logf, when
// set, is told about each file that was changed. After an error, running it
// again finishes what it left undone.
func EncryptInternalIAM(dir, keyFile string, logf func(format string, args ...any)) error {
	return convertInternalIAM(dir, keyFile, logf, iamstore.EncryptFiles)
}

// DecryptInternalIAM replaces the encrypted accounts file of the internal
// IAM service in dir, and its backup, with what they hold decrypted, using
// the keys of the key file at keyFile. A backup the keys do not decrypt is
// replaced with a copy of the decrypted accounts file. It is meant for a
// directory no gateway is running on. logf, when set, is told about each
// file that was changed. After an error, running it again finishes what it
// left undone.
func DecryptInternalIAM(dir, keyFile string, logf func(format string, args ...any)) error {
	return convertInternalIAM(dir, keyFile, logf, iamstore.DecryptFiles)
}

func convertInternalIAM(dir, keyFile string, logf func(format string, args ...any),
	convert func(dir, iamFile, iamBackupFile string, keys *iamstore.Keys, logf func(format string, args ...any)) error) error {
	loaded, _, err := loadInternalEncryptionKeys(keyFile, nil)
	if err != nil {
		return err
	}

	_, err = os.Stat(filepath.Join(dir, iamFile))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s holds no %s: not the directory of an internal IAM service", dir, iamFile)
	}
	if err != nil {
		return err
	}

	return convert(dir, iamFile, iamBackupFile, loaded, logf)
}

// loadInternalEncryptionKeys loads the encryption keys from the key file at
// path, or from source when path is empty, and says where they come from.
func loadInternalEncryptionKeys(path string, source func() ([]byte, error)) (*iamstore.Keys, string, error) {
	origin := "supplied by the embedder"
	switch {
	case path != "" && source != nil:
		return nil, "", errors.New("iam encryption keys: a key file and a key source are both set")
	case path != "":
		source, origin = iamstore.KeyFile(path), "file: "+path
	case source == nil:
		return nil, "", errors.New("iam encryption keys: no key file is set")
	}

	keys, err := iamstore.NewKeys(source)
	if err != nil {
		return nil, "", fmt.Errorf("load iam encryption keys: %w", err)
	}
	return keys, origin, nil
}

// encryptionSummary describes the encryption keys in use, for the line
// logged when they are loaded and each time they are reloaded: where they
// come from, which key the accounts file is encrypted with and which keys
// decrypt it. Keys are named by their id, which is what an encrypted file
// carries in the clear, and the keys themselves are never logged.
func (s *IAMServiceInternal) encryptionSummary() string {
	ids := s.encryption.keys.IDs()
	summary := fmt.Sprintf("(%s): %s is encrypted with key %s", s.encryption.origin, iamFile, ids[0])
	if len(ids) > 1 {
		summary += ", also decrypting with key " + strings.Join(ids[1:], ", ")
	}
	if s.encryption.migrate {
		summary += "; IAM encryption migration is on, turn it off (--iam-encryption-migrate): it lets an unencrypted " + iamFile + " in at the next start"
	}
	return summary
}

func logInternalEncryption(format string, args ...any) {
	fmt.Printf("internal IAM: "+format+"\n", args...)
}

func parseIAM(b []byte) (iAMConfig, error) {
	return iamstore.ParseIAM(b, normalizeIAMConfig)
}

func defaultIAMConfig() iAMConfig {
	return iAMConfig{AccessAccounts: map[string]Account{}}
}

func normalizeIAMConfig(conf *iAMConfig) {
	if conf.AccessAccounts == nil {
		conf.AccessAccounts = make(map[string]Account)
	}
}
