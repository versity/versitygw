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

//go:build !linux

package posix

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3err"
)

const (
	initialBackoffMs = 1
	maxBackoffMs     = 1024 // ~1 second
)

type tmpfile struct {
	f       *os.File
	bucket  string
	objname string
	// Retained for compatibility with shared tmpfile methods in otmpfile_common.
	isOTmp        bool
	procFDName    string
	useODirect    bool
	size          int64
	newDirPerm    fs.FileMode
	newFilePerm   fs.FileMode
	fsync         bool
	uid           int
	gid           int
	doChown       bool
	noRecreateDir bool
	noReplace     bool
	// closed reports that the file was flushed and closed by a link that
	// didn't publish it, so that it's published as it is when link is
	// called again
	closed bool
	// modTime is the modification time the file is published with,
	// the time it was last written if zero
	modTime time.Time
}

// openTmpFileIn opens a named temporary file in dir (a filesystem path)
// that link() later publishes as obj within bucket. bucket is a bucket name
// or, for the versioning code, the absolute path of a bucket's versioning
// directory. O_TMPFILE, and with it the directory it would be made in and
// the inheritance of its default ACL, is only used on Linux.
func (p *Posix) openTmpFileIn(_, dir, bucket, obj string, size int64, acct auth.Account, _, _ bool, allowODirect odirectPolicy) (*tmpfile, error) {
	uid, gid, doChown := p.getChownIDs(acct)

	// The tmpfile keeps the bucket directory's path so that link() addresses
	// it the same way as every other bucket path.
	bucket = p.BucketPath(bucket)

	if p.enableODirect && bool(allowODirect) {
		warnODirectUnsupportedOnce("openTmpFile-nonlinux", os.ErrInvalid)
	}

	// Create a temp file for upload while in progress (see link comments below).
	dir = p.tmpSubdir(dir)
	var err error
	err = p.mkdirAll(dir, uid, gid, doChown)
	if err != nil {
		if errors.Is(err, syscall.EROFS) {
			return nil, s3err.GetAPIError(s3err.ErrMethodNotAllowed)
		}
		return nil, fmt.Errorf("make temp dir: %w", err)
	}
	f, err := os.CreateTemp(dir,
		fmt.Sprintf("%x.", sha256.Sum256([]byte(obj))))
	if err != nil {
		if errors.Is(err, syscall.EROFS) {
			return nil, s3err.GetAPIError(s3err.ErrMethodNotAllowed)
		}
		return nil, fmt.Errorf("create temp file: %w", err)
	}

	if doChown {
		err := f.Chown(uid, gid)
		if err != nil {
			f.Close()
			os.Remove(f.Name())
			return nil, fmt.Errorf("set temp file ownership: %w", p.chownErr(filepath.Join(bucket, obj), uid, gid, err))
		}
	}

	return &tmpfile{
		f:           f,
		bucket:      bucket,
		objname:     obj,
		isOTmp:      false,
		procFDName:  "",
		useODirect:  false,
		size:        size,
		newDirPerm:  p.newDirPerm,
		newFilePerm: p.newFilePerm,
		uid:         uid,
		gid:         gid,
		doChown:     doChown,
		fsync:       p.fsync,
	}, nil
}

func (tmp *tmpfile) link() error {
	tempname := tmp.f.Name()

	objPath := filepath.Join(tmp.bucket, tmp.objname)

	if !tmp.closed {
		// reset default file mode because CreateTemp uses 0600
		tmp.f.Chmod(tmp.newFilePerm)

		err := tmp.syncData()
		if err != nil {
			tmp.f.Close()
			return err
		}

		tmp.closed = true
		err = tmp.f.Close()
		if err != nil {
			return fmt.Errorf("close tmpfile: %w", err)
		}
	}

	err := tmp.applyModTime(tempname)
	if err != nil {
		return fmt.Errorf("set tmpfile modification time: %w", err)
	}

	var syncd syncDirs
	err = tmp.publishInDir(filepath.Dir(objPath), func() error {
		d, err := tmp.openDirForSync(filepath.Dir(objPath))
		if err != nil {
			return fmt.Errorf("open parent dir: %w", err)
		}
		if tmp.noReplace {
			err = linkInto(tempname, objPath, tmp.newFilePerm, d, tmp.fsync)
		} else {
			err = moveInto(tempname, objPath, tmp.newFilePerm, d, tmp.fsync)
		}
		if err != nil {
			if d != nil {
				d.Close()
			}
			return err
		}
		syncd = d
		return nil
	})
	if err != nil {
		return err
	}
	return tmp.syncNamespace(syncd)
}

func (tmp *tmpfile) cleanup() {
	tmp.f.Close()
	os.Remove(tmp.f.Name())
}
