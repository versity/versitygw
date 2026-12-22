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

//go:build linux
// +build linux

package posix

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"golang.org/x/sys/unix"
)

const procfddir = "/proc/self/fd"

type tmpfile struct {
	f             *os.File
	bucket        string
	objname       string
	isOTmp        bool
	procFDName    string
	useODirect    bool
	size          int64
	doChown       bool
	uid           int
	gid           int
	newDirPerm    fs.FileMode
	newFilePerm   fs.FileMode
	fsync         bool
	noRecreateDir bool
	noReplace     bool
	// closed reports that a named file was flushed and closed by a link
	// that didn't publish it, so that it's published as it is when link is
	// called again
	closed bool
	// tmpDir is where an overwrite links its temporary name, so a listing
	// of the object's directory does not see it. The bucket's .sgwtmp is
	// skipped by listings. Empty links that name in the object's directory.
	tmpDir string
	// linkedPath is the temporary name an O_TMPFILE overwrite was linked
	// under. Linux links an O_TMPFILE only once, so if Renameat fails (for
	// example when a concurrent DELETE removes the parent directory), we
	// keep this name across publishInDir retries and remove it only if
	// publishing gives up.
	linkedPath string
	// modTime is the modification time the file is published with,
	// the time it was last written if zero
	modTime time.Time
}

// maxTmpDirRetries bounds how many times a new object's O_TMPFILE is opened
// again in another directory after the one chosen for it was removed or
// replaced
const maxTmpDirRetries = 3

// openat opens the O_TMPFILE, a variable so that tests can make it fail
var openat = unix.Openat

// renameat renames an overwrite's linked temporary name onto the object, a
// variable so that tests can run code before it or make it fail
var renameat = unix.Renameat

// openTmpFileIn opens an O_TMPFILE in otmpDir, or a named temporary file in
// tmpDir when O_TMPFILE is disabled or not supported by the filesystem. A
// named file is never made in otmpDir, where it could be listed before it is
// published.
//
// With inherit, otmpDir is the directory the object is published in and the
// O_TMPFILE is made in it, or in its closest existing parent, so that the
// directory's default ACL applies to the file. Only an O_TMPFILE that is not
// supported falls back to the named file then: any other error is returned,
// so that a full or read-only filesystem, a quota or a permission error in
// that directory is reported, not hidden by a file made somewhere else.
func (p *Posix) openTmpFileIn(otmpDir, tmpDir, bucket, obj string, size int64, acct auth.Account, dofalloc, inherit bool, allowODirect odirectPolicy) (*tmpfile, error) {
	uid, gid, doChown := p.getChownIDs(acct)

	// The tmpfile keeps the bucket directory's path so that link() and its
	// fallbacks address it the same way as every other bucket path.
	bucket = p.BucketPath(bucket)

	if p.forceNoTmpFile {
		return p.openMkTemp(tmpDir, bucket, obj, size, dofalloc, uid, gid, doChown, allowODirect)
	}

	// Some filesystems open an O_TMPFILE but can't set xattrs on it or
	// can't link it into the namespace. The bucket's filesystem is probed
	// once per bucket path, on a separate file and before the upload's own
	// O_TMPFILE is opened: a bucket where it can't be used goes straight to
	// the named file. The answer depends only on the filesystem, so an
	// upload that raced another probe gets the same result.
	supported, known := p.otmpProbe.Load(bucket)
	if known && !supported.(bool) {
		return p.openMkTemp(tmpDir, bucket, obj, size, dofalloc, uid, gid, doChown, allowODirect)
	}
	if !known && p.probeOTmp(bucket, otmpDir, tmpDir, uid, gid, doChown) {
		return p.openMkTemp(tmpDir, bucket, obj, size, dofalloc, uid, gid, doChown, allowODirect)
	}

	// O_TMPFILE allows for a file handle to an unnamed file in the filesystem.
	// This can help reduce contention within the namespace (parent directories),
	// etc. And will auto cleanup the inode on close if we never link this
	// file descriptor into the namespace.
	// Not all filesystems support this, so fallback to CreateTemp for when
	// this is not supported.
	var (
		fd         int
		useODirect bool
		hasACL     bool
		err        error
	)
	if inherit {
		fd, useODirect, hasACL, err = p.openInheritingTmpFile(bucket, otmpDir, allowODirect)
	} else {
		fd, useODirect, err = p.openOTmpFile(unix.AT_FDCWD, otmpDir, allowODirect)
	}
	if err != nil {
		if errors.Is(err, syscall.EROFS) {
			return nil, s3err.GetAPIError(s3err.ErrMethodNotAllowed)
		}
		if !inherit || otmpfileUnsupported(err) {
			// O_TMPFILE not supported, try fallback
			return p.openMkTemp(tmpDir, bucket, obj, size, dofalloc, uid, gid, doChown, allowODirect)
		}
		return nil, fmt.Errorf("open temp file: %w", err)
	}

	// for O_TMPFILE, filename is /proc/self/fd/<fd> to be used
	// later to link file into namespace
	f := os.NewFile(uintptr(fd), filepath.Join(procfddir, strconv.Itoa(fd)))

	// The mode passed to open() is masked by the process umask. Set the
	// configured mode explicitly so new objects get the same permissions
	// regardless of umask, and regardless of whether this or the CreateTemp
	// fallback path (which also chmods) created the file.
	mode := p.newFilePerm
	if hasACL {
		// The directory's default ACL gave the file its group (or mask)
		// and other permissions, limited by the mode it was created with:
		// keep them, as setting them to newFilePerm could grant more than
		// the directory allows. The owner permissions are still set to
		// newFilePerm, so that the gateway can always write the object's
		// attributes, even when the ACL gives the owner less. On a file
		// with an ACL, chmod sets the mask, not the group entry, so the
		// named entries keep what the ACL gave them.
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("stat temp file: %w", err)
		}
		mode = fi.Mode().Perm()&^0o700 | p.newFilePerm.Perm()&0o700
	}
	err = f.Chmod(mode)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("set temp file mode: %w", err)
	}

	tmp := &tmpfile{
		f:           f,
		bucket:      bucket,
		objname:     obj,
		tmpDir:      tmpDir,
		isOTmp:      true,
		procFDName:  strconv.Itoa(fd),
		useODirect:  useODirect,
		size:        size,
		doChown:     doChown,
		uid:         uid,
		gid:         gid,
		newDirPerm:  p.newDirPerm,
		newFilePerm: p.newFilePerm,
		fsync:       p.fsync,
	}

	// falloc is best effort, its fine if this fails
	if size > 0 && dofalloc {
		p.falloc(tmp)
	}

	if doChown {
		err := f.Chown(uid, gid)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("set temp file ownership: %w", p.chownErr(filepath.Join(bucket, obj), uid, gid, err))
		}
	}

	return tmp, nil
}

// probeOTmp finds out whether an O_TMPFILE of the bucket can be used for
// uploads and remembers it for the bucket path. It reports whether the
// bucket's filesystem was found unable to hold the upload in an O_TMPFILE.
// The probe file is opened in tmpDir, the directory it is linked into, so it
// tests the bucket's filesystem whatever directory an upload with an
// inherited default ACL opens its own file in. It does not touch the
// upload's file. An answer is stored only when the filesystem reported the
// defect, or when it has no O_TMPFILE and the upload opens its own in the
// probe's directory (otmpDir == tmpDir): with an inherited default ACL the
// upload may open in a directory on another filesystem, so a probe that
// can't open an O_TMPFILE says nothing about it. Any other error leaves the
// result unknown: nothing is remembered and the upload goes on with its own
// O_TMPFILE, which reports a full or read-only filesystem, a quota or a
// permission error as it does without the probe.
//
// The result is keyed by the bucket path (the versioning code passes the
// path of a bucket's versioning directory). The entry is removed when the
// bucket is deleted.
func (p *Posix) probeOTmp(bucket, otmpDir, tmpDir string, uid, gid int, doChown bool) (unsupported bool) {
	if err := p.mkdirAll(tmpDir, uid, gid, doChown); err != nil {
		return false
	}
	fd, _, err := p.openOTmpFile(unix.AT_FDCWD, tmpDir, odirectNotAllowed)
	if err != nil {
		if otmpfileUnsupported(err) && otmpDir == tmpDir {
			// The expected fallback for filesystems without O_TMPFILE
			// (NFS, for example): remember it, without a warning.
			p.otmpProbe.Store(bucket, false)
			return true
		}
		return false
	}
	f := os.NewFile(uintptr(fd), filepath.Join(procfddir, strconv.Itoa(fd)))
	defer f.Close()

	// The directory's default ACL can create the file without owner write
	// access, which fsetxattr checks before asking the filesystem.
	if err := f.Chmod(0o600); err != nil {
		return false
	}

	xt, _ := p.meta.Unwrap().(meta.TmpFileTester)
	err = probeOTmpFile(xt, f, tmpDir)
	switch {
	case err == nil:
		p.otmpProbe.Store(bucket, true)
	case tmpfileUnsupported(err):
		if _, known := p.otmpProbe.LoadOrStore(bucket, false); !known {
			log.Printf("WARNING: O_TMPFILE can't be used in %v (%v); using named temporary files there. Use --disableotmp to skip this check.", bucket, err)
		}
		return true
	}
	return false
}

// probeOTmpFile checks that f, an O_TMPFILE, can hold the metadata an
// upload sets on it (when the storer keeps it in xattrs) and be linked into
// dir, a variable so that tests can make it fail
var probeOTmpFile = origProbeOTmpFile

func origProbeOTmpFile(xt meta.TmpFileTester, f *os.File, dir string) error {
	if xt != nil {
		if err := xt.TestFile(f); err != nil {
			return err
		}
	}
	name := filepath.Join(dir, fmt.Sprintf(".probe.%d.%d", os.Getpid(), time.Now().UnixNano()))
	err := unix.Linkat(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, name, unix.AT_SYMLINK_FOLLOW)
	if err != nil {
		return fmt.Errorf("link probe tmpfile: %w", err)
	}
	return unix.Unlink(name)
}

// tmpfileUnsupported reports whether err means that an O_TMPFILE can't be
// used for uploads on its filesystem (no xattrs on it, or it can't be
// linked), as opposed to a full, read-only or quota-limited filesystem.
func tmpfileUnsupported(err error) bool {
	return errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EXDEV)
}

// openOTmpFile opens an O_TMPFILE in the directory path, relative to dirfd,
// with O_DIRECT when it is enabled and allowed, and without it when the
// filesystem does not support O_DIRECT.
func (p *Posix) openOTmpFile(dirfd int, path string, allowODirect odirectPolicy) (fd int, useODirect bool, err error) {
	openFlags := unix.O_RDWR | unix.O_TMPFILE | unix.O_CLOEXEC
	filePerm := uint32(p.newFilePerm.Perm())
	if p.enableODirect && bool(allowODirect) {
		fd, err = openat(dirfd, path, openFlags|unix.O_DIRECT, filePerm)
		if err == nil {
			return fd, true, nil
		}
		if !isODirectUnsupportedOpenErr(err) {
			return -1, false, err
		}
		warnODirectUnsupportedOnce("openTmpFile", err)
	}
	fd, err = openat(dirfd, path, openFlags, filePerm)
	return fd, false, err
}

// openInheritingTmpFile opens an O_TMPFILE in dir, the directory a new object
// is published in, or in its closest existing parent below bucketPath, and
// reports whether that directory has a default ACL. The directory is opened
// once and both the file and the ACL are taken from that handle, so they
// come from the same directory even when its path is replaced meanwhile.
// When the directory is removed or replaced before the file is made in it,
// for instance by a DeleteObject removing the parents of its last object,
// another one is chosen.
func (p *Posix) openInheritingTmpFile(bucketPath, dir string, allowODirect odirectPolicy) (fd int, useODirect, hasACL bool, err error) {
	for attempt := 0; ; attempt++ {
		var d string
		d, err = closestDir(bucketPath, dir)
		if err != nil {
			return -1, false, false, err
		}
		fd, useODirect, hasACL, err = p.openTmpFileInDir(d, allowODirect)
		if err == nil || attempt == maxTmpDirRetries || !dirGone(err) {
			return fd, useODirect, hasACL, err
		}
	}
}

// openTmpFileInDir opens an O_TMPFILE in dir and reports whether dir has a
// default ACL. The directory is opened with O_PATH, which needs no read
// permission on it: an O_TMPFILE needs only write and search permission, so
// a directory the gateway can't list, but can write to, is supported.
func (p *Posix) openTmpFileInDir(dir string, allowODirect odirectPolicy) (fd int, useODirect, hasACL bool, err error) {
	dirfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, false, err
	}
	defer unix.Close(dirfd)

	fd, useODirect, err = p.openOTmpFile(dirfd, ".", allowODirect)
	if err != nil {
		return -1, false, false, err
	}
	hasACL, err = hasDefaultACLFd(dirfd)
	if err != nil {
		unix.Close(fd)
		return -1, false, false, fmt.Errorf("get default ACL of %v: %w", dir, err)
	}
	return fd, useODirect, hasACL, nil
}

// otmpfileUnsupported reports whether err is the error open() returns when
// the filesystem, or the kernel, does not support O_TMPFILE.
func otmpfileUnsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EISDIR)
}

// dirGone reports whether err is the error of a directory that was removed or
// replaced by a file while it was being opened.
func dirGone(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.ESTALE)
}

func (p *Posix) openMkTemp(dir, bucket, obj string, size int64, dofalloc bool, uid, gid int, doChown bool, allowODirect odirectPolicy) (*tmpfile, error) {
	err := p.mkdirAll(dir, uid, gid, doChown)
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
		return nil, err
	}

	useODirect := false
	if p.enableODirect && bool(allowODirect) {
		name := f.Name()
		if err := f.Close(); err != nil {
			os.Remove(name)
			return nil, fmt.Errorf("close temp file before O_DIRECT reopen: %w", err)
		}

		fd, err := unix.Open(name, unix.O_RDWR|unix.O_CLOEXEC|unix.O_DIRECT, uint32(p.newFilePerm.Perm()))
		if err == nil {
			f = os.NewFile(uintptr(fd), name)
			useODirect = true
		} else if isODirectUnsupportedOpenErr(err) {
			warnODirectUnsupportedOnce("openMkTemp", err)
			f, err = os.OpenFile(name, os.O_RDWR, 0)
			if err != nil {
				os.Remove(name)
				return nil, fmt.Errorf("reopen temp file after O_DIRECT fallback: %w", err)
			}
		} else {
			os.Remove(name)
			return nil, fmt.Errorf("open temp file with O_DIRECT: %w", err)
		}
	}

	tmp := &tmpfile{
		f:           f,
		bucket:      bucket,
		objname:     obj,
		useODirect:  useODirect,
		size:        size,
		doChown:     doChown,
		uid:         uid,
		gid:         gid,
		newDirPerm:  p.newDirPerm,
		newFilePerm: p.newFilePerm,
		fsync:       p.fsync,
	}
	// falloc is best effort, its fine if this fails
	if size > 0 && dofalloc {
		p.falloc(tmp)
	}

	if doChown {
		err := f.Chown(uid, gid)
		if err != nil {
			f.Close()
			os.Remove(f.Name())
			return nil, fmt.Errorf("set temp file ownership: %w", p.chownErr(filepath.Join(bucket, obj), uid, gid, err))
		}
	}

	return tmp, nil
}

// fallocate is swapped out by tests to simulate unsupported filesystems.
var fallocate = syscall.Fallocate

// falloc preallocates tmp, skipping bucket paths that rejected fallocate.
func (p *Posix) falloc(tmp *tmpfile) {
	if _, ok := p.fallocUnsupported.Load(tmp.bucket); ok {
		return
	}
	err := fallocate(int(tmp.f.Fd()), 0, 0, tmp.size)
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) {
		p.fallocUnsupported.Store(tmp.bucket, struct{}{})
	}
}

const (
	maxTmpFileNameRetries = 3
	initialBackoffMs      = 1
	maxBackoffMs          = 1024 // ~1 second
)

// linkatOTmpfile links the O_TMPFILE identified by procdirFd/fdName into
// dirFd/basename. When basename exists, Linkat cannot replace it: the file is
// linked under a temporary name (in tmp.tmpDir when possible, otherwise in
// dirFd) and renamed onto basename. Once linked, the temporary name is
// remembered on tmp so that a publishInDir retry after a failed Renameat
// renames from it instead of calling Linkat again on the already-linked
// O_TMPFILE. With tmp.noReplace set, basename is
// not replaced: EEXIST is returned. The inode is flushed again once it has a
// name, before any overwriting renameat.
func (tmp *tmpfile) linkatOTmpfile(procdirFd, dirFd int, fdName, dir, basename string) error {
	if tmp.linkedPath != "" {
		if err := renameat(unix.AT_FDCWD, tmp.linkedPath, dirFd, basename); err != nil {
			return fmt.Errorf("overwriting renameat failed: %w", err)
		}
		tmp.linkedPath = ""
		return nil
	}

	err := unix.Linkat(procdirFd, fdName, dirFd, basename, unix.AT_SYMLINK_FOLLOW)
	if err == nil {
		return tmp.syncLinkCount()
	}
	if tmp.noReplace || !errors.Is(err, syscall.EEXIST) {
		return err
	}

	linkedPath := tmp.linkInTmpDir(procdirFd, fdName)
	if linkedPath == "" {
		tmpName, err := linkTempName(procdirFd, dirFd, fdName, tmp.objname)
		if err != nil {
			return fmt.Errorf("cannot find free temporary file: %w", err)
		}
		linkedPath = filepath.Join(dir, tmpName)
	}
	tmp.linkedPath = linkedPath

	if err := tmp.syncLinkCount(); err != nil {
		_ = os.Remove(tmp.linkedPath)
		tmp.linkedPath = ""
		return err
	}

	if err := renameat(unix.AT_FDCWD, tmp.linkedPath, dirFd, basename); err != nil {
		return fmt.Errorf("overwriting renameat failed: %w", err)
	}
	tmp.linkedPath = ""
	return nil
}

// linkInTmpDir links the O_TMPFILE under a temporary name in tmp.tmpDir and
// returns the linked path, or "" when tmpDir is unset or can't be used. Any
// error opening tmpDir or linking into it means the caller links in the
// object's directory, so errors like ENOTDIR/ESTALE from .sgwtmp do not reach
// publishInDir.
func (tmp *tmpfile) linkInTmpDir(procdirFd int, fdName string) string {
	if tmp.tmpDir == "" {
		return ""
	}
	// O_PATH: linkat needs write and search permission on the directory,
	// not read permission
	tmpFd, err := unix.Open(tmp.tmpDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(tmpFd)

	tmpName, err := linkTempName(procdirFd, tmpFd, fdName, tmp.objname)
	if err != nil {
		return ""
	}
	return filepath.Join(tmp.tmpDir, tmpName)
}

// overwriteTempName is one directory entry, unique across the bucket. The
// hash is of the full object name, so concurrent overwrites of a/k and b/k
// do not share a name in the bucket's .sgwtmp. The random suffix separates
// concurrent overwrites of the same key. The name does not contain the
// basename, so a basename near NAME_MAX still fits: embedding it made
// .<basename>.sgwtmp.<unix nano> longer than NAME_MAX.
func overwriteTempName(objname string) string {
	return fmt.Sprintf(".%x.sgwtmp.%d", sha256.Sum256([]byte(objname)), rand.Uint64())
}

// linkTempName links fdName in dirFd under a unique temporary name.
func linkTempName(procdirFd, dirFd int, fdName, objname string) (string, error) {
	for retries := 1; ; retries++ {
		tmpName := overwriteTempName(objname)
		err := unix.Linkat(procdirFd, fdName, dirFd, tmpName, unix.AT_SYMLINK_FOLLOW)
		if errors.Is(err, syscall.EEXIST) && retries < maxTmpFileNameRetries {
			continue
		}
		if err != nil {
			return "", err
		}
		return tmpName, nil
	}
}

func (tmp *tmpfile) link() (err error) {
	// make sure this is cleaned up in all error cases, but the one that
	// leaves the file to be published again
	defer func() {
		if !tmp.linkRetryable(err) {
			tmp.f.Close()
		}
	}()

	// We use Linkat/Rename as the atomic operation for object puts. The
	// upload is written to a temp (or unnamed/O_TMPFILE) file to not conflict
	// with any other simultaneous uploads. The final operation is to move the
	// temp file into place for the object. This ensures the object semantics
	// of last upload completed wins and is not some combination of writes
	// from simultaneous uploads.
	objPath := filepath.Join(tmp.bucket, tmp.objname)

	dir := filepath.Dir(objPath)

	if !tmp.isOTmp {
		// O_TMPFILE not supported, use fallback
		return tmp.fallbackLink()
	}

	// the unnamed file has no path until it's linked
	err = tmp.applyModTime(filepath.Join(procfddir, tmp.procFDName))
	if err != nil {
		return fmt.Errorf("set tmpfile modification time: %w", err)
	}

	err = tmp.syncData()
	if err != nil {
		return err
	}

	procdir, err := os.Open(procfddir)
	if err != nil {
		return fmt.Errorf("open proc dir: %w", err)
	}
	defer procdir.Close()

	srcFDName := tmp.procFDName
	if srcFDName == "" {
		srcFDName = filepath.Base(tmp.f.Name())
	}

	var syncd syncDirs
	err = tmp.publishInDir(dir, func() error {
		d, err := tmp.openDirForSync(dir)
		if err != nil {
			return fmt.Errorf("open parent dir: %w", err)
		}
		var dirfd int
		if d != nil {
			dirfd = int(d[0].Fd())
		} else {
			// O_PATH: linkat() and renameat() need write and search
			// permission on the directory, not read permission
			dirfd, err = unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("open parent dir: %w", &fs.PathError{Op: "open", Path: dir, Err: err})
			}
			defer unix.Close(dirfd)
		}

		err = tmp.linkatOTmpfile(int(procdir.Fd()), dirfd,
			srcFDName, dir, filepath.Base(objPath))
		if err != nil {
			if d != nil {
				d.Close()
			}
			return fmt.Errorf("link tmpfile (fd %q as %q): %w",
				srcFDName, objPath, err)
		}
		syncd = d
		return nil
	})
	if err != nil {
		if tmp.linkedPath != "" {
			_ = os.Remove(tmp.linkedPath)
			tmp.linkedPath = ""
		}
		return err
	}

	if err = tmp.f.Close(); err != nil {
		if syncd != nil {
			syncd.Close()
		}
		return fmt.Errorf("close tmpfile: %w", err)
	}

	return tmp.syncNamespace(syncd)
}

// chownFile is swapped out by tests to observe the chown that marks a linked
// O_TMPFILE dirty before the second fsync.
var chownFile = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// syncLinkCount flushes a published O_TMPFILE again. It had no links when
// syncData flushed it, and without a journal the directory flush does not
// write the inode, so a crash would leave a name pointing at a deleted inode.
func (tmp *tmpfile) syncLinkCount() error {
	if !tmp.fsync {
		return nil
	}
	// On ext4 without a journal, linkat() does not mark the inode dirty and
	// fsync() skips a clean inode. A chown that changes no owner marks it.
	if err := chownFile(tmp.f, -1, -1); err != nil {
		return fmt.Errorf("mark linked object dirty: %w", err)
	}
	if err := syncFile(tmp.f); err != nil {
		return fmt.Errorf("fsync linked object: %w", err)
	}
	return nil
}

func (tmp *tmpfile) fallbackLink() error {
	tempname := tmp.f.Name()

	if !tmp.closed {
		// reset default file mode because CreateTemp uses 0600
		tmp.f.Chmod(tmp.newFilePerm)

		err := tmp.applyModTime(tempname)
		if err != nil {
			tmp.f.Close()
			return fmt.Errorf("set tmpfile modification time: %w", err)
		}

		err = tmp.syncData()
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

	objPath := filepath.Join(tmp.bucket, tmp.objname)
	var syncd syncDirs
	err := tmp.publishInDir(filepath.Dir(objPath), func() error {
		d, err := tmp.openDirForSync(filepath.Dir(objPath))
		if err != nil {
			return fmt.Errorf("open parent dir: %w", err)
		}
		// rename only works for files within the same filesystem,
		// MoveFile falls back to copy otherwise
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
	if !strings.HasPrefix(tmp.f.Name(), procfddir) {
		os.Remove(tmp.f.Name())
	}
}
