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

package posix

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/versity/versitygw/backend"
)

// syncFile and syncDir are variables so tests can observe the calls. syncDir
// flushes the directory d, opened from the path dir.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	syncDir  = func(dir string, d *os.File) error { return d.Sync() }
)

// syncDirs owns the directory handles from the object's parent to the bucket.
type syncDirs []*os.File

func (dirs syncDirs) Close() {
	for _, d := range dirs {
		d.Close()
	}
}

// openDirForSync opens every directory that will be synced before publishing.
// Read permission failures must fail the PUT before the object exists, and
// a concurrent DELETE after publication must not invalidate the handles.
// Windows cannot fsync directory handles. A request holds one fd per path
// component from before the publish until every directory is flushed (up to
// 512 for a 1024-byte key); the hold is short, so the risk is low.
func (tmp *tmpfile) openDirForSync(dir string) (syncDirs, error) {
	if !tmp.fsync || runtime.GOOS == "windows" {
		return nil, nil
	}
	var dirs syncDirs
	stop := filepath.Clean(tmp.bucket)
	for {
		d, err := os.Open(dir)
		if err != nil {
			dirs.Close()
			return nil, err
		}
		dirs = append(dirs, d)
		parent := filepath.Dir(dir)
		if dir == stop || parent == dir {
			return dirs, nil
		}
		dir = parent
	}
}

// syncData flushes an object's data and its inode, which includes the
// xattr metadata, before the object is published.
func (tmp *tmpfile) syncData() error {
	if !tmp.fsync {
		return nil
	}
	if err := syncFile(tmp.f); err != nil {
		return fmt.Errorf("fsync object data: %w", err)
	}
	return nil
}

// syncNamespace flushes the publication and its parent entries using only
// handles opened before publication. All handles are closed, even on error.
func (tmp *tmpfile) syncNamespace(dirs syncDirs) error {
	defer dirs.Close()
	for _, d := range dirs {
		if err := syncDir(d.Name(), d); err != nil {
			return fmt.Errorf("fsync directory %q: %w", d.Name(), err)
		}
	}
	return nil
}

// moveInto publishes tempname as objPath. With retained directory handles it
// renames relative to the object's parent handle, so the object lands in the
// directory that is synced even if the path was removed and recreated since
// the handles were opened; a removed parent fails with ENOENT. It falls back
// to renaming by path when there are no handles or the rename crosses
// filesystems.
func moveInto(tempname, objPath string, perm os.FileMode, dirs syncDirs, fsync bool) error {
	if renameInDirSupported && len(dirs) > 0 {
		err := renameInDir(tempname, int(dirs[0].Fd()), objPath)
		if err == nil || !errors.Is(err, syscall.EXDEV) {
			return err
		}
	}
	return backend.MoveFile(tempname, objPath, perm, fsync)
}

// linkInto publishes tempname as objPath like moveInto, unless an entry is
// already at objPath: that is reported with an error matching fs.ErrExist,
// and tempname is left for the caller to clean up. A hard link is what
// publishes the file without replacing anything, relative to the parent
// handle when there is one (linkInDir is available where renameInDir is). On
// a filesystem without hard links the file is renamed into place after a
// check that objPath is free, which a concurrent publish can still overtake.
func linkInto(tempname, objPath string, perm os.FileMode, dirs syncDirs, fsync bool) error {
	var err error
	if renameInDirSupported && len(dirs) > 0 {
		err = linkInDir(tempname, int(dirs[0].Fd()), objPath)
	} else {
		err = os.Link(tempname, objPath)
	}
	if err == nil {
		_ = os.Remove(tempname)
		return nil
	}
	if errors.Is(err, fs.ErrExist) || isParentDirGone(err) {
		return err
	}
	if _, serr := os.Lstat(objPath); serr == nil {
		return &os.LinkError{Op: "link", Old: tempname, New: objPath, Err: fs.ErrExist}
	}
	return moveInto(tempname, objPath, perm, dirs, fsync)
}

// syncObjectMeta flushes the attributes written to an object that is already
// in place, which no data sync before a publish covers: those of a directory
// object and those of an object rewritten in place. With sidecar metadata the
// attributes live in other files, which this does not flush, and the data and
// its sidecar are not updated atomically, so a crash can leave them out of step.
func (p *Posix) syncObjectMeta(bucket, object string) error {
	if !p.fsync {
		return nil
	}
	path := p.ObjectPath(bucket, object)
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat object for fsync: %w", err)
	}
	if fi.IsDir() {
		// The directory may have been created for this request, along with
		// its parents, so flush each up to and including the bucket.
		stop := filepath.Clean(p.BucketPath(bucket))
		dir := filepath.Clean(path)
		for {
			if err := syncDirPath(dir); err != nil {
				return fmt.Errorf("fsync object metadata: %w", err)
			}
			parent := filepath.Dir(dir)
			if dir == stop || parent == dir {
				return nil
			}
			dir = parent
		}
	}
	// FlushFileBuffers needs a handle that can write, which os.Open on
	// Windows is not.
	flags := os.O_RDONLY
	if runtime.GOOS == "windows" {
		flags = os.O_RDWR
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return fmt.Errorf("open object for fsync: %w", err)
	}
	defer f.Close()
	if err := syncFile(f); err != nil {
		return fmt.Errorf("fsync object metadata: %w", err)
	}
	return nil
}

// syncDeletedMeta flushes the attributes that a delete changed on an entry it
// leaves in place. When another request removed the entry meanwhile there is
// nothing left to flush: that request flushes the removal.
func (p *Posix) syncDeletedMeta(bucket, object string) error {
	err := p.syncObjectMeta(bucket, object)
	if IsEntryGone(err) {
		return nil
	}
	return err
}

// syncDirPath opens the directory dir and flushes it. An entry that is not a
// directory fails with ENOTDIR. Windows cannot fsync a directory handle, so
// nothing is synced there.
func syncDirPath(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return &fs.PathError{Op: "open", Path: dir, Err: syscall.ENOTDIR}
	}
	return syncDir(dir, d)
}

// checkDirsForSync opens dir and every directory above it up to stop, which a
// delete may flush afterwards, so that one the gateway can't read fails the
// request before anything is changed, as openDirForSync does for a PUT. Other
// errors are left to the delete itself.
func (p *Posix) checkDirsForSync(dir, stop string) error {
	if !p.fsync || runtime.GOOS == "windows" {
		return nil
	}
	stop = filepath.Clean(stop)
	dir = filepath.Clean(dir)
	for {
		d, err := os.Open(dir)
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("open directory for fsync: %w", err)
		}
		if err == nil {
			d.Close()
		}
		parent := filepath.Dir(dir)
		if dir == stop || parent == dir {
			return nil
		}
		dir = parent
	}
}

// checkObjectDirsForSync is checkDirsForSync for the directories of the object
// at bucket/object: a directory object is flushed itself, too.
func (p *Posix) checkObjectDirsForSync(bucket, object string) error {
	dir := p.ObjectPath(bucket, object)
	if !strings.HasSuffix(object, "/") {
		dir = filepath.Dir(dir)
	}
	return p.checkDirsForSync(dir, p.BucketPath(bucket))
}

// checkVersionDirsForSync is checkDirsForSync for the directories that hold
// the versions of the object at bucket/object.
func (p *Posix) checkVersionDirsForSync(bucket, object string) error {
	return p.checkDirsForSync(p.genObjVersionPath(bucket, object),
		filepath.Join(p.versioningDir, bucket))
}

// syncRemoveParent flushes the directory that held path, or the first
// surviving ancestor up to stop when removeParents removed it. Directories
// that are gone are skipped, also when a concurrent PUT has put a file in
// place of one, because the removal has to be flushed in the real parent.
func (p *Posix) syncRemoveParent(path, stop string) error {
	if !p.fsync || runtime.GOOS == "windows" {
		return nil
	}
	stop = filepath.Clean(stop)
	dir := filepath.Dir(filepath.Clean(path))
	for {
		err := syncDirPath(dir)
		if err == nil {
			return nil
		}
		if !IsEntryGone(err) {
			return fmt.Errorf("fsync directory %q: %w", dir, err)
		}
		parent := filepath.Dir(dir)
		if dir == stop || parent == dir {
			return nil
		}
		dir = parent
	}
}

// syncRemovedVersion flushes the removal of versionId of the object at
// bucket/object from the versioning directory.
func (p *Posix) syncRemovedVersion(bucket, object, versionId string) error {
	return p.syncRemoveParent(filepath.Join(p.genObjVersionPath(bucket, object), versionId),
		filepath.Join(p.versioningDir, bucket))
}
