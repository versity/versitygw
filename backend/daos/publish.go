// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.  See the License for the specific language governing
// permissions and limitations under the License.

package daos

import (
	"errors"
	"path"

	"github.com/versity/versitygw/s3err"
)

// PUT, CopyObject and the completion of an upload write a staged file and then
// give it the name of the object with publish. DELETE of a file shares the
// first half of publish, moveAside.

// publish gives a staged file the name of the key. With the lock of the name it
// checks the conditions, moves the current object aside and the new one in. If
// that fails, it puts the old one back, or holds the bucket if it cannot. The
// data and the checksums are complete before, so that nobody waits for them.
//
// ifMatch and ifNoneMatch can be nil. If-Match without an object fails with
// ErrNoSuchKey, as in the other backends.
func (d *Daos) publish(bucket, key, staging string, ifMatch, ifNoneMatch *string, kind, opID string) error {
	dst := objectPath(bucket, key)

	// The record has to be complete before the first name changes.
	rec := opRecord{ID: opID, Kind: kind, Bucket: bucket, Key: key, Staging: staging}
	if err := d.writeRecord(rec); err != nil {
		return err
	}

	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	// What nobody needs any more is removed once the namespace lock is
	// released, so that unrelated publishers do not wait for it.
	var done retiree
	defer func() { done.remove(d.fs) }()
	// Conditions look at the object of the key. If the key is a link, that
	// is one of another name.
	conditions := ifMatch != nil || ifNoneMatch != nil
	unlock, info, err := d.lockDest(key, conditions, func() (Info, error) { return d.fs.Stat(dst) })
	defer unlock()

	if conditions {
		if err := d.checkDestPreconditions(bucket, key, ifMatch, ifNoneMatch); err != nil {
			d.removeRecord(bucket, rec.ID)
			return err
		}
	}

	old := retiree{record: recordPath(bucket, rec.ID)}
	if err != nil && !errors.Is(err, errNotExist) {
		d.removeRecord(bucket, rec.ID)
		return mapKeyErr(err)
	}
	// A directory is not moved aside. moveIn fails on it.
	exists := err == nil && !info.IsDir
	parent, err := d.makeParents(dst)
	if err == nil {
		defer d.coord.free(parent, path.Base(dst))()
	}
	if err == nil && exists {
		// The file keeps its object id, so its readers do not notice.
		var aside retiree
		aside, err = d.moveAside(bucket, key, kind)
		old.path, old.id = aside.path, aside.id
	}
	if err == nil {
		err = d.moveIn(staging, dst)
	}
	if errors.Is(err, errNotExist) && old.path != "" {
		// Without the object its directory can be empty, and then
		// somebody can remove it through dfuse.
		if err = d.mkdirParents(dst); err == nil {
			err = d.moveIn(staging, dst)
		}
	}
	if err != nil {
		if old.path != "" {
			if rerr := d.putBack(bucket, key, kind, old.path); rerr != nil {
				return rerr
			}
		}
		d.removeRecord(bucket, rec.ID)
		if errors.Is(err, errNotExist) {
			// Somebody else is changing the name, too. That is no
			// missing key.
			return mapFS(err)
		}
		return mapKeyErr(err)
	}
	done = d.retire(old)
	return nil
}

// lockDest takes the lock of a destination and looks at it. If it is a link,
// the way to other keys can lead through it. So no other name changes then
// until unlock is called.
func (d *Daos) lockDest(key string, all bool, look func() (Info, error)) (unlock func(), info Info, err error) {
	unlock = d.coord.ns.lock(key, all)
	info, err = look()
	if err == nil && info.IsLink && !all {
		unlock()
		unlock = d.coord.ns.lock(key, true)
		info, err = look()
	}
	return unlock, info, err
}

// moveAside gives the file or the link of a key a new name in the temporary
// directory of the bucket, so that its readers keep it. Every such name is new,
// so two operations on one key never collide.
//
// It looks at what has the new name then. Through dfuse anybody can put a
// directory in the place of the file before it is moved. That goes back. And
// dfs_move makes the new name before it removes the old one. If it fails in
// between, both lead to the object, and removing one takes the bytes from the
// other. So both stay, and the bucket is held.
//
// The path is empty if there is nothing at the new name. After a success, that
// is a link that libdfs did not move, see deleteFile.
func (d *Daos) moveAside(bucket, key, op string) (retiree, error) {
	p, aside := objectPath(bucket, key), retirePathFor(bucket, key)
	merr := d.fs.Move(p, aside)
	info, err := kind(d.fs, aside)
	switch {
	case errors.Is(err, errNotExist):
		return retiree{}, merr
	case merr == nil && !info.IsDir: // or unknown, then id is nil
		return retiree{path: aside, id: info.ID}, nil
	case merr != nil:
		return retiree{}, d.coord.holdKey(bucket, key, "", op, []string{p, aside})
	}
	if err := d.putBack(bucket, key, op, aside); err != nil {
		return retiree{}, err
	}
	return retiree{}, errFileOverDir
}

// putBack undoes moveAside. If the name is taken again, both stay where they
// are, and the bucket is held.
func (d *Daos) putBack(bucket, key, op, aside string) error {
	p := objectPath(bucket, key)
	if _, err := kind(d.fs, p); errors.Is(err, errNotExist) && d.fs.Move(aside, p) == nil {
		return nil
	}
	return d.coord.holdKey(bucket, key, "", op, []string{p, aside})
}

// moveIn gives a staged file its name. If that fails half way, it takes the
// name back. The caller removes the staged file, and the name would be left
// without data.
func (d *Daos) moveIn(staging, dst string) error {
	err := d.fs.Move(staging, dst)
	if err != nil {
		staged, serr := kind(d.fs, staging)
		named, nerr := kind(d.fs, dst)
		if serr == nil && nerr == nil && staged.ID == named.ID {
			_ = d.fs.Remove(dst, false)
		}
	}
	return err
}

// retire is the last step of an operation that has committed. It returns
// r if it can be removed right away. Otherwise the last reader removes it.
// A file that cannot be identified stays until its bucket is deleted.
func (d *Daos) retire(r retiree) retiree {
	if r.path != "" && (r.id == nil || d.coord.retire(r.id, r)) {
		return retiree{}
	}
	return r
}

// deleteFile deletes an object that is a file or a link. It does not wait for
// readers of the object. The last one removes the data.
func (d *Daos) deleteFile(bucket, key string) error {
	dst := objectPath(bucket, key)

	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	var done retiree // removed once the namespace lock is released
	defer func() { done.remove(d.fs) }()
	unlock, info, err := d.lockDest(key, false, func() (Info, error) { return kind(d.fs, dst) })
	defer unlock()

	if errors.Is(err, errNotExist) {
		return nil // delete of an absent key succeeds
	}
	if err != nil {
		return mapKeyErr(err)
	}
	if info.IsDir {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	// A record would not add anything. If the gateway stops before the file
	// is removed, a restart finds the file.
	if err := d.mkdirParents(objectPath(bucket, tmpDirName) + "/"); err != nil {
		return err
	}
	parent, err := d.fs.Open(path.Dir(dst), openRead)
	if errors.Is(err, errNotExist) {
		return nil // somebody else removed it, with its directory
	}
	if err != nil {
		return mapKeyErr(err)
	}
	defer d.coord.free(d.fs.ID(parent), path.Base(dst))()
	d.fs.Release(parent)
	old, err := d.moveAside(bucket, key, recKindDelete)
	if err == nil && old.path == "" {
		// With DFS_USE_DTX, dfs_move in DAOS 2.6 does not commit the move
		// of a link, and reports success. A link has no bytes that a
		// reader could lose, so remove it where it is.
		if info, err = kind(d.fs, dst); err == nil && info.IsLink {
			err = d.fs.Remove(dst, false)
		}
	}
	if errors.Is(err, errFileOverDir) {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, errNotExist) {
		// Somebody else may have removed it in the meantime.
		if _, kerr := kind(d.fs, dst); errors.Is(kerr, errNotExist) {
			return nil
		}
	}
	if err != nil {
		return mapKeyErr(err)
	}
	done = d.retire(old)
	return nil
}
