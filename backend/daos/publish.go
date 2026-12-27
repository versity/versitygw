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

	"github.com/versity/versitygw/s3err"
)

// PUT, CopyObject and the completion of an upload write a staged file and then
// give it the name of the object with publish.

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
	defer d.coord.ns.lock(key, ifMatch != nil || ifNoneMatch != nil)()

	if ifMatch != nil || ifNoneMatch != nil {
		if err := d.checkDestPreconditions(bucket, key, ifMatch, ifNoneMatch); err != nil {
			d.removeRecord(bucket, rec.ID)
			return err
		}
	}

	old := retiree{record: recordPath(bucket, rec.ID)}
	info, err := d.fs.Stat(dst)
	switch {
	case err == nil && !info.IsDir:
		// The file keeps its object id, so its readers do not notice.
		old.path = retirePathFor(bucket, key)
		if merr := d.fs.Move(dst, old.path); merr != nil {
			d.removeRecord(bucket, rec.ID)
			if aerr := d.ambiguousAfter(merr, dst, old.path, rec); aerr != nil {
				return aerr
			}
			return mapKeyErr(merr)
		}
	case err == nil:
		// A directory is not moved aside. The move below fails on it.
	case !errors.Is(err, errNotExist):
		d.removeRecord(bucket, rec.ID)
		return mapKeyErr(err)
	}

	err = d.mkdirParents(dst)
	if err == nil {
		err = d.fs.Move(staging, dst)
	}
	if err != nil {
		if old.path != "" {
			if rerr := d.fs.Move(old.path, dst); rerr != nil {
				return d.coord.holdKey(bucket, key, rec.ID, kind, []string{old.path, staging, dst})
			}
		}
		d.removeRecord(bucket, rec.ID)
		return mapKeyErr(err)
	}
	done = d.retire(old)
	return nil
}

// retire is the last step of an operation that has committed. It returns
// r if it can be removed right away. Otherwise the last reader removes it.
// A file that cannot be identified stays until its bucket is deleted.
func (d *Daos) retire(r retiree) retiree {
	if r.path == "" {
		return r
	}
	id, err := d.objectID(r.path)
	if err != nil || d.coord.retire(id, r) {
		return retiree{}
	}
	return r
}

// objectID identifies the object or the link at p, to find its readers.
func (d *Daos) objectID(p string) (any, error) {
	obj, info, err := lookupStat(d.fs, p, openRead|openNoFollow)
	if err != nil {
		return nil, err
	}
	d.fs.Release(obj)
	return info.ID, nil
}

// ambiguousAfter holds the key if a move failed and may have left both names.
func (d *Daos) ambiguousAfter(moveErr error, src, dst string, rec opRecord) error {
	if !errors.Is(moveErr, errAmbiguousMove) {
		return nil
	}
	return d.coord.holdKey(rec.Bucket, rec.Key, rec.ID, rec.Kind, []string{src, dst})
}

// deleteFile deletes an object that is a file or a link. It does not wait for
// readers of the object. The last one removes the data.
func (d *Daos) deleteFile(bucket, key string) error {
	dst := objectPath(bucket, key)
	opID := newOpID()
	rec := opRecord{ID: opID, Kind: recKindDelete, Bucket: bucket, Key: key}
	if err := d.writeRecord(rec); err != nil {
		return err
	}

	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	var done retiree // removed once the namespace lock is released
	defer func() { done.remove(d.fs) }()
	defer d.coord.ns.lock(key, false)()

	info, err := d.fs.Stat(dst)
	if errors.Is(err, errNotExist) {
		d.removeRecord(bucket, opID)
		return nil // delete of an absent key succeeds
	}
	if err != nil {
		d.removeRecord(bucket, opID)
		return mapKeyErr(err)
	}
	if info.IsDir {
		d.removeRecord(bucket, opID)
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	rp := retirePathFor(bucket, key)
	if merr := d.fs.Move(dst, rp); merr != nil {
		if aerr := d.ambiguousAfter(merr, dst, rp, rec); aerr != nil {
			return aerr
		}
		d.removeRecord(bucket, opID)
		return mapKeyErr(merr)
	}
	done = d.retire(retiree{rp, recordPath(bucket, opID)})
	return nil
}
