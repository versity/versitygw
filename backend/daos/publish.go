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

// pubState carries what publish needs to know about the destination.
type pubState struct {
	// retires is the new name of the old object, if there was one.
	retires string
	// prevGen is the old object.
	prevGen *generation
	// dropRecord tells the caller to remove the record once the name is unlocked.
	dropRecord bool
}

// publish gives a staged file the name of the key. With the lock of the name it
// checks the conditions, moves the current object aside and the new one in. If
// that fails, it puts the old one back, or holds the bucket if it cannot. The
// data and the checksums are complete before, so that nobody waits for them.
//
// ifMatch and ifNoneMatch can be nil. If-Match without an object fails with
// ErrNoSuchKey, as in the other backends.
func (d *Daos) publish(bucket, key, staging string, ifMatch, ifNoneMatch *string, kind, opID string) (pubState, error) {
	var st pubState
	dst := objectPath(bucket, key)

	// The record has to be complete before the first name changes.
	rec := opRecord{ID: opID, Kind: kind, Bucket: bucket, Key: key, Staging: staging}
	if err := d.writeRecord(rec); err != nil {
		return st, err
	}

	gate := d.coord.bucketLock(bucket)
	gate.RLock()
	defer gate.RUnlock()
	stripe := d.coord.ns.stripeFor(bucket, key)
	stripe.Lock()
	defer stripe.Unlock()

	if ifMatch != nil || ifNoneMatch != nil {
		if err := d.checkDestPreconditions(bucket, key, ifMatch, ifNoneMatch); err != nil {
			d.removeRecord(bucket, rec.ID)
			return st, err
		}
	}

	info, err := d.fs.Stat(dst)
	switch {
	case err == nil && !info.IsDir:
		// The file keeps its object id, so its readers do not notice.
		st.retires = retirePathFor(bucket, key)
		if merr := d.fs.Move(dst, st.retires); merr != nil {
			d.removeRecord(bucket, rec.ID)
			if aerr := d.ambiguousAfter(merr, dst, st.retires, rec); aerr != nil {
				return st, aerr
			}
			return st, mapKeyErr(merr)
		}
		d.coord.trackRetire(bucket, key, st.retires, rec.ID)
	case err == nil:
		// A directory is not moved aside. The move below fails on it.
	case !errors.Is(err, errNotExist):
		d.removeRecord(bucket, rec.ID)
		return st, mapKeyErr(err)
	}

	if err := d.mkdirParents(dst); err != nil {
		if st.retires != "" {
			_ = d.fs.Move(st.retires, dst)
		}
		d.removeRecord(bucket, rec.ID)
		return st, mapKeyErr(err)
	}
	if err := d.fs.Move(staging, dst); err != nil {
		if st.retires != "" {
			if rerr := d.fs.Move(st.retires, dst); rerr != nil {
				return st, d.coord.holdKey(bucket, key, rec.ID, kind, []string{st.retires, staging, dst})
			}
		}
		d.coord.commitRetireRollback(bucket, key, st.retires)
		d.removeRecord(bucket, rec.ID)
		return st, mapKeyErr(err)
	}
	// The record stays as long as the old object has readers.
	d.coord.commitRetire(bucket, key, st.retires, rec.ID)
	if st.retires == "" {
		st.dropRecord = true
	} else if d.reclaimIfIdle(bucket, key) {
		st.dropRecord = true
	}
	return st, nil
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
	stripe := d.coord.ns.stripeFor(bucket, key)
	stripe.Lock()
	defer stripe.Unlock()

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
	d.coord.commitRetire(bucket, key, rp, opID)
	if d.reclaimIfIdle(bucket, key) {
		d.removeRecord(bucket, opID)
	}
	return nil
}
