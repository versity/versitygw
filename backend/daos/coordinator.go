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
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// DFS has no rename that checks a condition, and libdfs removes the data of a
// file with its name, even while the file is open. So the backend has its own
// locks, and it moves a file that is replaced or deleted aside until the last
// reader is done. This works within one gateway process.
//
// Locks are taken in this order: upload, bucket, name, opens. coord.mu is
// never held while waiting for another lock or for DFS.

// namespace keeps two requests from changing the same name at once. A lock is
// held while the conditions of a request are checked and names change, and
// while a reader looks up its object. The data is written before.
//
// There are 64 locks, see stripeFor.
type namespace struct {
	stripes [64]sync.Mutex
}

// stripeFor picks the lock of a key.
func (n *namespace) stripeFor(bucket, key string) *sync.Mutex {
	rest := strings.TrimPrefix(canonicalKey(bucket, key), clean(bucket+"/"))
	first := rest
	if i := strings.IndexByte(first, '/'); i >= 0 {
		first = first[:i]
	}
	h := fnv.New32a()
	h.Write([]byte(bucket))
	h.Write([]byte{0})
	h.Write([]byte(first))
	return &n.stripes[h.Sum32()%uint32(len(n.stripes))]
}

// uploadLocks has the locks of multipart uploads. Requests for parts share the
// lock of their upload. Completing an upload renames its directory and aborting
// removes it, so they hold the lock alone.
type uploadLocks struct {
	mu      sync.Mutex
	stripes [64]sync.RWMutex
}

func (u *uploadLocks) slot(uploadID string) *sync.RWMutex {
	h := fnv.New32a()
	h.Write([]byte(uploadID))
	return &u.stripes[h.Sum32()%uint32(len(u.stripes))]
}

func (u *uploadLocks) lock(uploadID string) func() {
	s := u.slot(uploadID)
	s.Lock()
	return s.Unlock
}

// lockShared keeps the directory of the upload from being renamed. Other parts
// can be written meanwhile.
func (u *uploadLocks) lockShared(uploadID string) func() {
	s := u.slot(uploadID)
	s.RLock()
	return s.RUnlock
}

// openObject is an object that has readers.
type openObject struct {
	readers int
	retired []retiree // removed by the last reader
}

// retiree is a file that was moved aside by an overwrite or a DELETE, and
// the record of that operation.
type retiree struct{ path, record string }

// remove removes the file and then the record, which stays if the file
// does.
func (r retiree) remove(fs FS) {
	if r.path != "" {
		if err := fs.Remove(r.path, false); err != nil && !errors.Is(err, errNotExist) {
			return
		}
	}
	if r.record != "" {
		_ = fs.Remove(r.record, false)
	}
}

type recoveryRec struct {
	id        string
	bucket    string
	key       string
	kind      string
	artifacts []string
	createdAt time.Time
}

// coord has the locks of the gateway, and what it knows about open objects and
// operations that did not finish.
type coord struct {
	ns       namespace
	uploads  uploadLocks
	buckets  [64]sync.RWMutex
	opens    sync.RWMutex            // shared from finding an object to its lease
	mu       sync.Mutex              // guards all below
	readers  map[any]*openObject     // by Info.ID
	recovery map[string]*recoveryRec // operations that did not finish, by id
	hold     map[string]bool         // buckets with other leftovers, and the names of those
}

func newCoord() *coord {
	return &coord{
		readers:  map[any]*openObject{},
		recovery: map[string]*recoveryRec{},
		hold:     map[string]bool{},
	}
}

// bucketLock picks the lock of a bucket. An operation that moves an
// object aside holds it shared until it has committed or put the
// object back. DeleteBucket holds it exclusively, so that it does not
// take the bucket for empty in between.
func (c *coord) bucketLock(bucket string) *sync.RWMutex {
	h := fnv.New32a()
	h.Write([]byte(bucket))
	return &c.buckets[h.Sum32()%uint32(len(c.buckets))]
}

// canonicalKey is the path of an object, which is the same for every spelling of
// its key.
func canonicalKey(bucket, key string) string {
	return clean(objectPath(bucket, key))
}

// readerLease keeps the bytes of an object while they stream.
type readerLease struct {
	c    *coord
	id   any
	once sync.Once
}

// acquire counts a reader of an object. Objects are told apart by their
// DFS id: a name can come to mean another object, and links give one
// object several names.
func (c *coord) acquire(id any) *readerLease {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.readers[id]
	if o == nil {
		o = &openObject{}
		c.readers[id] = o
	}
	o.readers++
	return &readerLease{c: c, id: id}
}

// release drops one lease. Idempotent. The last one removes what was
// retired in the meantime.
func (l *readerLease) release(fs FS) {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.c.mu.Lock()
		o := l.c.readers[l.id]
		o.readers--
		var retired []retiree
		if o.readers == 0 {
			delete(l.c.readers, l.id)
			retired = o.retired
		}
		l.c.mu.Unlock()
		for _, r := range retired {
			r.remove(fs)
		}
	})
}

// retire leaves the removal of a retired file to the last reader of its
// object. It reports false if there is none, and the caller removes the
// file.
func (c *coord) retire(id any, r retiree) bool {
	// An open that found the object before it was moved has its lease by
	// the time this lock is granted.
	c.opens.Lock()
	defer c.opens.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.readers[id]
	if o == nil {
		return false
	}
	o.retired = append(o.retired, r)
	return true
}

// hasReaders also counts the opens under way, like retire.
func (c *coord) hasReaders(id any) bool {
	c.opens.Lock()
	defer c.opens.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readers[id] != nil
}

// holdKey keeps a key from being changed after an operation on it failed half way
// and could not be undone.
func (c *coord) holdKey(bucket, key, opID, kind string, artifacts []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := opID
	if id == "" {
		id = uuid.NewString()
	}
	c.recovery[id] = &recoveryRec{
		id: id, bucket: bucket, key: canonicalKey(bucket, key),
		kind: kind, artifacts: artifacts, createdAt: time.Now(),
	}
	return fmt.Errorf("daos: operation %s on %s/%s failed half way and could not be undone", id, bucket, key)
}

// holdUpload does the same for an upload, which then takes no more parts and
// is neither completed nor aborted.
func (c *coord) holdUpload(bucket, key, uploadID string, artifacts []string) error {
	return c.holdKey(bucket, key, uploadID, recKindUploadSession, artifacts)
}

// bucketHeld reports whether the bucket has files of an operation that did not
// finish.
func (c *coord) bucketHeld(bucket string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hold[bucket] {
		return true
	}
	for _, r := range c.recovery {
		if r.bucket == bucket {
			return true
		}
	}
	return false
}

// uploadHeld reports whether an upload was left half way.
func (c *coord) uploadHeld(uploadID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.recovery {
		if r.id == uploadID || r.kind == "upload-session" && r.id == uploadID {
			return true
		}
	}
	return false
}

// findLeftovers looks for what an earlier gateway left in the temporary
// directories, before this one serves requests. It restores nothing.
func (c *coord) findLeftovers(fs FS) {
	buckets, err := fs.ReadDir(".")
	if err != nil {
		return
	}
	var holds []string
	for _, b := range buckets {
		if !b.IsDir || strings.HasPrefix(b.Name, ".") {
			continue
		}
		tmp := objectPath(b.Name, tmpDirName)
		ents, err := fs.ReadDir(tmp)
		if err != nil {
			continue
		}
		for _, ent := range ents {
			switch {
			case strings.HasPrefix(ent.Name, "op-"):
				if r, ok := parseRecord(fs, path.Join(tmp, ent.Name)); ok {
					c.mu.Lock()
					c.recovery[r.id] = r
					c.mu.Unlock()
					continue
				}
				holds = append(holds, b.Name)
			case strings.HasPrefix(ent.Name, "retire-"), strings.HasPrefix(ent.Name, "put-"):
				holds = append(holds, b.Name)
			}
		}
	}
	if len(holds) > 0 {
		c.mu.Lock()
		for _, b := range holds {
			c.hold[b] = true
		}
		c.mu.Unlock()
	}
}

// parseRecord reads the record of an operation. It reports false if that is
// not a complete record.
func parseRecord(fs FS, p string) (*recoveryRec, bool) {
	obj, err := fs.Open(p, openRead)
	if err != nil {
		return nil, false
	}
	defer fs.Release(obj)
	raw, err := readFullAll(fs, obj)
	if err != nil || len(raw) == 0 || len(raw) > maxRecordBytes {
		return nil, false
	}
	var r recoveryRec
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, false
	}
	if r.bucket == "" || r.kind == "" || r.id == "" {
		return nil, false
	}
	return &r, true
}

// readFullAll reads a whole file.
func readFullAll(fs FS, obj Object) ([]byte, error) {
	var out []byte
	off := int64(0)
	buf := make([]byte, 4096)
	for {
		n, err := fs.Read(obj, buf, off)
		if n > 0 {
			out = append(out, buf[:n]...)
			off += int64(n)
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
	}
}

var errBucketHeld = errors.New("daos: the bucket has files of an operation that did not finish")

// errAmbiguousMove is a move that failed and may have left both names. dfs_move
// makes the new one before it removes the old one.
var errAmbiguousMove = errors.New("daos: move outcome ambiguous; both names may exist")

// newOpID returns the id of a new operation.
func newOpID() string {
	return uuid.NewString()
}

// maxRecordBytes is more than a record can have, with one key and a few paths.
const maxRecordBytes = 1 << 20
