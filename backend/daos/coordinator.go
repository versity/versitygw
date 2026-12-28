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
	"hash/maphash"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// DFS has no rename that checks a condition, and libdfs removes the data of a
// file with its name, even while the file is open. So the backend has its own
// locks, and it moves a file that is replaced or deleted aside until the last
// reader is done. This works within one gateway process.
//
// Locks are taken in this order: upload, bucket, name, directory. coord.mu is
// never held while waiting for another lock or for DFS.

// namespace keeps two requests from changing the same name at once. A lock is
// held while the conditions of a request are checked and names change, and
// while a reader looks up its object. The data is written before.
//
// Locks go by name. A destination holds its own name alone, which is the
// last component of its key, and shares the names of the directories
// above it. So two destinations exclude each other if they are the same,
// or if one is a directory of the other. A key that leads through a
// directory link ends in the same name as the key without the link, in
// whatever bucket, and takes the same lock.
type namespace struct {
	stripes [1024]sync.RWMutex
}

func (n *namespace) stripe(name string) int {
	h := fnv.New32a()
	h.Write([]byte(name))
	return int(h.Sum32() % uint32(len(n.stripes)))
}

// lock takes the locks of a destination, in the order of the stripes. With
// all it shares every name, and no other destination changes meanwhile.
func (n *namespace) lock(key string, all bool) (unlock func()) {
	names := strings.Split(clean(key), "/")
	own := n.stripe(names[len(names)-1])
	var order []int
	if all {
		for i := range n.stripes {
			order = append(order, i)
		}
	} else {
		for _, name := range names {
			order = append(order, n.stripe(name))
		}
		slices.Sort(order)
		order = slices.Compact(order)
	}
	for _, i := range order {
		if i == own {
			n.stripes[i].Lock()
		} else {
			n.stripes[i].RLock()
		}
	}
	return func() {
		for _, i := range order {
			if i == own {
				n.stripes[i].Unlock()
			} else {
				n.stripes[i].RUnlock()
			}
		}
	}
}

// share lets a lookup of the key wait for a change of the destination.
func (n *namespace) share(key string) (unlock func()) {
	s := &n.stripes[n.stripe(path.Base(clean(key)))]
	s.RLock()
	return s.RUnlock
}

// shareAll waits for every destination that is changing.
func (n *namespace) shareAll() (unlock func()) {
	for i := range n.stripes {
		n.stripes[i].RLock()
	}
	return func() {
		for i := range n.stripes {
			n.stripes[i].RUnlock()
		}
	}
}

// uploadLocks has the locks of multipart uploads. Requests for parts share the
// lock of their upload. Completing an upload renames its directory and aborting
// removes it, so they hold the lock alone.
type uploadLocks struct {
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

// retiree is what an operation leaves to be removed: the file that it moved
// aside and its record. Either can be missing.
type retiree struct {
	path, record string
	id           any // of the file, nil if unknown
}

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

// coord has the locks of the gateway, and what it knows about open objects and
// operations that did not finish.
type coord struct {
	ns       namespace
	uploads  uploadLocks
	parts    namespace // see partLock
	buckets  [64]sync.RWMutex
	dirs     [64]sync.RWMutex // see dirLock
	seed     maphash.Seed
	mu       sync.Mutex          // guards all below
	readers  map[any]*openObject // by Info.ID
	freed    map[freedName]bool
	watches  map[*watch]bool
	recovery map[string]*opRecord // operations that did not finish, by id
	hold     map[string]bool      // buckets with other leftovers, and the names of those
	holdAll  bool                 // the startup scan could not list everything
}

func newCoord() *coord {
	return &coord{
		seed:     maphash.MakeSeed(),
		readers:  map[any]*openObject{},
		freed:    map[freedName]bool{},
		watches:  map[*watch]bool{},
		recovery: map[string]*opRecord{},
		hold:     map[string]bool{},
	}
}

// bucketLock picks the lock of a bucket. An operation that moves an
// object aside holds it shared until it has committed or put the
// object back, and one that makes a directory until it is made.
// DeleteBucket holds it exclusively, so that it does not take the bucket
// for empty in between.
func (c *coord) bucketLock(bucket string) *sync.RWMutex {
	h := fnv.New32a()
	h.Write([]byte(bucket))
	return &c.buckets[h.Sum32()%uint32(len(c.buckets))]
}

// dirLock picks the lock of a directory by its Info.ID. free holds it shared
// while an object in the directory changes, and a DELETE of the directory holds
// it alone. Otherwise the DELETE could find the directory empty while its only
// object is replaced. The lock of its name does not help if the object is
// reached through a link to the directory.
func (c *coord) dirLock(id any) *sync.RWMutex {
	return &c.dirs[maphash.Comparable(c.seed, id)%uint64(len(c.dirs))]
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
// file. A request that found the object before it was moved has its lease,
// because it held the name until then.
func (c *coord) retire(id any, r retiree) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.readers[id]
	if o == nil {
		return false
	}
	o.retired = append(o.retired, r)
	return true
}

func (c *coord) hasReaders(id any) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readers[id] != nil
}

// freedName is a name that is given to an object, or taken from one. For a
// moment it leads nowhere, or to an object that does not have its attributes
// yet. The directory is identified by its Info.ID, as links give it several
// paths.
type freedName struct {
	dir  any
	name string
}

// free announces a change of a name. It is over when done is called, before the
// name is unlocked.
func (c *coord) free(dir any, name string) (done func()) {
	lock := c.dirLock(dir)
	lock.RLock()
	f := freedName{dir, name}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.freed[f] = true
	for w := range c.watches {
		if w.dir == dir {
			w.names[name] = true
		}
	}
	return func() {
		defer lock.RUnlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.freed, f)
	}
}

// watch collects the names in a directory that are free at any time until it
// is stopped. A listing that ran meanwhile can have missed them, or have read
// them half before and half after an overwrite. It looks for the ones that it
// missed, and reads the others again, with the lock of the name.
type watch struct {
	c     *coord
	dir   any
	names map[string]bool
}

func (c *coord) watch(dir any) *watch {
	w := &watch{c: c, dir: dir, names: map[string]bool{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.watches[w] = true
	for f := range c.freed {
		if f.dir == dir {
			w.names[f.name] = true
		}
	}
	return w
}

func (w *watch) saw(name string) bool {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return w.names[name]
}

func (w *watch) stop() (names map[string]bool) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	delete(w.c.watches, w)
	return w.names
}

// holdKey keeps the bucket of an operation that could not be undone from being
// deleted, as it still has files of the operation.
func (c *coord) holdKey(bucket, key, opID, kind string, artifacts []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := opID
	if id == "" {
		id = uuid.NewString()
	}
	c.recovery[id] = &opRecord{ID: id, Kind: kind, Bucket: bucket, Key: key, Artifacts: artifacts}
	return fmt.Errorf("daos: operation %s on %s/%s failed half way and could not be undone", id, bucket, key)
}

// holdUpload does the same for an upload, which then takes no more parts and
// is neither completed nor aborted.
func (c *coord) holdUpload(bucket, key, uploadID string, artifacts []string) error {
	return c.holdKey(bucket, key, uploadID, recKindUploadSession, artifacts)
}

// bucketHeld reports whether the bucket has files of an operation that did not
// finish. The names of its temporary files tell it if it was renamed since.
func (c *coord) bucketHeld(bucket string, names ...string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.holdAll || c.hold[bucket] || slices.ContainsFunc(names, func(n string) bool { return c.hold[n] }) {
		return true
	}
	for _, r := range c.recovery {
		if r.Bucket == bucket || slices.ContainsFunc(r.Artifacts, func(p string) bool { return slices.Contains(names, path.Base(p)) }) {
			return true
		}
	}
	return false
}

// uploadHeld reports whether an upload was left half way.
func (c *coord) uploadHeld(uploadID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recovery[uploadID] != nil
}

// findLeftovers looks for what an earlier gateway left in the temporary
// directories, before this one serves requests. It restores nothing. A record
// of an operation, a moved or staged file, or a record that cannot be read
// keeps its bucket from being deleted. If a directory cannot be listed, any
// bucket with temporary files is kept. The record of an open upload does not
// count, as uploads outlive the gateway.
func (c *coord) findLeftovers(fs FS) {
	buckets, err := fs.ReadDir(".")
	if err != nil {
		c.holdAll = true
		return
	}
	var holds []string
	for _, b := range buckets {
		if !b.IsDir {
			continue
		}
		tmp := objectPath(b.Name, tmpDirName)
		ents, err := fs.ReadDir(tmp)
		if errors.Is(err, errNotExist) {
			continue
		}
		if err != nil {
			c.holdAll = true
			continue
		}
		for _, ent := range ents {
			switch {
			case strings.HasPrefix(ent.Name, "op-"):
				if r, ok := parseRecord(fs, path.Join(tmp, ent.Name)); ok && r.Bucket == b.Name {
					if r.Kind == recKindUploadSession {
						continue
					}
					c.mu.Lock()
					c.recovery[r.ID] = r
					c.mu.Unlock()
					continue
				}
				holds = append(holds, b.Name)
			case strings.HasPrefix(ent.Name, "retire-"), strings.HasPrefix(ent.Name, "put-"):
				holds = append(holds, b.Name, ent.Name)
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
func parseRecord(fs FS, p string) (*opRecord, bool) {
	obj, info, err := lookupStat(fs, p, openRead)
	if err != nil {
		return nil, false
	}
	defer fs.Release(obj)
	if info.Size > maxRecordBytes {
		return nil, false
	}
	raw := make([]byte, info.Size)
	if _, err := readFull(fs, obj, raw, 0); err != nil {
		return nil, false
	}
	var r opRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, false
	}
	if r.Bucket == "" || r.Kind == "" || r.ID == "" {
		return nil, false
	}
	return &r, true
}

// newOpID returns the id of a new operation.
func newOpID() string {
	return uuid.NewString()
}

// maxRecordBytes is more than a record can have, with one key and a few paths.
const maxRecordBytes = 1 << 20
