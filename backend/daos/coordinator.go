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
// Locks are taken in this order: upload, bucket, name. coord.mu is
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

// generation is one version of an object: the one that has the name, or an older
// one that still has readers.
type genState int

const (
	// genLive: the object at dst is this generation. Never reclaimed.
	genLive genState = iota
	// genRetiredCommitted: replaced or deleted; reclaim when refc
	// drains.
	genRetiredCommitted
	// genRetiredPending: a publication is in flight; never reclaimed
	// until it commits (back to live replacement) or rolls back.
	genRetiredPending
	// genRecovery: a move failed, and may have left both names.
	genRecovery
)

// keyRec has the versions of the object of one key.
type keyRec struct {
	keyStr  string
	live    *generation
	retired map[string]*generation // by retire path
}

// generation is one version of an object: the one that has the name, or an older
// one that still has readers.
type generation struct {
	id      string // operation UUID that created this generation
	retired string // retire path; empty while live
	state   genState
	refc    int
	// reclaimNow marks a committed retiree with no reader that the
	// publisher must remove right after commit.
	reclaimNow bool
	owner      *keyRec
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
	mu       sync.Mutex // guards all below
	keys     map[string]*keyRec
	recovery map[string]*recoveryRec // operations that did not finish, by id
	hold     map[string]bool         // buckets with other leftovers, and the names of those
}

func newCoord() *coord {
	return &coord{
		keys:     map[string]*keyRec{},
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
	gen  *generation
	once sync.Once
}

// acquire counts a reader of the object that the key has now. The caller holds
// the lock of the name.
func (c *coord) acquire(bucket, key string) *readerLease {
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	rec := c.keys[ck]
	if rec == nil {
		rec = &keyRec{keyStr: ck, retired: map[string]*generation{}}
		c.keys[ck] = rec
	}
	if rec.live == nil {
		rec.live = &generation{id: "", owner: rec}
	}
	gen := rec.live
	gen.refc++
	c.mu.Unlock()
	return &readerLease{c: c, gen: gen}
}

// release drops one lease. Idempotent. The last one removes the object if it was
// replaced or deleted meanwhile.
func (l *readerLease) release(fs FS) {
	if l == nil {
		return
	}
	l.once.Do(func() {
		c := l.c
		g := l.gen
		c.mu.Lock()
		if g.refc > 0 {
			g.refc--
		}
		reclaim := g.state == genRetiredCommitted && g.refc == 0
		if reclaim {
			g.state = genLive // terminal marker; record pruned below
		}
		rec := g.owner
		if reclaim && rec != nil {
			delete(rec.retired, g.retired)
			if len(rec.retired) == 0 && rec.live == nil {
				delete(c.keys, rec.keyStr)
			}
		}
		c.mu.Unlock()
		if reclaim && fs != nil && g.retired != "" {
			_ = fs.Remove(g.retired, false)
		}
	})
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

// trackRetire notes that the object of a key was moved aside by an operation that
// is not complete yet.
func (c *coord) trackRetire(bucket, key, retirePath, opID string) {
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.keys[ck]
	if rec == nil {
		rec = &keyRec{keyStr: ck, retired: map[string]*generation{}}
		c.keys[ck] = rec
	}
	g := rec.live
	if g == nil {
		g = &generation{owner: rec}
	}
	g.id = opID
	g.retired = retirePath
	g.state = genRetiredPending
	rec.retired[retirePath] = g
	rec.live = nil
}

// commitRetire notes that the operation is complete. The old object goes with its
// last reader.
func (c *coord) commitRetire(bucket, key, retirePath, opID string) {
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.keys[ck]
	if rec == nil {
		rec = &keyRec{keyStr: ck, retired: map[string]*generation{}}
		c.keys[ck] = rec
	}
	rec.live = &generation{id: opID, owner: rec}
	if retirePath != "" {
		if g, ok := rec.retired[retirePath]; ok {
			if g.refc > 0 {
				g.state = genRetiredCommitted
			} else {
				// No reader ever opened it: reclaim is the
				// caller's job right after commit.
				g.state = genRetiredCommitted
				g.reclaimNow = true
			}
		}
	}
}

// commitRetireRollback notes that the operation failed, and that the old object
// has its name back.
func (c *coord) commitRetireRollback(bucket, key, retirePath string) {
	if retirePath == "" {
		return
	}
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if rec := c.keys[ck]; rec != nil {
		if g, ok := rec.retired[retirePath]; ok {
			delete(rec.retired, retirePath)
			if rec.live == nil {
				g.id = ""
				g.retired = ""
				g.state = genLive
				g.reclaimNow = false
				rec.live = g
			}
		}
		if rec.live == nil && len(rec.retired) == 0 {
			delete(c.keys, ck)
		}
	}
}

// retireePinned reports whether a retire path still has readers.
func (c *coord) retireePinned(bucket, retirePath string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rec := range c.keys {
		if g, ok := rec.retired[retirePath]; ok && g.refc > 0 {
			return true
		}
	}
	return false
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

// recordProtected reports whether the records in the bucket are still needed.
func (c *coord) recordProtected(bucket string) bool {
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
	for _, rec := range c.keys {
		for _, g := range rec.retired {
			if g.state == genRetiredPending || g.state == genRecovery {
				return true
			}
		}
	}
	return false
}

// idleRetire returns the retire path of a committed retiree that has
// no reader and clears its bookkeeping; empty when the newest retiree
// still has readers or is pending.
func (c *coord) idleRetire(bucket, key string) string {
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	rec := c.keys[ck]
	if rec == nil {
		return ""
	}
	for p, g := range rec.retired {
		if g.reclaimNow {
			delete(rec.retired, p)
			if rec.live == nil && len(rec.retired) == 0 {
				delete(c.keys, ck)
			}
			return p
		}
	}
	return ""
}

// held reports whether the key or its bucket is blocked.
func (c *coord) held(bucket, key string) bool {
	ck := canonicalKey(bucket, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hold[bucket] {
		return true
	}
	if _, ok := c.recovery[ck]; ok {
		return true
	}
	// There are few of them.
	for _, r := range c.recovery {
		if r.bucket == bucket && (r.key == ck || r.kind == "upload-session" && r.key == ck) {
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

// sweepIdle prunes records with no leases, no active work, and no
// recovery entries. The live record stays while the object exists.
func (c *coord) sweepIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, rec := range c.keys {
		for p, g := range rec.retired {
			if g.state == genRetiredCommitted && g.refc == 0 && g.retired == "" {
				delete(rec.retired, p)
			}
		}
		if rec.live == nil && len(rec.retired) == 0 {
			delete(c.keys, k)
		}
	}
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
