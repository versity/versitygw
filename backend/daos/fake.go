// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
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

package daos

import (
	"errors"
	"path"
	"strings"
	"sync"
	"time"
)

// Fake is a container in memory, for tests. As in DFS, Move replaces what has the
// new name, and the object keeps its attributes.
type Fake struct {
	mu            sync.Mutex
	root          *node
	failMove      bool
	failMoveAt    int
	moveCount     int
	plantBefore   string
	bytesRead     int64
	bytesWritten  int64
	readCalls     int
	removedXattrs int
	statCalls     int
	xattrGets     map[string]int
	handles       int
	chunk         int64
	chunkReads    int
	writeLens     []int
	openTrace     []string
	oclassSet     []string
	chunkSizesSet []int64
}

// SetDefaultChunk sets what ChunkSize returns for every object.
func (f *Fake) SetDefaultChunk(n int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chunk = n
}

// Handles returns the number of open objects.
func (f *Fake) Handles() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.handles
}

// WriteLens returns the length of every Write call, in order, but not those for
// the records of operations.
func (f *Fake) WriteLens() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int(nil), f.writeLens...)
}

// OclassCalls returns the object class names passed to SetOclass, in order.
func (f *Fake) OclassCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.oclassSet...)
}

// ChunkSizeCalls returns the chunk sizes passed to SetChunkSize, in order.
func (f *Fake) ChunkSizeCalls() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.chunkSizesSet...)
}

type node struct {
	name  string
	dir   bool
	data  []byte
	mtime int64
	xattr map[string][]byte
	kids  map[string]*node

	record  bool // see isRecordName
	deleted bool
}

type fakeObj struct {
	n *node
}

func (fakeObj) isObject() {}

// NewFake returns an empty container root.
func NewFake() *Fake {
	return &Fake{root: &node{dir: true, kids: map[string]*node{}, mtime: now()}}
}

func now() int64 { return time.Now().Unix() }

func (f *Fake) Open(p string, flags int) (Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(p, false)
	if err != nil {
		if !errors.Is(err, errNotExist) || flags&openCreate == 0 {
			return nil, err
		}
		parent, base, err := f.parent(p, true)
		if err != nil {
			return nil, err
		}
		if _, ok := parent.kids[base]; ok {
			return nil, errExist
		}
		n = &node{name: base, mtime: now(), xattr: map[string][]byte{}, record: isRecordName(p)}
		parent.kids[base] = n
	} else if flags&openExcl != 0 && flags&openCreate != 0 {
		return nil, errExist
	}
	f.handles++
	f.openTrace = append(f.openTrace, p)
	return fakeObj{n}, nil
}

func (f *Fake) OpenRel(parent Object, name string, flags int) (Object, error) {
	p, ok := parent.(fakeObj)
	if !ok {
		return nil, errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.n.dir {
		return nil, errNotDir
	}
	return f.openNode(p.n, name, flags)
}

func (f *Fake) openNode(parent *node, name string, flags int) (Object, error) {
	n, ok := parent.kids[name]
	if !ok {
		if flags&openCreate == 0 {
			return nil, errNotExist
		}
		if !parent.dir {
			return nil, errNotDir
		}
		n = &node{name: name, mtime: now(), xattr: map[string][]byte{}}
		parent.kids[name] = n
	} else if flags&openExcl != 0 && flags&openCreate != 0 {
		return nil, errExist
	}
	f.handles++
	return fakeObj{n}, nil
}

func (f *Fake) Read(obj Object, buf []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readCalls++
	n := obj.(fakeObj).n
	if n.dir {
		return 0, errIsDir
	}
	// Removing an object takes its bytes from open handles too.
	if n.deleted || off >= int64(len(n.data)) {
		return 0, nil
	}
	nread := copy(buf, n.data[off:])
	f.bytesRead += int64(nread)
	return nread, nil
}

// BytesRead returns how many bytes were read.
func (f *Fake) BytesRead() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bytesRead
}

// ReadCalls returns the number of Read calls.
func (f *Fake) ReadCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readCalls
}

// RemovedXattrs returns the number of RemoveXattr calls.
func (f *Fake) RemovedXattrs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.removedXattrs
}

// StatCalls returns the number of StatObj calls.
func (f *Fake) StatCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statCalls
}

// XattrGets returns how many GetXattr calls were made per name.
func (f *Fake) XattrGets(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.xattrGets[name]
}

func (f *Fake) Write(obj Object, buf []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := obj.(fakeObj).n
	if n.dir {
		return 0, errIsDir
	}
	end := int(off) + len(buf)
	if end > len(n.data) {
		next := make([]byte, end)
		copy(next, n.data)
		n.data = next
	}
	copy(n.data[off:], buf)
	n.mtime = now()
	if !n.record {
		f.bytesWritten += int64(len(buf))
		f.writeLens = append(f.writeLens, len(buf))
	}
	return len(buf), nil
}

// BytesWritten returns how many bytes were written, without records.
func (f *Fake) BytesWritten() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bytesWritten
}

// ChunkSizeReads returns the number of ChunkSize calls.
func (f *Fake) ChunkSizeReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.chunkReads
}

func (f *Fake) ChunkSize(Object) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chunkReads++
	if f.chunk == 0 {
		return 1 << 20, nil
	}
	return f.chunk, nil
}

// ResetCounters forgets the handles and the paths that were opened.
func (f *Fake) ResetCounters() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handles = 0
	f.openTrace = nil
}

// OpenTrace returns the full paths opened by path-based Open, in order.
func (f *Fake) OpenTrace() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.openTrace...)
}

// PlantFile creates an empty file, with the directories above it.
func (f *Fake) PlantFile(p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	parent, base, err := f.parent(p, true)
	if err != nil {
		return err
	}
	parent.kids[base] = &node{name: base, mtime: now(), xattr: map[string][]byte{}}
	return nil
}

func (f *Fake) Mkdir(p string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	parent, base, err := f.parent(p, false)
	if err != nil {
		return err
	}
	return f.mkdirNode(parent, base)
}

func (f *Fake) MkdirRel(parent Object, name string) error {
	p, ok := parent.(fakeObj)
	if !ok {
		return errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mkdirNode(p.n, name)
}

func (f *Fake) mkdirNode(parent *node, base string) error {
	if kid, ok := parent.kids[base]; ok {
		if kid.dir {
			return errExist
		}
		return errNotDir
	}
	if !parent.dir {
		return errNotDir
	}
	parent.kids[base] = &node{name: base, dir: true, kids: map[string]*node{}, mtime: now(), xattr: map[string][]byte{}}
	return nil
}

// PlantBeforeRemove creates p as soon as its directory is about to be removed.
func (f *Fake) PlantBeforeRemove(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plantBefore = p
}

func (f *Fake) Remove(p string, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.plantBefore != "" && pathDir(clean(f.plantBefore)) == clean(p) {
		planted := f.plantBefore
		f.plantBefore = ""
		parent, base, err := f.parent(planted, true)
		if err == nil {
			if _, ok := parent.kids[base]; !ok {
				parent.kids[base] = &node{name: base, data: []byte("late"), mtime: now()}
			}
		}
	}
	if strings.HasSuffix(p, "/") {
		n, err := f.walk(p, false)
		if err != nil {
			return err
		}
		if !n.dir {
			return errNotExist
		}
	}
	parent, base, err := f.parent(p, false)
	if err != nil {
		return err
	}
	kid, ok := parent.kids[base]
	if !ok {
		return errNotExist
	}
	if kid.dir && len(kid.kids) > 0 && !force {
		return errNotEmpty
	}
	delete(parent.kids, base)
	kid.deleted = true
	return nil
}

// FailNextMove makes the next Move return an error without changing names.
func (f *Fake) FailNextMove() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failMove = true
}

// FailMoveOn fails the nth Move from now, counting from 1, without changing names.
func (f *Fake) FailMoveOn(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moveCount = 0
	f.failMoveAt = n
}

func (f *Fake) Move(src, dst string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moveCount++
	if f.failMove {
		f.failMove = false
		return errInvalid
	}
	if f.failMoveAt > 0 && f.moveCount == f.failMoveAt {
		f.failMoveAt = 0
		return errInvalid
	}
	sp, sb, err := f.parent(src, false)
	if err != nil {
		return err
	}
	n, ok := sp.kids[sb]
	if !ok {
		return errNotExist
	}
	dp, db, err := f.parent(dst, false)
	if err != nil {
		return err
	}
	if old, ok := dp.kids[db]; ok {
		old.deleted = true
	}
	delete(sp.kids, sb)
	n.name = db
	dp.kids[db] = n
	return nil
}

func (f *Fake) Stat(p string) (Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(p, "/") {
		n, err := f.walk(p, false)
		if err != nil {
			return Info{}, err
		}
		if !n.dir {
			return Info{}, errNotExist
		}
		return infoOf(n), nil
	}
	n, err := f.walk(p, false)
	if err != nil {
		return Info{}, err
	}
	return infoOf(n), nil
}

func (f *Fake) StatRel(parent Object, name string) (Info, error) {
	p, ok := parent.(fakeObj)
	if !ok {
		return Info{}, errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.n.dir {
		return Info{}, errNotDir
	}
	n, ok := p.n.kids[name]
	if !ok {
		return Info{}, errNotExist
	}
	return infoOf(n), nil
}

func (f *Fake) SetXattr(obj Object, name string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(name) > maxXattrName || len(value) > maxXattrLen {
		return errNameLong
	}
	n := obj.(fakeObj).n
	if n.xattr == nil {
		n.xattr = map[string][]byte{}
	}
	n.xattr[name] = append([]byte(nil), value...)
	return nil
}

func (f *Fake) RemoveXattr(obj Object, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removedXattrs++
	n := obj.(fakeObj).n
	if _, ok := n.xattr[name]; !ok {
		return errNotExist
	}
	delete(n.xattr, name)
	return nil
}

func (f *Fake) GetXattr(obj Object, name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.xattrGets == nil {
		f.xattrGets = map[string]int{}
	}
	f.xattrGets[name]++
	n := obj.(fakeObj).n
	v, ok := n.xattr[name]
	if !ok {
		return nil, errNotExist
	}
	return append([]byte(nil), v...), nil
}

func (f *Fake) ReadDir(p string) ([]Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(p, false)
	if err != nil {
		return nil, err
	}
	if !n.dir {
		return nil, errNotDir
	}
	return f.kidsOf(n), nil
}

func (f *Fake) ReadDirObj(obj Object) ([]Info, error) {
	p, ok := obj.(fakeObj)
	if !ok {
		return nil, errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !p.n.dir {
		return nil, errNotDir
	}
	return f.kidsOf(p.n), nil
}

func (f *Fake) kidsOf(n *node) []Info {
	out := make([]Info, 0, len(n.kids))
	for name, kid := range n.kids {
		out = append(out, Info{Name: name, IsDir: kid.dir})
	}
	return out
}

func (f *Fake) Release(Object) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handles > 0 {
		f.handles--
	}
	return nil
}

// Kind returns what kind of node is at p, without a size.
func (f *Fake) Kind(p string) (Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(p, false)
	if err != nil {
		return Info{}, err
	}
	return Info{Name: n.name, IsDir: n.dir, ID: n}, nil
}

func (f *Fake) ID(obj Object) any { return obj.(fakeObj).n }

func (f *Fake) StatObj(obj Object) (Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statCalls++
	info := infoOf(obj.(fakeObj).n)
	info.ID = obj.(fakeObj).n
	return info, nil
}

func (f *Fake) SetOclass(obj Object, oclass string) error {
	if _, ok := obj.(fakeObj); !ok {
		return errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.oclassSet = append(f.oclassSet, oclass)
	return nil
}

func (f *Fake) SetChunkSize(obj Object, n int64) error {
	if _, ok := obj.(fakeObj); !ok {
		return errInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chunkSizesSet = append(f.chunkSizesSet, n)
	return nil
}

// SetXattrRaw sets an extended attribute of the file p.
func (f *Fake) SetXattrRaw(p, name string, val []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(p, false)
	if err != nil {
		return err
	}
	if n.dir {
		return errIsDir
	}
	if n.xattr == nil {
		n.xattr = map[string][]byte{}
	}
	n.xattr[name] = val
	return nil
}

// RemoveXattrRaw removes an extended attribute of p, if it is there.
func (f *Fake) RemoveXattrRaw(p, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(p, false)
	if err != nil {
		return err
	}
	delete(n.xattr, name)
	return nil
}

// Truncate cuts the file p to n bytes.
func (f *Fake) Truncate(p string, n int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	node, err := f.walk(p, false)
	if err != nil {
		return err
	}
	if node.dir {
		return errIsDir
	}
	if n < 0 || n > int64(len(node.data)) {
		n = int64(len(node.data))
	}
	node.data = node.data[:n]
	return nil
}

func (f *Fake) Close() error { return nil }

func (f *Fake) walk(p string, mkdir bool) (*node, error) {
	cur := f.root
	p = clean(p)
	if p == "" || p == "." {
		return cur, nil
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" {
			continue
		}
		if !cur.dir {
			return nil, errNotDir
		}
		if len(part) > maxComponent {
			return nil, componentTooLong{size: int64(len(part)), max: int64(maxComponent)}
		}
		next, ok := cur.kids[part]
		if !ok {
			if !mkdir {
				return nil, errNotExist
			}
			next = &node{name: part, dir: true, kids: map[string]*node{}, mtime: now(), xattr: map[string][]byte{}}
			cur.kids[part] = next
		}
		cur = next
	}
	return cur, nil
}

func (f *Fake) parent(p string, mkdir bool) (*node, string, error) {
	p = clean(p)
	if p == "" || p == "." {
		return nil, "", errNotDir
	}
	dir, base := path.Split(p)
	parent, err := f.walk(dir, mkdir)
	if err != nil {
		return nil, "", err
	}
	if !parent.dir {
		return nil, "", errNotDir
	}
	if len(base) > maxComponent {
		return nil, "", componentTooLong{size: int64(len(base)), max: int64(maxComponent)}
	}
	return parent, base, nil
}

func infoOf(n *node) Info {
	return Info{Name: n.name, Size: int64(len(n.data)), IsDir: n.dir, Mtime: n.mtime}
}

func clean(p string) string {
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}

// isRecordName reports whether p is the record of an operation.
func isRecordName(p string) bool {
	base := path.Base(p)
	return strings.HasPrefix(base, "op-") && strings.Contains("/"+p+"/", "/.sgwtmp/")
}
