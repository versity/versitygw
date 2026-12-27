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

//go:build linux && cgo && daos

package daos

/*
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <daos_api.h>
#include <daos_fs.h>

int versitygw_anchor_eof(daos_anchor_t *anchor) {
	return daos_anchor_is_eof(anchor);
}

int64_t versitygw_mtime(const struct stat *st) { return (int64_t)st->st_mtime; }
int64_t versitygw_size(const struct stat *st) { return (int64_t)st->st_size; }
int versitygw_isdir(const struct stat *st) { return S_ISDIR(st->st_mode); }
int versitygw_islnk(const struct stat *st) { return S_ISLNK(st->st_mode); }

int versitygw_dfs_read(dfs_t *dfs, dfs_obj_t *obj, void *buf, size_t len,
		       uint64_t off, uint64_t *nread) {
	d_iov_t iov;
	d_sg_list_t sgl;
	daos_size_t got = 0;

	iov.iov_buf = buf;
	iov.iov_buf_len = len;
	iov.iov_len = len;
	sgl.sg_nr = 1;
	sgl.sg_nr_out = 0;
	sgl.sg_iovs = &iov;
	int rc = dfs_read(dfs, obj, &sgl, (daos_off_t)off, &got, NULL);
	if (nread != NULL)
		*nread = (uint64_t)got;
	return rc;
}

int versitygw_dfs_write(dfs_t *dfs, dfs_obj_t *obj, const void *buf, size_t len,
			uint64_t off) {
	d_iov_t iov;
	d_sg_list_t sgl;

	iov.iov_buf = (void *)buf;
	iov.iov_buf_len = len;
	iov.iov_len = len;
	sgl.sg_nr = 1;
	sgl.sg_nr_out = 0;
	sgl.sg_iovs = &iov;
	return dfs_write(dfs, obj, &sgl, (daos_off_t)off, NULL);
}

int versitygw_remove(dfs_t *dfs, dfs_obj_t *parent, const char *name, int force) {
	daos_obj_id_t oid;
	return dfs_remove(dfs, parent, name, force ? true : false, &oid);
}

int versitygw_move(dfs_t *dfs, dfs_obj_t *src_parent, const char *src,
		   dfs_obj_t *dst_parent, const char *dst) {
	daos_obj_id_t oid;
	return dfs_move(dfs, src_parent, src, dst_parent, dst, &oid);
}

int versitygw_set_oclass(dfs_t *dfs, dfs_obj_t *obj, const char *name) {
	daos_oclass_id_t cid = (daos_oclass_id_t)daos_oclass_name2id(name);
	if (cid == OC_UNKNOWN)
		return EINVAL;
	return dfs_obj_set_oclass(dfs, obj, 0, cid);
}
*/
import "C"
import (
	"errors"
	"fmt"
	"path"
	"runtime"
	"strings"
	"unsafe"
)

type dfsFS struct {
	dfs  *C.dfs_t
	ref  initRef
	gate callGate
	mem  chan []byte // transfer buffers for the next calls, see takeMem
}

type dfsObj struct {
	fs  *dfsFS
	obj *C.dfs_obj_t
}

func (dfsObj) isObject() {}

func openContainer(pool, sys, cont string) (*dfsFS, error) {
	ref, err := acquireInit(func() error { return dfsErrno(C.dfs_init()) })
	if err != nil {
		return nil, err
	}
	cpool := C.CString(pool)
	defer C.free(unsafe.Pointer(cpool))
	ccont := C.CString(cont)
	defer C.free(unsafe.Pointer(ccont))
	var csys *C.char
	if sys != "" {
		csys = C.CString(sys)
		defer C.free(unsafe.Pointer(csys))
	}
	var dfs *C.dfs_t
	rc := C.dfs_connect(cpool, csys, ccont, C.O_RDWR, nil, &dfs)
	if err := dfsErrno(rc); err != nil {
		rel := ref.release(nil, func() error { return dfsErrno(C.dfs_fini()) })
		return nil, errors.Join(err, rel)
	}
	slots := newCallSlots(runtime.GOMAXPROCS(0))
	mem := make(chan []byte, cap(slots))
	return &dfsFS{dfs: dfs, ref: ref, gate: callGate{slots: slots}, mem: mem}, nil
}

func (f *dfsFS) Close() error {
	if f == nil {
		return nil
	}
	f.gate.Lock()
	defer f.gate.Unlock()
	for len(f.mem) > 0 {
		freeMem(<-f.mem)
	}
	f.mem = nil
	dfs := f.dfs
	f.dfs = nil
	return f.ref.release(func() error {
		if dfs == nil {
			return nil
		}
		return dfsErrno(C.dfs_disconnect(dfs))
	}, func() error {
		return dfsErrno(C.dfs_fini())
	})
}

func (f *dfsFS) Open(p string, flags int) (Object, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.openLocked(p, flags)
}

// openLocked is Open without taking the read lock. Callers must
// already hold it.
func (f *dfsFS) openLocked(p string, flags int) (Object, error) {
	if flags&openCreate != 0 {
		return f.openCreate(p, flags)
	}
	cpath := C.CString(absPath(p))
	defer C.free(unsafe.Pointer(cpath))
	var obj *C.dfs_obj_t
	rc := C.dfs_lookup(f.dfs, cpath, openMode(flags), &obj, nil, nil)
	if err := pathErr(p, dfsErrno(rc)); err != nil {
		return nil, err
	}
	return &dfsObj{fs: f, obj: obj}, nil
}

// OpenStat opens p and returns the stat that the lookup has read anyway.
func (f *dfsFS) OpenStat(p string, flags int) (Object, Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	if flags&openCreate != 0 {
		obj, err := f.openCreate(p, flags)
		if err != nil {
			return nil, Info{}, err
		}
		info, serr := f.statObjLocked(obj)
		if serr != nil {
			f.releaseLocked(obj)
			return nil, Info{}, serr
		}
		return obj, info, nil
	}
	var obj *C.dfs_obj_t
	var st C.struct_stat
	var rc C.int
	if flags&openNoFollow != 0 {
		// dfs_lookup would also stop at a link that a link further up in
		// the path leads to.
		parent, name, release, err := f.parent(p, C.O_RDONLY)
		if err != nil {
			return nil, Info{}, err
		}
		defer release()
		cname := C.CString(name)
		defer C.free(unsafe.Pointer(cname))
		rc = C.dfs_lookup_rel(f.dfs, parent, cname, openMode(flags), &obj, nil, &st)
	} else {
		cpath := C.CString(absPath(p))
		defer C.free(unsafe.Pointer(cpath))
		rc = C.dfs_lookup(f.dfs, cpath, openMode(flags), &obj, nil, &st)
	}
	if err := pathErr(p, dfsErrno(rc)); err != nil {
		return nil, Info{}, err
	}
	info := statFromC(&st)
	info.ID = handleID(obj)
	return &dfsObj{fs: f, obj: obj}, info, nil
}

// OpenRelStat is OpenStat for a name in an open directory.
func (f *dfsFS) OpenRelStat(parent Object, name string, flags int) (Object, Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	p := parent.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var obj *C.dfs_obj_t
	var st C.struct_stat
	rc := C.dfs_lookup_rel(f.dfs, p.obj, cname, openMode(flags), &obj, nil, &st)
	if err := pathErr(name, dfsErrno(rc)); err != nil {
		return nil, Info{}, err
	}
	info := statFromC(&st)
	info.ID = handleID(obj)
	return &dfsObj{fs: f, obj: obj}, info, nil
}

// handleID reads the object id out of an open handle, without a server round
// trip. It fails only for a nil handle.
func handleID(obj *C.dfs_obj_t) any {
	var oid C.daos_obj_id_t
	C.dfs_obj2id(obj, &oid)
	return [2]uint64{uint64(oid.hi), uint64(oid.lo)}
}

// statFromC converts the C stat the lookup calls fill into an Info.
func statFromC(st *C.struct_stat) Info {
	return Info{
		Size:   int64(st.st_size),
		IsDir:  C.versitygw_isdir(st) != 0,
		IsLink: C.versitygw_islnk(st) != 0,
		Mtime:  int64(st.st_mtim.tv_sec),
	}
}

func (f *dfsFS) OpenRel(parent Object, name string, flags int) (Object, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	obj, _, err := f.openRelDirLocked(parent, name, flags)
	return obj, err
}

// OpenRelDir opens name in parent and reports whether it is a directory.
func (f *dfsFS) OpenRelDir(parent Object, name string, flags int) (Object, bool, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.openRelDirLocked(parent, name, flags)
}

// openRelDirLocked is OpenRelDir without taking the read lock.
func (f *dfsFS) openRelDirLocked(parent Object, name string, flags int) (Object, bool, error) {
	p := parent.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var obj *C.dfs_obj_t
	var mode C.mode_t
	rc := C.dfs_lookup_rel(f.dfs, p.obj, cname, openMode(flags), &obj, &mode, nil)
	if err := pathErr(name, dfsErrno(rc)); err != nil {
		return nil, false, err
	}
	return &dfsObj{fs: f, obj: obj}, mode&C.S_IFMT == C.S_IFDIR, nil
}

func (f *dfsFS) ChunkSize(obj Object) (int64, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	if f.dfs == nil { // closed
		return 0, errInvalid
	}
	o := obj.(*dfsObj)
	var sz C.daos_size_t
	if err := dfsErrno(C.dfs_get_chunk_size(o.obj, &sz)); err != nil {
		return 0, err
	}
	return int64(sz), nil
}

// openCreate creates and opens the object at p. Callers must
// already hold the read lock.
func (f *dfsFS) openCreate(p string, flags int) (Object, error) {
	parent, name, release, err := f.parent(p, C.O_RDWR)
	if err != nil {
		return nil, err
	}
	defer release()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var obj *C.dfs_obj_t
	rc := C.dfs_open(f.dfs, parent, cname, C.S_IFREG|0644, openMode(flags), 0, 0, nil, &obj)
	if err := pathErr(p, dfsErrno(rc)); err != nil {
		return nil, err
	}
	return &dfsObj{fs: f, obj: obj}, nil
}

func (f *dfsFS) Read(obj Object, buf []byte, off int64) (int, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	o := obj.(*dfsObj)
	if len(buf) == 0 {
		return 0, nil
	}
	mem := f.takeMem(len(buf))
	defer f.putMem(mem)
	var n C.uint64_t
	rc := C.versitygw_dfs_read(o.fs.dfs, o.obj, unsafe.Pointer(&mem[0]), C.size_t(len(buf)), C.uint64_t(off), &n)
	if err := dfsErrno(rc); err != nil {
		return 0, err
	}
	return copy(buf, mem[:n]), nil
}

func (f *dfsFS) Write(obj Object, buf []byte, off int64) (int, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	o := obj.(*dfsObj)
	if len(buf) == 0 {
		return 0, nil
	}
	mem := f.takeMem(len(buf))
	defer f.putMem(mem)
	copy(mem, buf)
	rc := C.versitygw_dfs_write(o.fs.dfs, o.obj, unsafe.Pointer(&mem[0]), C.size_t(len(buf)), C.uint64_t(off))
	if err := dfsErrno(rc); err != nil {
		return 0, err
	}
	return len(buf), nil
}

// takeMem returns a buffer of at least n bytes for one transfer.
//
// It comes from malloc because the network library below libdfs can keep a
// buffer registered and use the registration again for the same address.
// It learns from hooks in libc when the pages behind the address go away.
// The Go runtime returns idle memory to the kernel without libc, so a
// later transfer with a Go buffer could use pages that are not its own any
// more, and read or write zeros.
func (f *dfsFS) takeMem(n int) []byte {
	size := minTransferBuf
	for size < n {
		size *= 2
	}
	select {
	case mem := <-f.mem:
		if len(mem) >= size {
			return mem
		}
		freeMem(mem)
	default:
	}
	return unsafe.Slice((*byte)(C.malloc(C.size_t(size))), size)
}

// putMem keeps the buffer for another transfer.
func (f *dfsFS) putMem(mem []byte) {
	if len(mem) <= maxTransferBuf {
		select {
		case f.mem <- mem:
			return
		default:
		}
	}
	freeMem(mem)
}

func freeMem(mem []byte) { C.free(unsafe.Pointer(&mem[0])) }

func (f *dfsFS) Mkdir(p string) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	parent, name, release, err := f.parent(p, C.O_RDWR)
	if err != nil {
		return err
	}
	defer release()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	return pathErr(p, dfsErrno(C.dfs_mkdir(f.dfs, parent, cname, 0755, 0)))
}

func (f *dfsFS) MkdirRel(parent Object, name string) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	p := parent.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	return pathErr(name, dfsErrno(C.dfs_mkdir(f.dfs, p.obj, cname, 0755, 0)))
}

func (f *dfsFS) Remove(p string, force bool) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	parent, name, release, err := f.parent(p, C.O_RDWR)
	if err != nil {
		return err
	}
	defer release()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	forceInt := C.int(0)
	if force {
		forceInt = 1
	}
	return pathErr(p, dfsErrno(C.versitygw_remove(f.dfs, parent, cname, forceInt)))
}

func (f *dfsFS) Move(src, dst string) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	sp, sn, srel, err := f.parent(src, C.O_RDWR)
	if err != nil {
		return err
	}
	defer srel()
	dp, dn, drel, err := f.parent(dst, C.O_RDWR)
	if err != nil {
		return err
	}
	defer drel()
	csn := C.CString(sn)
	defer C.free(unsafe.Pointer(csn))
	cdn := C.CString(dn)
	defer C.free(unsafe.Pointer(cdn))
	err = dfsErrno(C.versitygw_move(f.dfs, sp, csn, dp, cdn))
	if errors.Is(err, errInvalid) {
		if mapped := pathErr(dst, pathErr(src, err)); !errors.Is(mapped, errInvalid) {
			return mapped
		}
		return f.fileOverDir(src, dst)
	}
	return pathErr(dst, pathErr(src, err))
}

// fileOverDir reports whether a move would put a file over a
// directory. Callers must already hold the read lock.
func (f *dfsFS) fileOverDir(src, dst string) error {
	dstInfo, err := f.statLocked(dst)
	if err != nil || !dstInfo.IsDir {
		return errInvalid
	}
	srcInfo, err := f.statLocked(src)
	if err == nil && srcInfo.IsDir {
		return errInvalid
	}
	return errFileOverDir
}

func (f *dfsFS) Stat(p string) (Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.statLocked(p)
}

// statLocked is Stat without taking the read lock. Callers must
// already hold it.
func (f *dfsFS) statLocked(p string) (Info, error) {
	parent, name, release, err := f.parent(p, C.O_RDONLY)
	if err != nil {
		return Info{}, err
	}
	defer release()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var st C.struct_stat
	if err := pathErr(p, dfsErrno(C.dfs_stat(f.dfs, parent, cname, &st))); err != nil {
		return Info{}, err
	}
	info := Info{
		Name:   name,
		Size:   int64(C.versitygw_size(&st)),
		IsDir:  C.versitygw_isdir(&st) != 0,
		IsLink: C.versitygw_islnk(&st) != 0,
		Mtime:  int64(C.versitygw_mtime(&st)),
	}
	if strings.HasSuffix(p, "/") && !info.IsDir {
		return Info{}, errNotExist
	}
	return info, nil
}

// Kind looks p up without its size and times. It does not follow a link.
func (f *dfsFS) Kind(p string) (Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	parent, name, release, err := f.parent(p, C.O_RDONLY)
	if err != nil {
		return Info{}, err
	}
	defer release()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var obj *C.dfs_obj_t
	var mode C.mode_t
	rc := C.dfs_lookup_rel(f.dfs, parent, cname, C.O_RDONLY|C.O_NOFOLLOW, &obj, &mode, nil)
	if rc == C.EIO || rc == C.E2BIG {
		// libdfs reads the length of a link, and then the target. They do
		// not fit if somebody replaces the link in between.
		rc = C.dfs_lookup_rel(f.dfs, parent, cname, C.O_RDONLY|C.O_NOFOLLOW, &obj, &mode, nil)
	}
	if err := pathErr(p, dfsErrno(rc)); err != nil {
		return Info{}, err
	}
	defer C.dfs_release(obj)
	return Info{
		Name:   name,
		IsDir:  mode&C.S_IFMT == C.S_IFDIR,
		IsLink: mode&C.S_IFMT == C.S_IFLNK,
		ID:     handleID(obj),
	}, nil
}

func (f *dfsFS) StatRel(parent Object, name string) (Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	p := parent.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var st C.struct_stat
	if err := pathErr(name, dfsErrno(C.dfs_stat(f.dfs, p.obj, cname, &st))); err != nil {
		return Info{}, err
	}
	return Info{
		Name:  name,
		Size:  int64(C.versitygw_size(&st)),
		IsDir: C.versitygw_isdir(&st) != 0,
		Mtime: int64(C.versitygw_mtime(&st)),
	}, nil
}

func (f *dfsFS) SetXattr(obj Object, name string, value []byte) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	if len(name) > maxXattrName || len(value) > maxXattrLen {
		return errNameLong
	}
	o := obj.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	ptr := C.CBytes(value) // see takeMem
	defer C.free(ptr)
	return dfsErrno(C.dfs_setxattr(o.fs.dfs, o.obj, cname, ptr, C.daos_size_t(len(value)), 0))
}

func (f *dfsFS) RemoveXattr(obj Object, name string) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	if len(name) > maxXattrName {
		return errNameLong
	}
	o := obj.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	return dfsErrno(C.dfs_removexattr(o.fs.dfs, o.obj, cname))
}

func (f *dfsFS) GetXattr(obj Object, name string) ([]byte, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	o := obj.(*dfsObj)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	// Most values are small. The largest one has maxXattrLen bytes.
	var scratch [256]byte
	n := C.daos_size_t(len(scratch))
	rc := C.dfs_getxattr(o.fs.dfs, o.obj, cname, unsafe.Pointer(&scratch[0]), &n)
	if dfsErrno(rc) == errRange {
		buf := C.malloc(C.size_t(maxXattrLen))
		if buf == nil {
			return nil, fmt.Errorf("dfs: out of memory")
		}
		defer C.free(buf)
		n = C.daos_size_t(maxXattrLen)
		if err := dfsErrno(C.dfs_getxattr(o.fs.dfs, o.obj, cname, buf, &n)); err != nil {
			return nil, err
		}
		return C.GoBytes(buf, C.int(n)), nil
	}
	if err := dfsErrno(rc); err != nil {
		return nil, err
	}
	return C.GoBytes(unsafe.Pointer(&scratch[0]), C.int(n)), nil
}

func (f *dfsFS) ReadDir(p string) ([]Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	obj, err := f.openLocked(p, openRead)
	if err != nil {
		return nil, err
	}
	defer f.releaseLocked(obj)
	return f.readDirObj(obj)
}

func (f *dfsFS) ReadDirObj(obj Object) ([]Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.readDirObj(obj)
}

func (f *dfsFS) readDirObj(obj Object) ([]Info, error) {
	o := obj.(*dfsObj)
	var anchor C.daos_anchor_t
	var out []Info
	var dirs [64]C.struct_dirent
	var st C.struct_stat
	for {
		nr := C.uint32_t(len(dirs))
		rc := C.dfs_readdir(f.dfs, o.obj, &anchor, &nr, &dirs[0])
		if err := dfsErrno(rc); err != nil {
			return nil, err
		}
		for i := 0; i < int(nr); i++ {
			name := C.GoString(&dirs[i].d_name[0])
			if name == "" || name == "." || name == ".." {
				continue
			}
			// dfs_readdirplus does the same calls, but fails with ENOENT
			// if one entry was removed since. That looks as if the
			// directory did not exist.
			err := dfsErrno(C.dfs_stat(f.dfs, o.obj, &dirs[i].d_name[0], &st))
			if errors.Is(err, errNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, Info{
				Name:  name,
				IsDir: st.st_mode&C.S_IFMT == C.S_IFDIR,
				Size:  int64(st.st_size),
				// glibc exposes st_mtime only as a macro; read the
				// underlying timespec directly.
				Mtime: int64(st.st_mtim.tv_sec),
			})
		}
		if C.versitygw_anchor_eof(&anchor) != 0 || nr == 0 {
			break
		}
	}
	return out, nil
}

func (f *dfsFS) Release(obj Object) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.releaseLocked(obj)
}

// releaseLocked is Release without taking the read lock. Callers
// must already hold it.
func (f *dfsFS) releaseLocked(obj Object) error {
	o := obj.(*dfsObj)
	if o.obj == nil || f.dfs == nil { // released already, or closed
		return nil
	}
	rc := C.dfs_release(o.obj)
	o.obj = nil
	return dfsErrno(rc)
}

func (f *dfsFS) StatObj(obj Object) (Info, error) {
	f.gate.RLock()
	defer f.gate.RUnlock()
	return f.statObjLocked(obj)
}

// statObjLocked is StatObj without taking the read lock. Callers must
// already hold it.
func (f *dfsFS) statObjLocked(obj Object) (Info, error) {
	o := obj.(*dfsObj)
	var st C.struct_stat
	if err := dfsErrno(C.dfs_ostat(f.dfs, o.obj, &st)); err != nil {
		return Info{}, err
	}
	return Info{
		ID:     handleID(o.obj),
		Size:   int64(C.versitygw_size(&st)),
		IsDir:  C.versitygw_isdir(&st) != 0,
		IsLink: C.versitygw_islnk(&st) != 0,
		Mtime:  int64(C.versitygw_mtime(&st)),
	}, nil
}

func (f *dfsFS) SetOclass(obj Object, oclass string) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	o := obj.(*dfsObj)
	cname := C.CString(oclass)
	defer C.free(unsafe.Pointer(cname))
	return dfsErrno(C.versitygw_set_oclass(f.dfs, o.obj, cname))
}

func (f *dfsFS) SetChunkSize(obj Object, n int64) error {
	f.gate.RLock()
	defer f.gate.RUnlock()
	o := obj.(*dfsObj)
	return dfsErrno(C.dfs_obj_set_chunk_size(f.dfs, o.obj, 0, C.daos_size_t(n)))
}

// parent resolves the parent directory object for a path. Callers
// must already hold the read lock.
func (f *dfsFS) parent(p string, flags C.int) (parent *C.dfs_obj_t, name string, release func(), err error) {
	release = func() {}
	p = clean(p)
	if p == "" || p == "." {
		return nil, "", release, errNotDir
	}
	dir, base := path.Split(p)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" || dir == "." {
		return nil, base, release, nil
	}
	cdir := C.CString(absPath(dir))
	defer C.free(unsafe.Pointer(cdir))
	rc := C.dfs_lookup(f.dfs, cdir, flags, &parent, nil, nil)
	if err = pathErr(dir, dfsErrno(rc)); err != nil {
		return nil, "", release, err
	}
	held := parent
	release = func() { C.dfs_release(held) }
	return parent, base, release, nil
}

func absPath(p string) string {
	p = clean(p)
	if p == "" || p == "." {
		return "/"
	}
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + p
}

func openMode(flags int) C.int {
	mode := C.int(C.O_RDONLY)
	if flags&(openWrite|openCreate) != 0 {
		mode = C.O_RDWR
	}
	if flags&openCreate != 0 {
		mode |= C.O_CREAT
	}
	if flags&openExcl != 0 {
		mode |= C.O_EXCL
	}
	if flags&openNoFollow != 0 {
		mode |= C.O_NOFOLLOW
	}
	return mode
}

func dfsErrno(rc C.int) error {
	return errnoSentinel(int(rc))
}
