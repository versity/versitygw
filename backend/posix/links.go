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
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// The gateway never creates a symbolic link, but a bucket directory that is
// also written to outside of the gateway can hold them. The kernel follows a
// link wherever it points, so an object key through one names a file that
// can be anywhere on the host, or in another bucket, and the gateway would
// read, replace and remove it with its own permissions. A link is therefore
// only followed while it stays in its bucket: an object key that resolves
// through a link leading outside of the bucket directory is rejected, and
// the listings leave such links out. PosixOpts.AllowOutsideSymlinks follows
// the links wherever they lead instead. PosixOpts.NoSymlinks rejects every
// symbolic link inside a bucket (including links whose target stays within
// the same bucket), leaves them out of listings, and opens object data
// without following symlinks (openat2 RESOLVE_NO_SYMLINKS on Linux,
// O_NOFOLLOW walk on other Unix systems).
//
// Without PosixOpts.NoSymlinks, the path is checked before it is used, not
// while the kernel resolves it: an entry replaced with a link between the
// check and the use is followed.

// maxLinks is the number of symbolic links followed in one path. No supported
// kernel follows fewer (Linux 40, macOS and FreeBSD 32), so a path that
// resolves here resolves in the kernel too.
const maxLinks = 32

// resolvesInside reports whether the kernel resolves rel, a path relative to
// the directory root, without following a symbolic link out of root: one
// with an absolute target, one that climbs above root with "..", or one of a
// chain that doesn't end, which has no target at all. The last element of
// rel is followed too.
//
// A path through an entry that can't be looked up resolves nowhere, in root
// or outside: the operation the path is checked for fails on that entry the
// same way, and reports it as it always did.
func resolvesInside(root, rel string) bool {
	todo := splitPath(rel)
	// dir is the directory the elements resolved so far lead to, depth
	// levels below root. No link is left in it.
	dir, depth := root, 0
	for links := 0; len(todo) > 0; {
		name := todo[0]
		todo = todo[1:]
		switch name {
		case ".":
			continue
		case "..":
			if depth == 0 {
				return false
			}
			dir, depth = filepath.Dir(dir), depth-1
			continue
		}

		entry := filepath.Join(dir, name)
		fi, err := os.Lstat(entry)
		if err != nil {
			return true
		}
		// Windows reports a junction, which is followed like a symbolic
		// link, as an irregular file.
		if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			dir, depth = entry, depth+1
			continue
		}
		target, err := os.Readlink(entry)
		if err != nil && fi.Mode()&fs.ModeSymlink == 0 {
			// an irregular file that is not a link
			dir, depth = entry, depth+1
			continue
		}
		links++
		if links > maxLinks {
			return false
		}
		if err != nil {
			// the link was replaced after the Lstat: look it up again
			todo = slices.Insert(todo, 0, name)
			continue
		}
		if target == "" || os.IsPathSeparator(target[0]) || filepath.VolumeName(target) != "" {
			return false
		}
		todo = slices.Insert(todo, 0, splitPath(target)...)
	}
	return true
}

// hasNoSymlinks reports whether rel, a path relative to the directory root,
// stays within root and does not pass through or name any symbolic link.
//
// A path through an entry that can't be looked up is accepted so that the
// operation it is checked for reports missing entries (or creates them on
// write) the same way as without NoSymlinks.
func hasNoSymlinks(root, rel string) bool {
	dir, depth := root, 0
	for _, name := range splitPath(rel) {
		switch name {
		case ".":
			continue
		case "..":
			if depth == 0 {
				return false
			}
			dir, depth = filepath.Dir(dir), depth-1
			continue
		}

		entry := filepath.Join(dir, name)
		fi, err := os.Lstat(entry)
		if err != nil {
			return true
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return false
		}
		// Windows reports a junction, which is followed like a symbolic
		// link, as an irregular file.
		if fi.Mode()&fs.ModeIrregular != 0 {
			if _, err := os.Readlink(entry); err == nil {
				return false
			}
		}
		dir, depth = entry, depth+1
	}
	return true
}

// splitPath returns the elements of a path.
func splitPath(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool {
		return r < utf8.RuneSelf && os.IsPathSeparator(uint8(r))
	})
}

// resolvesInBucket reports whether object, a path relative to the bucket
// directory, resolves without following a symbolic link out of the bucket.
// With PosixOpts.AllowOutsideSymlinks every path does.
func (p *Posix) resolvesInBucket(bucket, object string) bool {
	return p.outsideLinks || resolvesInside(p.BucketPath(bucket), object)
}

// insideLinksFS is the file system of the directory root without disallowed
// symbolic links: by default, symlinks leading outside of root are hidden;
// with noSymlinks, every symlink inside root is hidden. Such a link is not a
// directory entry, and nothing is found at a path through one.
type insideLinksFS struct {
	fsys       fs.FS
	root       string
	noSymlinks bool
}

func (l insideLinksFS) allowed(name string) bool {
	if l.noSymlinks {
		return hasNoSymlinks(l.root, name)
	}
	return resolvesInside(l.root, name)
}

func (l insideLinksFS) Open(name string) (fs.File, error) {
	if !l.allowed(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return l.fsys.Open(name)
}

func (l insideLinksFS) Stat(name string) (fs.FileInfo, error) {
	if !l.allowed(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return fs.Stat(l.fsys, name)
}

func (l insideLinksFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !l.allowed(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	ents, err := fs.ReadDir(l.fsys, name)
	ents = slices.DeleteFunc(ents, func(ent fs.DirEntry) bool {
		return ent.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 &&
			!l.allowed(path.Join(name, ent.Name()))
	})
	return ents, err
}
