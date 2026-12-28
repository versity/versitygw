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
	"fmt"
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
// read, replace and remove it with its own permissions.
//
// PosixOpts.Symlinks selects how links inside a bucket are handled:
//   - SymlinkModeInside (default): follow links only while they stay in the
//     bucket directory; reject object keys through links leading outside and
//     leave those links out of listings.
//   - SymlinkModeNone: reject every symlink inside a bucket (including links
//     whose target stays within the same bucket), leave all symlinks out of
//     listings, and on Unix enforce no-symlink resolution in the kernel for
//     object data opens, file HeadObject, and staged multipart part reads
//     (openat2 with RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH on Linux 5.6+,
//     O_NOFOLLOW directory walk on other Unix systems).
//   - SymlinkModeAll (or deprecated PosixOpts.AllowOutsideSymlinks): follow
//     links wherever they lead.
//
// In SymlinkModeInside the path is checked before it is used, not while the
// kernel resolves it, so an entry replaced with a link between the check and
// the use is followed. In SymlinkModeNone, Unix object data opens, file
// HeadObject, and staged part reads enforce no-symlink resolution in the
// kernel, while directory objects, GetObjectTagging, GetObjectLegalHold,
// GetObjectRetention, writes (PUT, DELETE, tagging, ACL, retention, legal
// hold, and other metadata updates), and all operations on Windows still rely
// on the pre-use check. To block symlink traversal across every filesystem
// operation, mount the underlying filesystem with nosymfollow.

// SymlinkMode selects which symbolic links inside a bucket are followed.
type SymlinkMode string

const (
	// SymlinkModeInside follows symlinks whose target stays within the bucket
	// directory and rejects links leading outside of it (default).
	SymlinkModeInside SymlinkMode = "inside"
	// SymlinkModeNone rejects every symlink inside a bucket, omits them from
	// listings, and opens object data, HeadObject targets, and staged part
	// files without following symlinks on Unix.
	SymlinkModeNone SymlinkMode = "none"
	// SymlinkModeAll follows symlinks inside a bucket wherever they lead.
	SymlinkModeAll SymlinkMode = "all"
)

func resolveSymlinkMode(mode SymlinkMode, allowOutside bool) (SymlinkMode, error) {
	if mode == "" {
		if allowOutside {
			return SymlinkModeAll, nil
		}
		return SymlinkModeInside, nil
	}
	if allowOutside && mode != SymlinkModeAll {
		return "", fmt.Errorf("allow outside symlinks conflicts with symlink mode %q", mode)
	}
	switch mode {
	case SymlinkModeInside, SymlinkModeNone, SymlinkModeAll:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid symlink mode %q (want inside, none, or all)", mode)
	}
}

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
	return checkLinks(root, rel, false)
}

// hasNoSymlinks reports whether rel, a path relative to the directory root,
// stays within root and does not pass through or name any symbolic link.
func hasNoSymlinks(root, rel string) bool {
	return checkLinks(root, rel, true)
}

// checkLinks walks rel relative to root. When noSymlinks is false it allows
// symlinks whose targets stay within root; when noSymlinks is true any
// symlink (or Windows junction) is rejected.
func checkLinks(root, rel string, noSymlinks bool) bool {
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
		if noSymlinks && fi.Mode()&fs.ModeSymlink != 0 {
			return false
		}
		target, err := os.Readlink(entry)
		if err != nil && fi.Mode()&fs.ModeSymlink == 0 {
			// an irregular file that is not a link
			dir, depth = entry, depth+1
			continue
		}
		if noSymlinks {
			return false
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

// splitPath returns the elements of a path.
func splitPath(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool {
		return r < utf8.RuneSelf && os.IsPathSeparator(uint8(r))
	})
}

// resolvesInBucket reports whether object, a path relative to the bucket
// directory, resolves without following a symbolic link out of the bucket.
// With SymlinkModeAll every path does.
func (p *Posix) resolvesInBucket(bucket, object string) bool {
	return p.symlinks == SymlinkModeAll || resolvesInside(p.BucketPath(bucket), object)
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
	return checkLinks(l.root, name, l.noSymlinks)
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
		typ := ent.Type()
		if typ&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			return false
		}
		if l.noSymlinks {
			if typ&fs.ModeSymlink != 0 {
				return true
			}
			// Windows reports a junction as an irregular file; drop it only
			// when Readlink confirms it is a link.
			_, err := os.Readlink(filepath.Join(l.root, filepath.FromSlash(path.Join(name, ent.Name()))))
			return err == nil
		}
		return !l.allowed(path.Join(name, ent.Name()))
	})
	return ents, err
}
