// Copyright 2023 Versity Software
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

package backend

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/s3response"
)

const (
	pathSeparator = "/"
	pathDot       = "."
)

type WalkResults struct {
	CommonPrefixes []types.CommonPrefix
	Objects        []s3response.Object
	Truncated      bool
	NextMarker     string
}

// walkState holds the state needed during directory traversal
type walkState struct {
	ctx        context.Context
	fileSystem fs.FS
	prefix     string
	delimiter  string
	marker     string
	max        int32
	getObj     GetObjFunc
	skipDirs   SkipDirs

	// Mutable state
	cpmap     cpMap
	objects   []s3response.Object
	pastMax   bool
	newMarker string
	truncated bool
	walkErr   error
}

type GetObjFunc func(path string, d fs.DirEntry) (s3response.Object, error)

// SkipDirs names the directories a walk never descends into or reports as
// objects. Regular files with these names are ordinary objects. Names are
// matched ignoring case: a case-insensitive file system resolves a name in
// any case to the same directory, and matching the same way on every file
// system keeps the listings in agreement with backends that reject object
// keys through these directories ignoring case.
type SkipDirs struct {
	// Root names directories skipped only at the top of the walked file
	// system, such as the gateway's own metadata directory.
	Root []string
	// Any names directories skipped at every depth.
	Any []string
}

// skips reports whether a directory named name is skipped. atRoot reports
// whether the directory is at the top of the walked file system.
func (s SkipDirs) skips(name string, atRoot bool) bool {
	match := func(skip string) bool { return strings.EqualFold(name, skip) }
	return slices.ContainsFunc(s.Any, match) || (atRoot && slices.ContainsFunc(s.Root, match))
}

// skipsPath reports whether dir, a directory path relative to the top of the
// walked file system, is a skipped directory or inside one.
func (s SkipDirs) skipsPath(dir string) bool {
	atRoot := true
	for name := range strings.SplitSeq(dir, pathSeparator) {
		if s.skips(name, atRoot) {
			return true
		}
		atRoot = false
	}
	return false
}

var ErrSkipObj = errors.New("skip this object")

// map to store object common prefixes
type cpMap map[string]int

func (c cpMap) Add(key string) {
	_, ok := c[key]
	if !ok {
		c[key] = len(c)
	}
}

// Len returns the length of the map
func (c cpMap) Len() int {
	return len(c)
}

// CpArray converts the map into a sorted []types.CommonPrefixes array
func (c cpMap) CpArray() []types.CommonPrefix {
	commonPrefixes := make([]types.CommonPrefix, c.Len())
	for cp, i := range c {
		pfx := cp
		commonPrefixes[i] = types.CommonPrefix{
			Prefix: &pfx,
		}
	}

	return commonPrefixes
}

// Walk walks the supplied fs.FS and returns results compatible with list
// objects responses
func Walk(ctx context.Context, fileSystem fs.FS, prefix, delimiter, marker string, max int32, getObj GetObjFunc, skipDirs SkipDirs) (WalkResults, error) {
	// if max is 0, it should return empty non-truncated result
	if max == 0 {
		return WalkResults{
			Truncated: false,
		}, nil
	}

	state := &walkState{
		ctx:        ctx,
		fileSystem: fileSystem,
		prefix:     prefix,
		delimiter:  delimiter,
		marker:     marker,
		max:        max,
		getObj:     getObj,
		skipDirs:   skipDirs,
		cpmap:      cpMap{},
	}

	qwErr := quickWalk(state)
	if qwErr != nil {
		return WalkResults{}, qwErr
	}

	return WalkResults{
		CommonPrefixes: state.cpmap.CpArray(),
		Objects:        state.objects,
		Truncated:      state.truncated,
		NextMarker:     state.newMarker,
	}, nil
}

type WalkVersioningResults struct {
	CommonPrefixes      []types.CommonPrefix
	ObjectVersions      []s3response.ObjectVersion
	DelMarkers          []s3response.DeleteMarkerEntry
	Truncated           bool
	NextMarker          string
	NextVersionIdMarker string
}

type ObjVersionFuncResult struct {
	ObjectVersions []s3response.ObjectVersion
	DelMarkers     []s3response.DeleteMarkerEntry
	// NextVersionIdMarker is the version id listed last
	NextVersionIdMarker string
	// Truncated reports that versions of the key are left out because
	// the listing is full
	Truncated bool
}

// GetVersionsFunc lists up to availableObjCount versions of the key at path,
// the versions following versionIdMarker if it's not empty.
type GetVersionsFunc func(path, versionIdMarker string, availableObjCount int, d fs.DirEntry) (*ObjVersionFuncResult, error)

// WalkVersions walks the supplied fs.FS and returns results compatible with
// ListObjectVersions action response
func WalkVersions(ctx context.Context, fileSystem fs.FS, prefix, delimiter, keyMarker, versionIdMarker string, max int, getObj GetVersionsFunc, skipDirs SkipDirs) (WalkVersioningResults, error) {
	// if max is 0, it should return empty non-truncated result
	if max == 0 {
		return WalkVersioningResults{}, nil
	}

	// The walk starts at the deepest directory the prefix names instead of
	// at the root, so that its cost doesn't grow with the keys outside it.
	root, rootEntry, ok := prefixWalkRoot(fileSystem, prefix, skipDirs)
	if !ok {
		return WalkVersioningResults{}, nil
	}

	cpmap := cpMap{}
	var objects []s3response.ObjectVersion
	var delMarkers []s3response.DeleteMarkerEntry
	// count is the number of the listed versions, delete markers and
	// common prefixes
	var count int
	// the key and the version id listed last are the markers of the
	// next page
	var lastKey, lastVersionId string
	var truncated bool

	// addCommonPrefix lists the common prefix unless it's listed already
	// or it doesn't sort after the key marker, as the earlier pages
	// listed it then.
	addCommonPrefix := func(cp string) error {
		if _, ok := cpmap[cp]; ok || cp <= keyMarker {
			return nil
		}
		if count == max {
			truncated = true
			return fs.SkipAll
		}
		cpmap.Add(cp)
		count++
		lastKey, lastVersionId = cp, ""
		return nil
	}

	// listVersions lists the versions of the key at path. The versions of
	// the key marker are listed after the version id marker, and none of
	// them are listed without one.
	listVersions := func(path, key string, d fs.DirEntry) error {
		var marker string
		if key == keyMarker {
			if versionIdMarker == "" {
				return nil
			}
			marker = versionIdMarker
		}

		res, err := getObj(path, marker, max-count, d)
		if err == ErrSkipObj {
			return nil
		}
		if err != nil {
			if d.IsDir() {
				return fmt.Errorf("directory to object %q: %w", path, err)
			}
			return fmt.Errorf("file to object %q: %w", path, err)
		}
		objects = append(objects, res.ObjectVersions...)
		delMarkers = append(delMarkers, res.DelMarkers...)
		if n := len(res.ObjectVersions) + len(res.DelMarkers); n > 0 {
			count += n
			lastKey, lastVersionId = key, res.NextVersionIdMarker
		}
		if res.Truncated {
			truncated = true
			return fs.SkipAll
		}
		return nil
	}

	walkFn := func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// A directory removed after it was listed, or after the
			// walk started at it, holds no keys anymore.
			if d != nil && d.IsDir() && isDirGone(err) {
				return fs.SkipDir
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Ignore the root directory
		if path == "." {
			return nil
		}
		// Only directories are skipped by name. A file with a skipped
		// name is an ordinary object, and returning SkipDir for a file
		// would skip the rest of its directory.
		if d.IsDir() && skipDirs.skips(d.Name(), !strings.Contains(path, pathSeparator)) {
			return fs.SkipDir
		}

		// A directory is compared to the markers as the key of its
		// directory object, which has a trailing slash.
		key := path
		if d.IsDir() {
			key += "/"
		}

		// The keys before the key marker are listed on the earlier pages.
		// The walk still enters the directories before it, as they hold
		// the keys between the directory and the key marker.
		if key < keyMarker {
			return nil
		}

		if d.IsDir() {
			// If prefix is defined and the directory does not match prefix,
			// do not descend into the directory because nothing will
			// match this prefix. Make sure to append the / at the end of
			// directories since this is implied as a directory path name.
			// If path is a prefix of prefix, then path could still be
			// building to match. So only skip if path isn't a prefix of prefix
			// and prefix isn't a prefix of path.
			if prefix != "" &&
				!strings.HasPrefix(key, prefix) &&
				!strings.HasPrefix(prefix, key) {
				return fs.SkipDir
			}

			// Don't recurse into subdirectories when listing with delimiter.
			// The walk also enters the directories that sort before the key
			// marker, so the common prefix is the part of the key up to the
			// first delimiter after the prefix.
			if delimiter == "/" &&
				prefix != key &&
				strings.HasPrefix(key, prefix) {
				before, _, _ := strings.Cut(strings.TrimPrefix(key, prefix), delimiter)
				if err := addCommonPrefix(prefix + before + delimiter); err != nil {
					return err
				}
				return fs.SkipDir
			}

			// Skip ancestor directories of the specified prefix; only process
			// the directory that exactly matches the prefix.
			// At this point we know strings.HasPrefix(prefix, key) holds
			// (i.e. path is an ancestor of the prefix directory). Skip it
			// unless it is the exact prefix directory.
			// Note: the walk starts at the deepest directory the prefix
			// names, which is still an ancestor of the prefix unless the
			// prefix ends with a slash, and it starts at "." when that
			// directory can't be looked up, so this guard is still needed.
			if prefix != "" && strings.HasPrefix(prefix, key) && key != prefix {
				return nil
			}

			return listVersions(path, key, d)
		}

		// If object doesn't have prefix, don't include in results.
		if prefix != "" && !strings.HasPrefix(path, prefix) {
			return nil
		}

		if delimiter == "" {
			// If no delimiter specified, then all files with matching
			// prefix are included in results
			return listVersions(path, key, d)
		}

		// Since delimiter is specified, we only want results that
		// do not contain the delimiter beyond the prefix.  If the
		// delimiter exists past the prefix, then the substring
		// between the prefix and delimiter is part of common prefixes.
		//
		// For example:
		// prefix = A/
		// delimiter = /
		// and objects:
		// A/file
		// A/B/file
		// B/C
		// would return:
		// objects: A/file
		// common prefix: A/B/
		//
		// Note: No objects are included past the common prefix since
		// these are all rolled up into the common prefix.
		// Note: The delimiter can be anything, so we have to operate on
		// the full path without any assumptions on posix directory hierarchy
		// here.  Usually the delimiter will be "/", but thats not required.
		suffix := strings.TrimPrefix(path, prefix)
		before, _, found := strings.Cut(suffix, delimiter)
		if !found {
			return listVersions(path, key, d)
		}

		// Common prefixes are a set, so should not have duplicates.
		// These are abstractly a "directory", so need to include the
		// delimiter at the end.
		return addCommonPrefix(prefix + before + delimiter)
	}

	var err error
	if rootEntry == nil {
		err = walkDirRoot(fileSystem, pathDot, walkFn)
	} else {
		err = walkDirEntry(fileSystem, root, rootEntry, walkFn)
	}
	if err != nil {
		return WalkVersioningResults{}, err
	}

	result := WalkVersioningResults{
		CommonPrefixes: cpmap.CpArray(),
		ObjectVersions: objects,
		DelMarkers:     delMarkers,
		Truncated:      truncated,
	}
	if truncated {
		result.NextMarker = lastKey
		result.NextVersionIdMarker = lastVersionId
	}
	return result, nil
}

// prefixWalkRoot returns the directory that a walk of the keys with prefix
// starts at, and the directory entry of that directory. The keys with the
// prefix are all in the deepest directory the prefix names, or are that
// directory when the prefix ends with a slash. A walk of the directory visits
// them in the order a walk of the whole file system does, and the
// directories outside it hold no key with the prefix. The directory entry is
// nil when the walk starts at the root. ok is false when no key has the
// prefix, as the directory is skipped or isn't there.
func prefixWalkRoot(fsys fs.FS, prefix string, skipDirs SkipDirs) (root string, d fs.DirEntry, ok bool) {
	i := strings.LastIndex(prefix, pathSeparator)
	if i < 0 {
		return pathDot, nil, true
	}
	dir := prefix[:i]
	// The walked keys are made of directory entry names, so none of them is
	// in a directory with an empty, "." or ".." path element.
	if dir == pathDot || !fs.ValidPath(dir) || skipDirs.skipsPath(dir) {
		return "", nil, false
	}

	info, err := fs.Stat(fsys, dir)
	switch {
	case err == nil && info.IsDir():
		return dir, fs.FileInfoToDirEntry(info), true
	case err == nil, isDirGone(err):
		// A file or nothing is where the directory would be.
		return "", nil, false
	default:
		// The walk from the root lists the keys as before when the
		// directory can't be looked up, e.g. when a name is too long.
		return pathDot, nil, true
	}
}

func readDir(path string, walkstate *walkState) {
	err := walkstate.ctx.Err()
	if err != nil {
		walkstate.walkErr = err
		return
	}

	entries, err := fs.ReadDir(walkstate.fileSystem, path)
	if err != nil {
		// Suppress not-found / not-a-dir errors: they indicate either a
		// user-supplied prefix that doesn't exist on disk, or a directory
		// that was removed concurrently during the walk. In both cases,
		// treat the subtree as empty rather than surfacing an error.
		if isDirGone(err) {
			return
		}
		walkstate.walkErr = fmt.Errorf("readdir %q: %w", path, err)
		return
	}

	readDirEntries(path, entries, walkstate)
}

func readDirEntries(path string, entries []fs.DirEntry, walkstate *walkState) {

	entriesIndex := 0
	maxEntries := len(entries)

	for entriesIndex < maxEntries {
		err := walkstate.ctx.Err()
		if err != nil {
			walkstate.walkErr = err
			return
		}

		if shouldSkip(path, entries[entriesIndex], walkstate) {
			entriesIndex++
			continue
		}
		if walkstate.pastMax {
			walkstate.truncated = true
			return
		}
		if entries[entriesIndex].IsDir() {
			// processDir returns the index of the next unprocessed entry
			// (the first sibling that lexically follows the directory);
			// the directory itself is fully consumed inside processDir,
			// so we must NOT increment entriesIndex after this call.
			entriesIndex = processDir(
				entries,
				entriesIndex,
				maxEntries,
				path,
				walkstate,
			)
		} else {

			// this is a leaf entry so check if it needs to go
			// in common prefixes, if not then add to results list
			currentObjectName := makeFullObjectName(path, entries[entriesIndex].Name())
			if currentObjectName > walkstate.marker {
				if !checkAndMaybeAddCommonPrefix(currentObjectName, walkstate) {
					addContentEntry(currentObjectName, entries[entriesIndex], walkstate)
				}
			}
			entriesIndex++
		}
	}
}

func processDir(
	entries []fs.DirEntry,
	currentEntry int,
	maxEntries int,
	path string,
	walkstate *walkState,
) int {
	currentDirectoryName := entries[currentEntry].Name() + "/"

	// check for later entries that should lexically sort before this directory
	entriesIndex := currentEntry + 1
	for entriesIndex < maxEntries {
		err := walkstate.ctx.Err()
		if err != nil {
			walkstate.walkErr = err
			return entriesIndex
		}

		if walkstate.pastMax {
			walkstate.truncated = true
			return entriesIndex
		}

		if entries[entriesIndex].Name() < currentDirectoryName {
			// this entry precedes
			// if it is a directory, we
			// need to call recursively to
			// check for further preceding entries
			if shouldSkip(path, entries[entriesIndex], walkstate) {
				entriesIndex++
				continue
			}
			if entries[entriesIndex].IsDir() {
				entriesIndex = processDir(
					entries,
					entriesIndex,
					maxEntries,
					path,
					walkstate,
				)
			} else {
				// this is a leaf entry so check if it needs to go
				// in common prefixes, if not then add to results list
				currentObjectName := makeFullObjectName(path, entries[entriesIndex].Name())
				if currentObjectName > walkstate.marker {
					if !checkAndMaybeAddCommonPrefix(currentObjectName, walkstate) {
						addContentEntry(currentObjectName, entries[entriesIndex], walkstate)
					}
				}
				entriesIndex++
			}
		} else {
			// this entry does not precede, so no further ones will
			// we can resume the dir that was current when we were called
			break
		}
	}

	// now read and process the dir we were originally called for
	if walkstate.pastMax {
		walkstate.truncated = true
		return entriesIndex
	}

	// add directory to common prefixes if required
	fullDirectoryName := makeFullObjectName(path, entries[currentEntry].Name())
	fullObjectName := fullDirectoryName + "/"
	if fullObjectName > walkstate.marker {
		if checkAndMaybeAddCommonPrefix(fullObjectName, walkstate) {
			// we can cut short here UNLESS the current directory
			// forms part of the prefix - in which case we must keep
			// searching it in case the prefix is below
			if !strings.HasPrefix(walkstate.prefix, fullObjectName) || walkstate.pastMax {
				return entriesIndex
			}
		} else {
			dirobj, err := walkstate.getObj(fullObjectName, entries[currentEntry])
			if err == ErrSkipObj {
				// Directory exists in the filesystem but is not an object.
			} else if err != nil {
				walkstate.walkErr = fmt.Errorf("directory to object %q: %w", fullObjectName, err)
				return entriesIndex
			} else {
				walkstate.addObject(dirobj, fullObjectName)
			}
		}
	} else {
		// if this directory is before startAfter,
		// we can assume all its children are also before startAfter
		// UNLESS this directory and startAfter share a
		// common prefix
		if !(strings.HasPrefix(fullObjectName, walkstate.marker) ||
			strings.HasPrefix(walkstate.marker, fullObjectName)) {
			return entriesIndex
		}
		// every key under the directory rolls up into a common prefix that
		// is not after the marker, so none of them is listed
		if cp, ok := dirCommonPrefix(fullObjectName, walkstate); ok && cp <= walkstate.marker {
			return entriesIndex
		}
	}
	if walkstate.pastMax {
		walkstate.truncated = true
		return entriesIndex
	}
	readDir(fullDirectoryName, walkstate)
	return entriesIndex
}

// dirCommonPrefix returns the common prefix every key under dir rolls up into.
func dirCommonPrefix(dir string, walkstate *walkState) (string, bool) {
	if walkstate.delimiter == "" || !strings.HasPrefix(dir, walkstate.prefix) {
		return "", false
	}
	before, _, found := strings.Cut(strings.TrimPrefix(dir, walkstate.prefix), walkstate.delimiter)
	if !found {
		return "", false
	}
	return walkstate.prefix + before + walkstate.delimiter, true
}

func makeFullObjectName(path string, entry string) string {
	if path == "." {
		return entry
	}
	return path + "/" + entry
}

// checkAndMaybeAddCommonPrefix returns true if the object
// has been added as a common prefix or discarded because
// it doesn't match the prefix at all
//
// otherwise returns false, and the caller should add it to
// the full results set
func checkAndMaybeAddCommonPrefix(objectName string, walkstate *walkState,
) bool {
	// check prefix
	if walkstate.prefix != "" && !strings.HasPrefix(objectName, walkstate.prefix) {
		return true // doesn't match prefix - discard
	}

	// check delimiter
	if walkstate.delimiter != "" {
		objectNameAfterPrefix := strings.TrimPrefix(objectName, walkstate.prefix) // remove prefix from name
		objectNameBeforeDelimiter, _, delimiterFound := strings.Cut(objectNameAfterPrefix, walkstate.delimiter)
		if delimiterFound {
			// this object contributes to the common prefix list,
			// but not the full results
			commonPrefix := walkstate.prefix + objectNameBeforeDelimiter + walkstate.delimiter
			if commonPrefix > walkstate.marker {
				walkstate.addCommonPrefix(commonPrefix)
			}
			return true
		}
	}

	return false
}

// shouldSkip reports whether entry, read from the directory path, is a
// skipped directory. A file with a skipped name is an ordinary object and is
// not skipped.
func shouldSkip(path string, entry fs.DirEntry, walkstate *walkState) bool {
	return entry.IsDir() && walkstate.skipDirs.skips(entry.Name(), path == pathDot)
}

func addContentEntry(objectName string, dirEntry fs.DirEntry, walkstate *walkState) bool {
	obj, err := walkstate.getObj(objectName, dirEntry)
	if err == ErrSkipObj {
		return false
	}
	if err != nil {
		walkstate.walkErr = fmt.Errorf("file to object %q: %w", objectName, err)
		return false
	}

	walkstate.addObject(obj, objectName)
	return true
}

// addObject adds an object to the results and checks if limits are reached
func (w *walkState) addObject(obj s3response.Object, path string) bool {
	w.objects = append(w.objects, obj)
	if len(w.objects)+w.cpmap.Len() >= int(w.max) {
		w.newMarker = path
		w.pastMax = true
		// Don't set truncated here - wait until we know there are more items
		return true
	}
	return false
}

// addCommonPrefix adds a common prefix and checks if limits are reached
func (w *walkState) addCommonPrefix(cpref string) bool {
	w.cpmap.Add(cpref)
	if len(w.objects)+w.cpmap.Len() >= int(w.max) {
		w.newMarker = cpref
		w.pastMax = true
		// Don't set truncated here - wait until we know there are more items
		return true
	}
	return false
}

func quickWalk(walkstate *walkState) error {
	rootDir := pathDot
	var rootEntries []fs.DirEntry
	useRootEntries := false

	// see if we can jump straight into the prefix if it is a valid non-empty directory
	if strings.Contains(walkstate.prefix, pathSeparator) {
		if idx := strings.LastIndex(walkstate.prefix, pathSeparator); idx > 0 {
			prefixDir := walkstate.prefix[:idx]
			// If successful and non-empty, start from prefixDir and reuse entries
			// to avoid a second ReadDir call.
			entries, err := fs.ReadDir(walkstate.fileSystem, prefixDir)
			if err == nil && len(entries) > 0 {
				rootDir = prefixDir
				rootEntries = entries
				useRootEntries = true
			}
		}
	}

	if useRootEntries {
		// keep fast-path semantics but still honor skipDirs for the prefixed
		// root and every directory above it
		if !walkstate.skipDirs.skipsPath(rootDir) {
			// Mirror processDir: offer the root directory itself to getObj whenever
			// its key sorts after the marker, using checkAndMaybeAddCommonPrefix to
			// handle the delimiter case. This replaces the previous guards that
			// incorrectly skipped "a/" when hasSubdirs==true or marker!="".
			fullObjectName := rootDir + pathSeparator
			if fullObjectName > walkstate.marker {
				if !checkAndMaybeAddCommonPrefix(fullObjectName, walkstate) {
					rootInfo, err := fs.Stat(walkstate.fileSystem, rootDir)
					if isDirGone(err) {
						// The prefix directory was removed concurrently after
						// it was read, so treat it as empty.
						return nil
					} else if err != nil {
						walkstate.walkErr = fmt.Errorf("stat %q: %w", rootDir, err)
					} else {
						dirobj, err := walkstate.getObj(fullObjectName, fs.FileInfoToDirEntry(rootInfo))
						if err == ErrSkipObj {
							// Directory exists in the filesystem but is not an object.
						} else if err != nil {
							walkstate.walkErr = fmt.Errorf("directory to object %q: %w", fullObjectName, err)
						} else {
							walkstate.addObject(dirobj, fullObjectName)
						}
					}
				}
			}
			if walkstate.walkErr == nil {
				readDirEntries(rootDir, rootEntries, walkstate)
			}
		}
	} else {
		readDir(rootDir, walkstate)
	}
	if walkstate.walkErr != nil {
		return walkstate.walkErr
	}
	if !walkstate.truncated {
		walkstate.newMarker = ""
	}
	return nil
}

// isDirGone reports whether err from reading a directory means that the
// directory isn't there: it never was, or it was removed during the walk.
func isDirGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}
