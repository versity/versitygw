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

package posix

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/internal/sse"
	"github.com/versity/versitygw/s3api/middlewares"
	"github.com/versity/versitygw/s3api/utils"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
	"golang.org/x/sync/semaphore"
)

type Posix struct {
	backend.BackendUnsupported

	// bucket/object metadata storage facility: the storer given to New,
	// wrapped. Its optional interfaces are asserted on meta.Unwrap().
	meta partETagsMeta

	rootfd  *os.File
	rootdir string
	// pathRoot is the directory bucket paths are built from: rootdir when
	// PosixOpts.AbsolutePaths is set, otherwise "" because the process
	// working directory is the root directory. See BucketPath.
	pathRoot string

	// chownuid/gid enable chowning of files to the account uid/gid
	// when objects are uploaded
	chownuid bool
	chowngid bool

	// euid/egid are the effective uid/gid of the running versitygw process
	// used to determine if chowning is needed
	euid int
	egid int

	// bucketlinks is a flag to enable symlinks to directories at the top
	// level gateway directory to be treated as buckets the same as directories
	bucketlinks bool

	// outsideLinks follows the symlinks in a bucket that lead outside of the
	// bucket directory, instead of rejecting the object keys through them
	outsideLinks bool

	// bucket versioning directory path
	versioningDir string

	// newDirPerm is the permission to set on newly created directories
	newDirPerm fs.FileMode

	// newFilePerm is the permission to set on newly created object files
	newFilePerm fs.FileMode

	// forceNoTmpFile is a flag to disable the use of O_TMPFILE even
	// if the filesystem supports it. This is needed for cases where
	// there are different filesystems mounted below the bucket level.
	forceNoTmpFile bool

	// inheritDefaultACL makes the temporary file of a new object in the
	// directory the object is published in, so that the directory's default
	// ACL applies to it, see PosixOpts.InheritDefaultACL
	inheritDefaultACL bool

	// fsync flushes new objects and object deletes to stable storage before
	// they are acknowledged
	fsync bool

	// fallocUnsupported holds bucket paths whose filesystem rejected
	// fallocate; per path since buckets can be on different filesystems.
	fallocUnsupported sync.Map

	// otmpProbe holds, per bucket path, whether an O_TMPFILE can be used for
	// uploads there: it takes xattrs and can be linked (false: use a named
	// temp file). Removed when the bucket is deleted.
	otmpProbe sync.Map

	// forceNoCopyFileRange is a flag to disable the use of io.Copy to
	// reassemble multipart upload parts, which uses copy_file_range on
	// linux. This is needed for cases where a filesystem that does not
	// support copy_file_range is mounted over NFSv4.2.
	forceNoCopyFileRange bool

	// objectLockMode selects the advisory lock used for conditional object
	// publishes. The local mode retains process-local serialization only, and
	// the none mode rejects conditional writes.
	objectLockMode ObjectLockMode

	// enableODirect is a flag to open object data files with O_DIRECT.
	// This is best-effort and falls back to buffered I/O when unsupported.
	enableODirect bool

	// enable posix level bucket name validations, not needed if the
	// frontend handlers are already validating bucket names
	validateBucketName bool

	// encodeKeys stores the objects under names that are valid on Windows,
	// see encodeKey. It's set on Windows.
	encodeKeys bool

	// defaultEtag is returned for objects that do not have an etag attribute
	// stored (e.g. files placed on the filesystem outside of versitygw).
	defaultEtag string

	// detectStaleEtag replaces the stored etag and checksums of objects
	// changed outside of the gateway, see PosixOpts.DetectStaleEtag
	detectStaleEtag bool

	// actionLimiter limits the number of concurrently running POSIX actions.
	// The primary goal is to bound OS thread growth: when goroutines block in
	// filesystem syscalls, the Go scheduler may spawn additional OS threads to
	// keep other goroutines runnable. Since nearly all POSIX actions eventually
	// execute blocking syscalls (stat, readdir, xattr, open, etc.), this limiter
	// constrains parallelism to prevent excessive thread creation under load.
	actionLimiter *semaphore.Weighted

	// copyObjectThreshold is the maximum allowed size (in bytes) for a copy
	// source object. Requests to copy objects larger than this value are
	// rejected with an 'InvalidRequest' to comply with the S3 limit
	// of 5 GiB.
	copyObjectThreshold int64

	// ioBufferSize is the buffer size used by buffered copy/read paths.
	ioBufferSize int
	ioBufferPool sync.Pool

	// dataIntegrityEtag, when true, replaces the standard MD5-based ETag with
	// a checksum-derived ETag that embeds the algorithm name and value.
	// For multipart uploads this applies to both part ETags and the final
	// completed object ETag:
	//   single PUT:          "ALGO-<checksum>"
	//   multipart part:       "CRC64NVME-<part-checksum>"
	//   multipart CRC64NVME: "CRC64NVME-<whole-file-checksum>"
	//   multipart composite: "ALGO-<composite-checksum>-<part-count>"
	dataIntegrityEtag bool

	// sseKeys encrypt the keys of the objects stored encrypted. It's nil
	// when encryption is not enabled, see PosixOpts.SSEKeyFile.
	sseKeys *keyring.Keyring
	// kms has the keys of SSE-KMS that requests name. It's nil without
	// PosixOpts.SSEKMSKeyFile.
	kms kms.Provider

	// skipDirs are the directories the listing walks never descend into:
	// the gateway's metadata directory at the bucket root, and the
	// PosixOpts.ExcludeDirs entries at any depth. It is built once in New
	// so all three list operations share it, and validateObjectName rejects
	// keys through the excluded entries so objects can't be read or written
	// where the listings never show them.
	skipDirs backend.SkipDirs

	// objLockSlots are process-local striped slots taken alongside the shared
	// per-bucket lock files by lockObjectPublish. Channels make local lock
	// acquisition cancelable while avoiding filesystem lock thrash.
	objLockSlots [objLockShards]chan struct{}
}

func (o *PosixOpts) SetNewDirPerm(perm fs.FileMode) {
	o.NewDirPerm = perm
	o.newDirPermSet = true
}

func (o *PosixOpts) SetNewFilePerm(perm fs.FileMode) {
	o.NewFilePerm = perm
	o.newFilePermSet = true
}

var _ backend.Backend = &Posix{}

const (
	defaultNewDirPerm  fs.FileMode = 0755
	defaultNewFilePerm fs.FileMode = 0644

	MetaTmpDir          = ".sgwtmp"
	MetaTmpMultipartDir = MetaTmpDir + "/multipart"
	onameAttr           = "objname"
	inProgressSuffix    = ".inprogress"
	// abortingSuffix marks a multipart upload directory retired by
	// AbortMultipartUpload until its sidecar metadata and part files are removed.
	abortingSuffix     = ".aborting"
	tagHdr             = "X-Amz-Tagging"
	oldMetaHdr         = "X-Amz-Meta"
	metadataHdr        = "metadata"
	contentTypeHdr     = "content-type"
	contentEncHdr      = "content-encoding"
	contentLangHdr     = "content-language"
	contentDispHdr     = "content-disposition"
	cacheCtrlHdr       = "cache-control"
	expiresHdr         = "expires"
	websiteRedirectHdr = "website-redirect-location"
	emptyMD5           = "\"d41d8cd98f00b204e9800998ecf8427e\""
	aclkey             = "acl"
	ownershipkey       = "ownership"
	etagkey            = "etag"
	checksumsKey       = "checksums"
	etagStatKey        = "etag-stat"
	policykey          = "policy"
	bucketLockKey      = "bucket-lock"
	objectRetentionKey = "object-retention"
	objectLegalHoldKey = "object-legal-hold"
	corskey            = "cors"
	websitekey         = "website"
	encryptionkey      = "encryption"
	ssekey             = "sse"
	versioningKey      = "versioning"
	deleteMarkerKey    = "delete-marker"
	versionIdKey       = "version-id"
	nullVersionPrevKey = "null-version-prev"
	partCrc64nvme      = "part-crc64nvme"
	mpMetaKey          = "mp-metadata"
	mpObjectLockKey    = "mp-object-lock"

	nullVersionId = "null"

	doFalloc   = true
	skipFalloc = false

	odirectAllowed    odirectPolicy = true
	odirectNotAllowed odirectPolicy = false

	// defaultConcurrency is the default limit for concurrent POSIX actions.
	defaultConcurrency = 5000
	// defaultIOBufferSize is the default buffer size used by io.CopyBuffer paths.
	defaultIOBufferSize = 1024 * 1024
)

type odirectPolicy bool

// PosixOpts are the options for the Posix backend
type PosixOpts struct {
	// ChownUID sets the UID of the object to the UID of the user on PUT
	ChownUID bool
	// ChownGID sets the GID of the object to the GID of the user on PUT
	ChownGID bool
	// BucketLinks enables symlinks to directories to be treated as buckets
	BucketLinks bool
	// AllowOutsideSymlinks follows the symlinks in a bucket wherever they
	// lead. By default a symlink is followed only while it stays in its
	// bucket directory, with BucketLinks the directory the bucket links to:
	// an object key that resolves through a symlink with an absolute target,
	// one that climbs out of the bucket with "..", or a symlink loop is
	// rejected with AccessDenied, and the listings leave these symlinks out.
	// The gateway doesn't create symlinks, so this only matters when the
	// root directory is also written to outside of the gateway. Whoever can
	// create a symlink there can, with this option, read, replace and delete
	// through the gateway any file the gateway process can, in another
	// bucket or anywhere else on the host.
	AllowOutsideSymlinks bool
	// AbsolutePaths makes the backend address every bucket and object by an
	// absolute path under the root directory instead of changing the
	// process working directory to the root and using relative paths. Use it
	// when embedding the gateway in a process that must keep its working
	// directory, such as a Go test that reads test data by relative path.
	// Absolute paths cost slightly more per filesystem operation. A relative
	// VersioningDir or SideCarDir is then resolved against the working
	// directory rather than the root directory.
	AbsolutePaths bool
	//VersioningDir sets the version directory to enable object versioning
	VersioningDir string
	// NewDirPerm specifies the permission to set on newly created directories.
	// When unset, the default is 0755. An explicit zero value (0000) is valid
	// and is preserved when SetNewDirPerm(0000) is used.
	NewDirPerm    fs.FileMode
	newDirPermSet bool
	// NewFilePerm specifies the permission to set on newly created object
	// files. Defaults to 0644 when unset. Unlike NewDirPerm, this mode is
	// applied explicitly and is therefore not reduced by the process umask.
	// An explicit zero value (0000) is valid and is preserved when
	// SetNewFilePerm(0000) is used.
	NewFilePerm    fs.FileMode
	newFilePermSet bool
	// SideCarDir sets the directory to store sidecar metadata
	SideCarDir string
	// ForceNoTmpFile disables the use of O_TMPFILE even if the filesystem
	// supports it
	ForceNoTmpFile bool
	// InheritDefaultACL makes the O_TMPFILE of a new object in the directory
	// the object is published in instead of the bucket's metadata directory,
	// so that the directory's default ACL applies to the object the same way
	// it does to a file created there over NFS or SMB. When the directory
	// does not exist yet, the file is made in its closest existing parent,
	// whose default ACL the directory inherits when it is made. The
	// directory is chosen when the upload starts: one made by someone else
	// while the object is uploaded doesn't give the object its ACL.
	//
	// When the directory has a default ACL, the owner permissions of the
	// object are still set to NewFilePerm, but its group (or mask) and other
	// permissions are those the ACL gives it, which the kernel limits to the
	// NewFilePerm it is created with. With the default 0644 the mask is at
	// most r--, so the group and named entries of the ACL don't get write
	// permission unless NewFilePerm has it, as 0664 or 0666 does. The object
	// also gets the directory's group when the directory is setgid, unless
	// ChownGID sets it. A directory whose default ACL differs from its
	// parent's is not removed when its last object is deleted. Like any
	// empty directory, it is then still listed as a common prefix, and a PUT
	// of an object with its name fails.
	//
	// An object that replaces an existing file is still a new inode: the ACL
	// and the extended attributes set on the replaced file are not kept. It
	// has no effect when O_TMPFILE is disabled or not supported, or outside
	// Linux.
	InheritDefaultACL bool
	// ForceNoCopyFileRange disables the use of io.Copy for multipart uploads parts
	ForceNoCopyFileRange bool
	// Fsync flushes each new object's data, metadata and directory entries,
	// and the changes of each object delete (removed directory entries,
	// delete markers and restored versions), to stable storage before the
	// request is acknowledged, so an acknowledged object or delete survives
	// a crash or power loss. Metadata kept in a sidecar directory is not
	// flushed. Disabled by default, which leaves durability to the
	// filesystem's own writeback.
	Fsync bool
	// ForceNoObjLockFile is a deprecated compatibility alias for
	// ObjectLockModeLocal.
	ForceNoObjLockFile bool
	// ObjectLockMode selects flock, fcntl, local, or none for conditional object
	// publishes. An empty value defaults to flock. Local locking is only atomic
	// within a single gateway process; none rejects conditional writes. With
	// sidecar metadata and more than one gateway sharing the filesystem, the
	// lock keeps an object's data and metadata in step: use flock or fcntl on
	// a filesystem whose locks exclude across nodes. In a versioned bucket the
	// lock also orders the puts and the deletes of the current version of a
	// key, which restore the previous version: with more than one gateway and
	// no lock that excludes across them, a version can be lost, or a deleted
	// version can come back, when such requests race on one key.
	ObjectLockMode ObjectLockMode
	// EnableODirect enables best-effort O_DIRECT for object data reads/writes.
	// Disabled by default.
	EnableODirect bool
	// ValidateBucketNames enables minimal bucket name validation to prevent
	// incorrect access to the filesystem. This is only needed if the
	// frontend is not already validating bucket names.
	ValidateBucketNames bool
	// Concurrency sets the maximum number of concurrently running POSIX actions.
	// It is intended to bound OS thread growth caused by goroutines blocking in
	// filesystem-heavy syscalls (e.g., stat, readdir, xattr), which can otherwise
	// trigger additional thread creation under load.
	// This acts as a backpressure mechanism: once the limit is reached, new
	// actions are queued until capacity becomes available. As a result, if the
	// queue depth grows under sustained load, request latency increases and
	// upstream timeouts may occur.
	Concurrency int
	// CopyObjectThreshold sets the maximum allowed source object size (in bytes)
	// for CopyObject and UploadPartCopy operations. Requests exceeding this
	// threshold are rejected with an 'InvalidRequest' error. Defaults to the
	// S3 specification limit of 5 GiB.
	CopyObjectThreshold int64
	// DefaultEtag is returned for objects that do not have a stored etag
	// attribute (e.g. files placed on the filesystem outside of versitygw).
	// When empty, such objects are served with an empty ETag.
	DefaultEtag string
	// DetectStaleEtag makes the gateway notice objects whose content was
	// changed outside of it, for example over NFS or SMB on the same
	// directory. The size and modification time of an object are recorded
	// with its etag when the gateway writes it, once it is published. When
	// the object no longer has them, its stored etag, checksums and
	// multipart part sizes are not used: the etag is made from the size and
	// modification time instead, and the object has no checksums and is a
	// single part. A PUT through the gateway, including a copy of the
	// object onto itself, records them again. A change that keeps both the
	// size and the modification time, such as cp -p or rsync -t, or a
	// rewrite within the timestamp resolution of the filesystem, is not
	// noticed. Objects written before this was enabled, and objects copied
	// in from another filesystem when they were published, are not checked.
	// It needs the metadata in extended attributes (no SideCarDir).
	DetectStaleEtag bool
	// IOBufferSize sets the buffer size (in bytes) for copy/read paths that use
	// io.CopyBuffer or buffered readers. Defaults to 1MiB when unset or invalid.
	IOBufferSize int
	// DataIntegrityEtag, when enabled, replaces the standard MD5-based ETag
	// with a checksum-derived value that embeds the algorithm name and checksum
	// (e.g. "CRC64NVME-<base64>"). For multipart uploads, part ETags become
	// CRC64NVME-based values and the completed object ETag is checksum-derived.
	// For CRC64NVME full-object checksums, the composable whole-file checksum is
	// used; other algorithms embed the part count (e.g. "SHA256-<composite>-<N>").
	DataIntegrityEtag bool
	// SSEKeyFile enables server side encryption with the keys in this file,
	// one per line: 32 random bytes in base64. The first key encrypts, and
	// every key decrypts, so a key has to stay in the file for as long as
	// there are objects encrypted with it. Without it, the encryption
	// requests are refused with NotImplemented. It needs a metadata storer.
	SSEKeyFile string
	// SSEKMSKeyFile has the named keys of SSE-KMS, see kms.File. It needs
	// SSEKeyFile.
	SSEKMSKeyFile string
	// ExcludeDirs lists directory names that the ListObjects, ListObjectsV2
	// and ListObjectVersions walks never descend into and never report as
	// objects. Each entry is a single path segment, not a path. Use it for
	// filesystem control directories that hold something other than object
	// data, such as ".zfs" on a ZFS dataset mounted with snapdir=visible,
	// where the metadata xattrs are unsupported and reading them would fail
	// the whole listing. The gateway's own metadata directory at the bucket
	// root is always skipped and does not need to be listed here.
	//
	// Only directories are excluded; a regular file with an excluded name
	// is still listed. Names are matched ignoring case. Object keys with an
	// excluded name as one of their directories, at any depth, are rejected
	// with ReservedObjectKey, so objects there can't be read or written
	// either. On ZFS that also keeps snapshot contents under .zfs from being
	// read through the gateway. An excluded name is not a valid bucket name
	// either, even with relaxed bucket name validation, and a directory with
	// that name at the gateway root is not listed as a bucket.
	ExcludeDirs []string
}

// listingSkipDirs returns the directories the listing walks skip: the
// gateway's own metadata directory, which only exists at the bucket root and
// is never bucket content, and the configured filesystem-specific control
// directories, which are skipped at any depth. Each configured
// entry has to be a single path segment naming a directory entry, so it can't
// be empty, contain a separator, or be "." or ".."; anything else could never
// match a directory entry name and would silently do nothing.
func listingSkipDirs(excludeDirs []string) (backend.SkipDirs, error) {
	for _, dir := range excludeDirs {
		if dir == "" || dir == "." || dir == ".." ||
			strings.ContainsRune(dir, '/') || strings.ContainsRune(dir, filepath.Separator) {
			return backend.SkipDirs{}, fmt.Errorf("invalid excluded directory %q: must be a single path segment naming a directory entry", dir)
		}
	}
	return backend.SkipDirs{
		Root: []string{MetaTmpDir},
		Any:  slices.Clone(excludeDirs),
	}, nil
}

// New returns a Posix backend serving buckets from the directories under rootdir.
func New(rootdir string, ms meta.MetadataStorer, opts PosixOpts) (*Posix, error) {
	objectLockMode, err := resolveObjectLockMode(opts.ObjectLockMode, opts.ForceNoObjLockFile)
	if err != nil {
		return nil, err
	}
	// Whether an object is stale is decided from the attributes and the
	// file info of the same open file. Only extended attributes are kept
	// on the inode they describe: a sidecar file describes whatever file
	// is at the object's path, and without metadata nothing is recorded.
	if _, ok := ms.(meta.XattrMeta); opts.DetectStaleEtag && !ok {
		return nil, fmt.Errorf("detecting stale etags needs xattr metadata (not --sidecar or --nometa)")
	}
	sseKeys, err := newSSEKeys(ms, opts.SSEKeyFile)
	if err != nil {
		return nil, err
	}
	kmsKeys, err := newKMS(opts.SSEKMSKeyFile, sseKeys)
	if err != nil {
		return nil, err
	}
	ioBufferSize := ioBufferSizeOrDefault(opts.IOBufferSize)
	skipDirs, err := listingSkipDirs(opts.ExcludeDirs)
	if err != nil {
		return nil, err
	}
	rootdirAbs, err := filepath.Abs(rootdir)
	if err != nil {
		return nil, fmt.Errorf("get absolute path of %v: %w", rootdir, err)
	}

	// A storer that keeps metadata on the object files (xattr) resolves
	// bucket names the same way this backend does: relative to the working
	// directory by default, under the absolute root with AbsolutePaths.
	var pathRoot string
	if opts.AbsolutePaths {
		pathRoot = rootdirAbs
		if rs, ok := ms.(meta.RootDirSetter); ok {
			ms = rs.WithRootDir(rootdirAbs)
		}
	}

	if !opts.AbsolutePaths {
		// Change directory before resolving the versioning and sidecar
		// directories: a relative one is then relative to the root, which is
		// also how a SideCar storer constructed with the same relative path
		// will resolve it once the process runs from the root.
		err = os.Chdir(rootdirAbs)
		if err != nil {
			return nil, fmt.Errorf("chdir %v: %w", rootdir, err)
		}
	}

	var versioningdirAbs string
	// Ensure the versioning directory is neither the root directory, inside it, nor contains it
	if opts.VersioningDir != "" {
		versioningdirAbs, err = validateSubDir(rootdirAbs, opts.VersioningDir)
		if err != nil {
			return nil, fmt.Errorf("invalid versioning directory: %w", err)
		}
	}

	var sidecardirAbs string
	// Ensure the sidecar directory is neither the root directory, inside it, nor contains it
	if opts.SideCarDir != "" {
		sidecardirAbs, err = validateSubDir(rootdirAbs, opts.SideCarDir)
		if err != nil {
			return nil, fmt.Errorf("invalid sidecar directory: %w", err)
		}
	}

	// Opened last so that no error path below has to close it.
	f, err := os.Open(rootdirAbs)
	if err != nil {
		return nil, fmt.Errorf("open %v: %w", rootdir, err)
	}
	if opts.AbsolutePaths {
		// Without the chdir above nothing else rejects a root that is not
		// a directory.
		if fi, err := f.Stat(); err != nil || !fi.IsDir() {
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("stat %v: %w", rootdir, err)
			}
			return nil, fmt.Errorf("%v is not a directory", rootdir)
		}
	}

	if versioningdirAbs != "" {
		fmt.Println("Bucket versioning enabled with directory:", versioningdirAbs)
	}

	if sseKeys != nil {
		fmt.Println("Server side encryption enabled with keys:", strings.Join(sseKeys.Keys().IDs(), ", "))
	}

	if sidecardirAbs != "" {
		fmt.Println("Using sidecar directory for metadata:", sidecardirAbs)
		// Sidecar metadata is stored at the object path before the object's
		// data is published, so only the publish lock keeps an object's
		// data and metadata in step.
		if objectLockMode == ObjectLockModeLocal || objectLockMode == ObjectLockModeNone {
			fmt.Printf("Warning: --sidecar with --object-lock-mode %v only serializes object publishes within this gateway: "+
				"gateways sharing the filesystem can leave an object's data and metadata out of step, "+
				"use flock or fcntl on a filesystem whose locks exclude across nodes\n", objectLockMode)
		}
	}

	// A gateway that is not root can only chown a file to an account whose
	// uid/gid it already has, so --chuid/--chgid either do nothing or fail
	// every write for every other account. That is a configuration mistake
	// worth naming at startup rather than one InternalError per request, but
	// it is not fatal: the process may hold CAP_CHOWN without being root, and
	// a setup where every account shares the gateway's own uid/gid is a
	// legitimate no-op.
	euid, egid := os.Geteuid(), os.Getegid()
	if (opts.ChownUID || opts.ChownGID) && euid != 0 {
		fmt.Printf("Warning: --chuid/--chgid requested, but the gateway runs as euid %v/egid %v: "+
			"writes for any account with a different uid/gid will fail unless this process can chown\n",
			euid, egid)
	}

	// Without O_TMPFILE the temporary file of a new object is made in the
	// bucket's metadata directory, where no default ACL applies to it.
	inheritDefaultACL := opts.InheritDefaultACL
	if inheritDefaultACL && (opts.ForceNoTmpFile || runtime.GOOS != "linux") {
		fmt.Println("Warning: --inherit-default-acl has no effect with --disableotmp or outside Linux")
		inheritDefaultACL = false
	}

	newDirPerm := defaultNewDirPerm
	if opts.newDirPermSet {
		newDirPerm = opts.NewDirPerm.Perm()
	}
	newFilePerm := defaultNewFilePerm
	if opts.newFilePermSet {
		newFilePerm = opts.NewFilePerm.Perm()
	}

	p := &Posix{
		meta:                 partETagsMeta{ms},
		rootfd:               f,
		rootdir:              rootdirAbs,
		pathRoot:             pathRoot,
		euid:                 euid,
		egid:                 egid,
		chownuid:             opts.ChownUID,
		chowngid:             opts.ChownGID,
		bucketlinks:          opts.BucketLinks,
		outsideLinks:         opts.AllowOutsideSymlinks,
		versioningDir:        versioningdirAbs,
		newDirPerm:           newDirPerm,
		newFilePerm:          newFilePerm,
		forceNoTmpFile:       opts.ForceNoTmpFile,
		inheritDefaultACL:    inheritDefaultACL,
		fsync:                opts.Fsync,
		forceNoCopyFileRange: opts.ForceNoCopyFileRange,
		objectLockMode:       objectLockMode,
		enableODirect:        opts.EnableODirect,
		validateBucketName:   opts.ValidateBucketNames,
		encodeKeys:           encodeKeysDefault,
		actionLimiter:        semaphore.NewWeighted(int64(concurrencyOrDefault(opts.Concurrency))),
		copyObjectThreshold:  opts.CopyObjectThreshold,
		defaultEtag:          opts.DefaultEtag,
		detectStaleEtag:      opts.DetectStaleEtag,
		ioBufferSize:         ioBufferSize,
		ioBufferPool: sync.Pool{New: func() any {
			b := alignedBuffer(ioBufferSize)
			return &b
		}},
		dataIntegrityEtag: opts.DataIntegrityEtag,
		sseKeys:           sseKeys,
		kms:               kmsKeys,
		skipDirs:          skipDirs,
		objLockSlots:      newObjLockSlots(),
	}
	if err := p.verifyObjectLockMode(); err != nil {
		p.Shutdown()
		return nil, err
	}
	return p, nil
}

// BucketPath returns the filesystem path of the bucket directory: the bucket
// name itself by default (the process working directory is the root
// directory), or the absolute path under the root with
// PosixOpts.AbsolutePaths.
//
// The versioning code passes the absolute path of a bucket's versioning
// directory where a bucket name is expected, and the metadata storer accepts
// the same substitution; an absolute bucket is therefore returned as given.
func (p *Posix) BucketPath(bucket string) string {
	if p.pathRoot == "" || filepath.IsAbs(bucket) {
		return bucket
	}
	return filepath.Join(p.pathRoot, bucket)
}

// rootPath returns the filesystem path of the root directory in the form
// BucketPath builds bucket paths from.
func (p *Posix) rootPath() string {
	if p.pathRoot == "" {
		return "."
	}
	return p.pathRoot
}

// ObjectPath returns the filesystem path of object within bucket. object is
// any path relative to the bucket directory: an object key, a multipart
// upload's temporary directory, or a part file within one.
func (p *Posix) ObjectPath(bucket, object string) string {
	return filepath.Join(p.BucketPath(bucket), object)
}

// concurrencyOrDefault returns n if it is positive, otherwise defaultConcurrency.
func concurrencyOrDefault(n int) int {
	if n > 0 {
		return n
	}
	return defaultConcurrency
}

func ioBufferSizeOrDefault(n int) int {
	if n > 0 {
		return n
	}
	return defaultIOBufferSize
}

func (p *Posix) getIOBuffer() []byte {
	bp, ok := p.ioBufferPool.Get().(*[]byte)
	if !ok || bp == nil || cap(*bp) < p.ioBufferSize {
		return alignedBuffer(p.ioBufferSize)
	}
	return (*bp)[:p.ioBufferSize]
}

func (p *Posix) putIOBuffer(b []byte) {
	if b == nil {
		return
	}
	if cap(b) < p.ioBufferSize {
		return
	}
	b = b[:p.ioBufferSize]
	p.ioBufferPool.Put(&b)
}

func validateSubDir(root, dir string) (string, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("get absolute path of %v: %w",
			dir, err)
	}

	vDir, err := os.Stat(absDir)
	if err != nil {
		return "", fmt.Errorf("stat %q: %w", absDir, err)
	}

	if !vDir.IsDir() {
		return "", fmt.Errorf("path %q is not a directory", absDir)
	}

	if err := CheckDirsNotNested(root, absDir); err != nil {
		return "", err
	}

	return absDir, nil
}

// ErrDirsNested is returned when the gateway root directory and an auxiliary
// directory (sidecar or versioning) are the same, or one is inside the other.
var ErrDirsNested = errors.New("must not be the same as, inside, or contain the root directory")

// CheckDirsNotNested returns an error wrapping ErrDirsNested if root and dir
// are equal or one contains the other. Both must exist, because symlinks are
// resolved first so that a symlinked path segment cannot hide the nesting.
func CheckDirsNotNested(root, dir string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("get absolute path of %v: %w", root, err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("get absolute path of %v: %w", dir, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return fmt.Errorf("resolve root directory %q: %w", absRoot, err)
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", absDir, err)
	}

	if isWithin(realDir, realRoot) || isWithin(realRoot, realDir) {
		return fmt.Errorf("%v %w %v", dir, ErrDirsNested, root)
	}
	return nil
}

// isWithin reports whether child is parent or below it. Directories are compared
// by file identity rather than by name, so that a different spelling of the same
// directory (case-insensitive filesystem, bind mount) is still detected.
func isWithin(child, parent string) bool {
	pfi, err := os.Stat(parent)
	if err != nil {
		return false
	}
	for d := child; ; d = filepath.Dir(d) {
		if fi, err := os.Stat(d); err == nil && os.SameFile(fi, pfi) {
			return true
		}
		if filepath.Dir(d) == d {
			return false
		}
	}
}

func (p *Posix) Shutdown() {
	p.rootfd.Close()
}

func (p *Posix) String() string {
	return "Posix Gateway"
}

// define a private key type
type ctxKey int

const (
	ctxKeyNoAcquireSlot ctxKey = iota
)

// withCtxNoSlot is a context wrapper with ctxKeyNoAcquireSlot key
func withCtxNoSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyNoAcquireSlot, struct{}{})
}

// acquireActionSlot reserves a concurrency slot for an action
// it blocks until a slot is available or the context is canceled.
// On success, it returns a releaser that must be called to free the slot.
// If ctxKeyNoAcquireSlot is set in the context, the limiter is bypassed
// and a no-op releaser is returned.
func (p *Posix) acquireActionSlot(ctx context.Context) (func(), error) {
	// if no acquire lock is set, do not reserve a slot
	// and return a blank releaser
	val := ctx.Value(ctxKeyNoAcquireSlot)
	if val != nil {
		return func() {}, nil
	}

	if err := p.actionLimiter.Acquire(ctx, 1); err != nil {
		return nil, err
	}

	return func() {
		p.actionLimiter.Release(1)
	}, nil
}

// returns the versioning state
func (p *Posix) versioningEnabled() bool {
	return p.versioningDir != ""
}

// validateVersionId checks if the input versionId is 'ulid' compatible
func (p *Posix) validateVersionId(versionId string) error {
	if versionId == "" || versionId == "null" {
		return nil
	}
	_, err := ulid.Parse(versionId)
	if err != nil {
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
	}
	return nil
}

// ValidateObjectKey returns ReservedObjectKey if key can't name an object of
// bucket, and AccessDenied if it resolves through a symlink that leads
// outside of bucket. Backends built on Posix that add their own object entry
// points must check keys with it before resolving them to paths.
func (p *Posix) ValidateObjectKey(bucket, key string) error {
	return p.validateObjectName(bucket, p.encodeKey(key))
}

// validateObjectName returns ReservedObjectKey if object, an object path
// relative to the bucket directory, resolves to MetaTmpDir or a path in it.
// The gateway stages multipart uploads and temporary files there, so a key
// resolving there would read and replace the files of other clients' uploads.
// The path is resolved like ObjectPath resolves it, so that "./", "x/../" and
// repeated slashes don't hide the directory, and its name is matched ignoring
// case, like case-insensitive file systems match it.
//
// It also returns ReservedObjectKey if a directory in the path, at any depth,
// is named in PosixOpts.ExcludeDirs. The listings never show objects there,
// and on ZFS the .zfs directory would otherwise expose snapshot contents
// under keys that bucket policies on the live keys don't cover. A file with
// an excluded name is still a valid object, as the listings report it.
//
// It returns AccessDenied if the path resolves through a symlink that leads
// outside of the bucket directory, unless PosixOpts.AllowOutsideSymlinks is
// set. The file the key names is then not in the bucket: it may belong to
// another bucket, or be any file on the host the gateway process can open.
func (p *Posix) validateObjectName(bucket, object string) error {
	rel, err := filepath.Rel(p.BucketPath(bucket), p.ObjectPath(bucket, object))
	if err != nil {
		return fmt.Errorf("resolve object path: %w", err)
	}
	rel = filepath.ToSlash(rel)
	dir, _, _ := strings.Cut(rel, "/")
	if strings.EqualFold(dir, MetaTmpDir) {
		return s3err.GetAPIError(s3err.ErrReservedObjectKey)
	}
	if p.inExcludedDir(rel, strings.HasSuffix(object, "/")) {
		return s3err.GetAPIError(s3err.ErrExcludedObjectKey)
	}
	if !p.resolvesInBucket(bucket, rel) {
		return s3err.GetAPIError(s3err.ErrOutsideSymlinkObjectKey)
	}
	return nil
}

// inExcludedDir reports whether a directory in rel, a slash-separated path
// relative to the bucket directory, is named in PosixOpts.ExcludeDirs. The
// last element of rel is a directory only when isDir is set, as it is for
// the key of a directory object.
func (p *Posix) inExcludedDir(rel string, isDir bool) bool {
	if len(p.skipDirs.Any) == 0 {
		return false
	}
	dirs := strings.Split(rel, "/")
	if !isDir {
		dirs = dirs[:len(dirs)-1]
	}
	return slices.ContainsFunc(dirs, p.isExcludedName)
}

// isExcludedName reports whether name is named in PosixOpts.ExcludeDirs,
// ignoring case.
func (p *Posix) isExcludedName(name string) bool {
	return slices.ContainsFunc(p.skipDirs.Any, func(excluded string) bool {
		return strings.EqualFold(name, excluded)
	})
}

// DoesBucketExist returns NoSuchBucket unless bucket names a bucket. Backends
// built on Posix that add their own entry points must check buckets with it
// rather than stat the bucket path themselves.
func (p *Posix) DoesBucketExist(bucket string) error {
	return p.doesBucketExist(bucket)
}

// doesBucketExist returns NoSuchBucket unless bucket names a directory under
// the root, or with bucketlinks a symlink to one: the entries
// listBucketFileInfos returns. The root of a dataset the gateway did not
// create may also hold regular files, symlinks and other entries; a request
// naming one of them fails like one naming a missing bucket instead of
// storing bucket metadata on it or building object paths through it.
func (p *Posix) doesBucketExist(bucket string) error {
	path := p.BucketPath(bucket)
	fi, err := os.Lstat(path)
	if err == nil && p.bucketlinks && fi.Mode()&fs.ModeSymlink != 0 {
		fi, err = os.Stat(path)
	}
	// a symlink loop never resolves to a directory
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if err != nil {
		return fmt.Errorf("stat bucket: %w", err)
	}
	if !fi.IsDir() {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}

	return nil
}

// doesBucketAndObjectExist checks that bucket exists, that object isn't
// reserved and, when versionId is empty, that object has a current version.
// A specific version is looked up once versionId is validated.
func (p *Posix) doesBucketAndObjectExist(bucket, object, versionId string) error {
	err := p.doesBucketExist(bucket)
	if err != nil {
		return err
	}
	err = p.validateObjectName(bucket, object)
	if err != nil {
		return err
	}
	if versionId != "" {
		return nil
	}

	_, _, err = p.objVersionAttrPath(bucket, object, "")
	return err
}

func (p *Posix) ListBuckets(ctx context.Context, input s3response.ListBucketsInput) (s3response.ListAllMyBucketsResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListAllMyBucketsResult{}, err
	}
	defer release()

	fis, err := listBucketFileInfos(p.rootPath(), p.bucketlinks)
	if err != nil {
		return s3response.ListAllMyBucketsResult{}, fmt.Errorf("listBucketFileInfos : %w", err)
	}

	var cToken string

	var buckets []s3response.ListAllMyBucketsEntry
	for _, fi := range fis {
		name := fi.Name()
		if !strings.HasPrefix(name, input.Prefix) {
			continue
		}

		if !utils.IsValidBucketName(name) || p.isExcludedName(name) {
			continue
		}

		if name <= input.ContinuationToken {
			continue
		}

		listed, err := p.isBucketListed(ctx, name, input)
		if err != nil {
			return s3response.ListAllMyBucketsResult{}, err
		}
		if !listed {
			continue
		}

		// The page is full and another bucket follows it, so the
		// listing continues after the page's last bucket. A page that
		// ends with the last listed bucket carries no token, as in S3.
		if len(buckets) == int(input.MaxBuckets) {
			cToken = buckets[len(buckets)-1].Name
			break
		}

		buckets = append(buckets, s3response.ListAllMyBucketsEntry{
			Name:         name,
			CreationDate: fi.ModTime(),
		})
	}

	return s3response.ListAllMyBucketsResult{
		Buckets: s3response.ListAllMyBucketsList{
			Bucket: buckets,
		},
		Owner: s3response.CanonicalUser{
			ID: input.Owner,
		},
		Prefix:            input.Prefix,
		ContinuationToken: cToken,
	}, nil
}

// isBucketListed reports whether ListBuckets lists bucket for input: every
// bucket for an admin, and otherwise each one owned by input.Owner or
// accepted by input.IsVisible. A bucket without an ACL is never listed to a
// non-admin.
func (p *Posix) isBucketListed(ctx context.Context, bucket string, input s3response.ListBucketsInput) (bool, error) {
	if input.IsAdmin {
		return true, nil
	}

	aclJSON, err := p.meta.RetrieveAttribute(nil, bucket, "", aclkey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get acl tag: %w", err)
	}

	acl, err := auth.ParseACL(aclJSON)
	if err != nil {
		return false, err
	}
	if acl.Owner == input.Owner {
		return true, nil
	}
	if input.IsVisible == nil {
		return false, nil
	}

	// The listing already holds an action slot, so a backend call made on
	// its behalf must not wait for another: enough concurrent listings
	// would otherwise take every slot and wait on each other.
	return input.IsVisible(withCtxNoSlot(ctx), bucket, aclJSON)
}

// IsBucketValid reports whether bucket may be used as a bucket name by this
// backend. Backends built on Posix that add their own entry points must check
// bucket names with it before building paths from them.
func (p *Posix) IsBucketValid(bucket string) bool {
	return p.isBucketValid(bucket)
}

func (p *Posix) isBucketValid(bucket string) bool {
	// Regardless of validation mode, a bucket name must name a single
	// directory entry under the root: "", "." and ".." would resolve to the
	// root or its parent (see BucketPath), a separator or an absolute path
	// would escape it. Callers that need the versioning directory pass it in
	// place of the bucket only after this check.
	if bucket == "" || bucket == "." || bucket == ".." || bucket == objLockDir ||
		filepath.IsAbs(bucket) || strings.ContainsRune(bucket, '/') ||
		strings.ContainsRune(bucket, os.PathSeparator) {
		return false
	}

	// An excluded directory at the root is no bucket either, even with
	// relaxed bucket names: on ZFS a bucket named .zfs at a dataset root
	// would serve snapshot contents through keys that have no excluded
	// element of their own.
	if p.isExcludedName(bucket) {
		return false
	}

	if !p.validateBucketName {
		return true
	}

	return backend.IsValidDirectoryName(bucket)
}

func (p *Posix) HeadBucket(ctx context.Context, input *s3.HeadBucketInput) (*s3.HeadBucketOutput, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if !p.isBucketValid(*input.Bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, *input.Bucket)
	}
	err = p.doesBucketExist(*input.Bucket)
	if err != nil {
		return nil, err
	}

	return &s3.HeadBucketOutput{}, nil
}

func (p *Posix) CreateBucket(ctx context.Context, input *s3.CreateBucketInput, acl []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	acct, ok := ctx.Value("bucket-owner").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	uid, gid, doChown := p.getChownIDs(acct)

	bucket := *input.Bucket

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	tagging, err := backend.ParseCreateBucketTags(input.CreateBucketConfiguration.Tags)
	if err != nil {
		return err
	}

	err = os.Mkdir(p.BucketPath(bucket), p.newDirPerm)
	if err != nil && os.IsExist(err) {
		// An existing entry that is not a bucket, such as a regular file at
		// the root of a preexisting dataset, still takes the name but has
		// no bucket metadata to consult.
		err := p.doesBucketExist(bucket)
		if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)) {
			return s3err.GetBucketErr(s3err.ErrBucketAlreadyExists, bucket)
		}
		if err != nil {
			return err
		}

		aclJSON, err := p.meta.RetrieveAttribute(nil, bucket, "", aclkey)
		if errors.Is(err, meta.ErrNoSuchKey) {
			// The directory already exists but has no gateway-managed acl
			// attribute, e.g. a preexisting directory on a dataset the
			// gateway was pointed at rather than one created via CreateBucket
			return s3err.GetBucketErr(s3err.ErrBucketAlreadyExists, bucket)
		}
		if err != nil {
			return fmt.Errorf("get bucket acl: %w", err)
		}

		acl, err := auth.ParseACL(aclJSON)
		if err != nil {
			return err
		}

		if acl.Owner == acct.Access {
			return s3err.GetBucketErr(s3err.ErrBucketAlreadyOwnedByYou, bucket)
		}
		return s3err.GetBucketErr(s3err.ErrBucketAlreadyExists, bucket)
	}
	if err != nil {
		if errors.Is(err, syscall.EROFS) {
			return s3err.GetAPIError(s3err.ErrMethodNotAllowed)
		}
		return fmt.Errorf("mkdir bucket: %w", err)
	}

	// The directory now exists but is not yet a usable bucket: until the acl
	// xattr below is stored, every request for this name — a retry of this
	// same CreateBucket included — fails with "get bucket acl: no such key",
	// and the name stays poisoned until someone removes the directory by
	// hand. Undo the mkdir on any failure from here on so the name stays
	// retryable.
	defer func() {
		if err == nil {
			return
		}
		p.removePartialBucket(bucket)
	}()

	if doChown {
		err = os.Chown(p.BucketPath(bucket), uid, gid)
		if err != nil {
			return p.chownErr(bucket, uid, gid, err)
		}
	}

	err = p.meta.StoreAttribute(nil, bucket, "", aclkey, acl)
	if err != nil {
		return fmt.Errorf("set acl: %w", err)
	}
	err = p.meta.StoreAttribute(nil, bucket, "", ownershipkey, []byte(input.ObjectOwnership))
	if err != nil {
		return fmt.Errorf("set ownership: %w", err)
	}
	if tagging != nil {
		tags, err := json.Marshal(tagging)
		if err != nil {
			return fmt.Errorf("marshal tags: %w", err)
		}
		err = p.meta.StoreAttribute(nil, bucket, "", tagHdr, tags)
		if err != nil {
			return fmt.Errorf("set tags: %w", err)
		}
	}

	if input.ObjectLockEnabledForBucket != nil && *input.ObjectLockEnabledForBucket {
		// First enable bucket versioning
		// Bucket versioning is enabled automatically with object lock
		if p.versioningEnabled() {
			err = p.PutBucketVersioning(withCtxNoSlot(ctx), bucket, types.BucketVersioningStatusEnabled)
			if err != nil {
				return err
			}
		}

		defaultLock := auth.BucketLockConfig{
			Enabled: true,
		}

		defaultLockParsed, err := json.Marshal(defaultLock)
		if err != nil {
			return fmt.Errorf("parse default bucket lock state: %w", err)
		}

		err = p.meta.StoreAttribute(nil, bucket, "", bucketLockKey, defaultLockParsed)
		if err != nil {
			return fmt.Errorf("set default bucket lock: %w", err)
		}
	}

	return nil
}

// removePartialBucket undoes a partially completed CreateBucket: the bucket
// directory, any metadata stored for it (which may live in a sidecar
// directory outside the bucket) and its versioning directory. Failures here
// are logged rather than returned — the caller is already failing with the
// error that matters, and reporting a cleanup failure instead would hide it.
func (p *Posix) removePartialBucket(bucket string) {
	if err := os.RemoveAll(p.BucketPath(bucket)); err != nil {
		debuglogger.Logf("failed to remove partially created bucket (%q): %v", bucket, err)
	}
	if err := p.meta.DeleteAttributes(bucket, ""); err != nil {
		debuglogger.Logf("failed to delete partially created bucket sidecar attributes (%q): %v", bucket, err)
	}
	if p.versioningEnabled() {
		err := os.RemoveAll(filepath.Join(p.versioningDir, bucket))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			debuglogger.Logf("failed to remove partially created bucket version directory (%q): %v", bucket, err)
		}
	}
}

// mkdirAll is backend.MkdirAll with this backend's directory permissions and
// the same chown annotation CreateBucket uses: an EPERM here is the
// --chuid/--chgid misconfiguration, not a filesystem problem. Only EPERM is
// rewritten, so callers matching on EROFS or ErrObjectParentIsFile are
// unaffected.
func (p *Posix) mkdirAll(path string, uid, gid int, doChown bool) error {
	err := backend.MkdirAll(path, uid, gid, doChown, p.newDirPerm)
	if doChown && errors.Is(err, syscall.EPERM) {
		return p.chownErr(path, uid, gid, err)
	}
	return err
}

// chownErr annotates a chown failure with the configuration that asked for
// it. EPERM is not transient here: an unprivileged gateway can never give a
// file away to another uid or to a group it is not in, so every write for
// that account fails the same way until the configuration changes. Name the
// flags and the process identity that make the request impossible rather
// than leaving a bare "operation not permitted" in the log.
func (p *Posix) chownErr(name string, uid, gid int, err error) error {
	// The errno is wrapped rather than the *fs.PathError it arrived in: the
	// PathError repeats a path this message already names, and errors.Is
	// still matches EPERM either way.
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.EPERM {
		return fmt.Errorf("chown %v to %v:%v: %w: --chuid/--chgid need a privileged gateway, but this one runs as euid %v/egid %v",
			name, uid, gid, errno, p.euid, p.egid)
	}
	return fmt.Errorf("chown %v: %w", name, err)
}

func (p *Posix) isBucketEmpty(bucket string) error {
	if p.versioningEnabled() {
		ents, err := os.ReadDir(filepath.Join(p.versioningDir, bucket))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("readdir bucket: %w", err)
		}
		if err == nil {
			if len(ents) == 1 && ents[0].Name() != MetaTmpDir {
				return s3err.GetBucketErr(s3err.ErrVersionedBucketNotEmpty, bucket)
			} else if len(ents) > 1 {
				return s3err.GetBucketErr(s3err.ErrVersionedBucketNotEmpty, bucket)
			}
		}
	}

	ents, err := os.ReadDir(p.BucketPath(bucket))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("readdir bucket: %w", err)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if len(ents) == 1 && ents[0].Name() != MetaTmpDir {
		return s3err.GetBucketErr(s3err.ErrBucketNotEmpty, bucket)
	} else if len(ents) > 1 {
		return s3err.GetBucketErr(s3err.ErrBucketNotEmpty, bucket)
	}

	return nil
}

func (p *Posix) DeleteBucket(ctx context.Context, bucket string) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}
	// Check if the bucket is empty
	err = p.isBucketEmpty(bucket)
	if err != nil {
		return err
	}

	// Remove the bucket
	err = os.RemoveAll(p.BucketPath(bucket))
	if err != nil {
		return fmt.Errorf("remove bucket: %w", err)
	}
	// Bucket data is already removed; a metadata cleanup failure orphans only
	// the sidecar directory, which is not user-visible. Log and continue rather
	// than returning an error that would mislead callers into thinking the
	// bucket still exists.
	if err = p.meta.DeleteAttributes(bucket, ""); err != nil {
		debuglogger.Logf("failed to delete bucket sidecar attributes (%q): %v", bucket, err)
	}
	p.otmpProbe.Delete(p.BucketPath(bucket))
	// Remove the bucket from versioning directory
	if p.versioningEnabled() {
		p.otmpProbe.Delete(filepath.Join(p.versioningDir, bucket))
		err = os.RemoveAll(filepath.Join(p.versioningDir, bucket))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove bucket version: %w", err)
		}
	}

	return nil
}

func (p *Posix) PutBucketOwnershipControls(ctx context.Context, bucket string, ownership types.ObjectOwnership) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	err = p.meta.StoreAttribute(nil, bucket, "", ownershipkey, []byte(ownership))
	if err != nil {
		return fmt.Errorf("set ownership: %w", err)
	}

	return nil
}
func (p *Posix) GetBucketOwnershipControls(ctx context.Context, bucket string) (types.ObjectOwnership, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	var ownship types.ObjectOwnership
	if !p.isBucketValid(bucket) {
		return ownship, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return ownship, err
	}

	ownership, err := p.meta.RetrieveAttribute(nil, bucket, "", ownershipkey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return ownship, s3err.GetBucketErr(s3err.ErrOwnershipControlsNotFound, bucket)
	}
	if err != nil {
		return ownship, fmt.Errorf("get bucket ownership status: %w", err)
	}

	return types.ObjectOwnership(ownership), nil
}
func (p *Posix) DeleteBucketOwnershipControls(ctx context.Context, bucket string) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	err = p.meta.DeleteAttribute(bucket, "", ownershipkey)
	if err != nil {
		if errors.Is(err, meta.ErrNoSuchKey) {
			return nil
		}

		return fmt.Errorf("delete ownership: %w", err)
	}

	return nil
}

func (p *Posix) PutBucketVersioning(ctx context.Context, bucket string, status types.BucketVersioningStatus) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	if !p.versioningEnabled() {
		return s3err.GetAPIError(s3err.ErrVersioningNotConfigured)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	// Store 1 bit for bucket versioning state
	var versioning []byte
	switch status {
	case types.BucketVersioningStatusEnabled:
		// '1' maps to 'Enabled'
		versioning = []byte{1}
	case types.BucketVersioningStatusSuspended:
		lockRaw, err := p.GetObjectLockConfiguration(withCtxNoSlot(ctx), bucket)
		if err != nil && !errors.Is(err, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)) {
			return err
		}
		if err == nil {
			lockStatus, err := auth.ParseBucketLockConfigurationOutput(lockRaw)
			if err != nil {
				return err
			}
			if lockStatus.ObjectLockEnabled == types.ObjectLockEnabledEnabled {
				return s3err.GetAPIError(s3err.ErrSuspendedVersioningNotAllowed)
			}
		}

		// '0' maps to 'Suspended'
		versioning = []byte{0}
	}

	err = p.meta.StoreAttribute(nil, bucket, "", versioningKey, versioning)
	if err != nil {
		return fmt.Errorf("set versioning: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketVersioning(ctx context.Context, bucket string) (s3response.GetBucketVersioningOutput, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.GetBucketVersioningOutput{}, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3response.GetBucketVersioningOutput{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return s3response.GetBucketVersioningOutput{}, err
	}

	if !p.versioningEnabled() {
		// No versioning directory is configured: report the bucket as
		// never-versioned (200 with an empty configuration) to match AWS,
		// instead of failing with VersioningNotConfigured. GUI clients
		// (S3 Browser, CloudBerry, ...) poll this API while browsing
		// buckets. PutBucketVersioning still rejects the request.
		return s3response.GetBucketVersioningOutput{}, nil
	}

	vData, err := p.meta.RetrieveAttribute(nil, bucket, "", versioningKey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return s3response.GetBucketVersioningOutput{}, nil
	} else if err != nil {
		return s3response.GetBucketVersioningOutput{}, fmt.Errorf("get bucket versioning config: %w", err)
	}

	enabled, suspended := types.BucketVersioningStatusEnabled, types.BucketVersioningStatusSuspended
	switch vData[0] {
	case 1:
		return s3response.GetBucketVersioningOutput{
			Status: &enabled,
		}, nil
	case 0:
		return s3response.GetBucketVersioningOutput{
			Status: &suspended,
		}, nil
	}

	return s3response.GetBucketVersioningOutput{}, nil
}

// Returns the specified bucket versioning status
func (p *Posix) getBucketVersioningStatus(ctx context.Context, bucket string) (types.BucketVersioningStatus, error) {
	res, err := p.GetBucketVersioning(withCtxNoSlot(ctx), bucket)
	if errors.Is(err, s3err.GetAPIError(s3err.ErrVersioningNotConfigured)) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	if res.Status == nil {
		return "", nil
	}

	return *res.Status, nil
}

// Checks if the given bucket versioning status is 'Enabled'
func (p *Posix) isBucketVersioningEnabled(s types.BucketVersioningStatus) bool {
	return s == types.BucketVersioningStatusEnabled
}

// Checks if the given bucket versioning status is 'Suspended'
func (p *Posix) isBucketVersioningSuspended(s types.BucketVersioningStatus) bool {
	return s == types.BucketVersioningStatusSuspended
}

// liveObjVersionId returns the version id to report for the current version
// of bucket/object, read from f when the caller has the object open so the
// id belongs to the same inode as the body. An object with no versionId
// attribute is the null version, but only a bucket with versioning
// configured has versions at all: in a bucket that was never versioned the
// object has no version id.
func (p *Posix) liveObjVersionId(ctx context.Context, f *os.File, bucket, object string) (string, error) {
	vId, err := p.meta.RetrieveAttribute(f, bucket, object, versionIdKey)
	if err == nil {
		return string(vId), nil
	}
	if IsEntryGone(err) {
		// the object was removed after the caller's stat
		return "", s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if !errors.Is(err, meta.ErrNoSuchKey) {
		return "", fmt.Errorf("get obj versionId: %w", err)
	}

	status, err := p.getBucketVersioningStatus(ctx, bucket)
	if err != nil {
		return "", fmt.Errorf("get bucket versioning status: %w", err)
	}
	if status == "" {
		return "", nil
	}

	return nullVersionId, nil
}

// Generates the object version path in the versioning directory
func (p *Posix) genObjVersionPath(bucket, key string) string {
	return filepath.Join(p.versioningDir, bucket, genObjVersionKey(key))
}

// Generates the versioning path for the given object key
func genObjVersionKey(key string) string {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(key)))

	return filepath.Join(sum[:2], sum[2:4], sum[4:6], sum)
}

// Removes the null versionId object from versioning directory
func (p *Posix) deleteNullVersionIdObject(bucket, key string) error {
	versionPath := filepath.Join(p.genObjVersionPath(bucket, key), nullVersionId)

	err := os.Remove(versionPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}

	_ = p.meta.DeleteAttributes(versionPath, "")
	return nil
}

// dirObjectAttrs are the attributes that make up the state of a directory
// object. The directory is kept across versions and is also the parent of
// other objects, so it may carry attributes that don't belong to the object:
// only these are copied into, restored from and cleared between versions.
// An attribute stored on objects must also be listed here.
var dirObjectAttrs = []string{
	etagkey,
	checksumsKey,
	etagStatKey,
	contentTypeHdr,
	contentEncHdr,
	contentLangHdr,
	contentDispHdr,
	cacheCtrlHdr,
	expiresHdr,
	websiteRedirectHdr,
	metadataHdr,
	tagHdr,
	objectLegalHoldKey,
	objectRetentionKey,
	versionIdKey,
	deleteMarkerKey,
	ssekey,
}

// isDirObject reports whether the directory at bucket/key is a directory
// object: only directories created with a put carry an etag
func (p *Posix) isDirObject(bucket, key string) (bool, error) {
	_, err := p.meta.RetrieveAttribute(nil, bucket, key, etagkey)
	if errors.Is(err, meta.ErrNoSuchKey) || errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get dir etag: %w", err)
	}
	return true, nil
}

// isLiveObject reports whether fi, the entry at the path of key, is the
// current version of key. A key and the same key with a trailing slash
// share one path and one set of attributes: a file there is the object of
// the key without the slash, a directory object the object of the key with
// it.
func (p *Posix) isLiveObject(fi os.FileInfo, bucket, key string) (bool, error) {
	if fi.IsDir() != strings.HasSuffix(key, "/") {
		return false, nil
	}
	if !fi.IsDir() {
		return true, nil
	}
	return p.isDirObject(bucket, key)
}

// statLiveObject returns the file info of the current version of key. An
// error matching fs.ErrNotExist is returned when key has no current
// version, including when the entry at its path is another key's object.
func (p *Posix) statLiveObject(bucket, key string) (os.FileInfo, error) {
	fi, err := os.Stat(p.ObjectPath(bucket, key))
	if isErrNotDir(err) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	isObj, err := p.isLiveObject(fi, bucket, key)
	if err != nil {
		return nil, err
	}
	if !isObj {
		return nil, fs.ErrNotExist
	}
	return fi, nil
}

// objVersionAttrPath returns the bucket and object that the attributes of
// the version versionId of key are stored at: key itself for its current
// version, an entry of the versioning directory for other versions. An
// empty versionId selects the current version, and NoSuchKey is returned if
// key has none.
func (p *Posix) objVersionAttrPath(bucket, key, versionId string) (string, string, error) {
	_, err := p.statLiveObject(bucket, key)
	if isErrNameTooLong(err) {
		return "", "", s3err.GetKeyTooLongErr(int64(len(key)), 1024)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", fmt.Errorf("stat object: %w", err)
	}
	isLive := err == nil

	if versionId == "" {
		if !isLive {
			return "", "", s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		return bucket, key, nil
	}

	if isLive {
		vId, err := p.meta.RetrieveAttribute(nil, bucket, key, versionIdKey)
		if errors.Is(err, meta.ErrNoSuchKey) {
			vId = []byte(nullVersionId)
		} else if err != nil {
			return "", "", fmt.Errorf("get obj versionId: %w", err)
		}
		if string(vId) == versionId {
			return bucket, key, nil
		}
	}

	return filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(key), versionId), nil
}

// clearDirObjectAttrs removes the directory object attributes, including
// legacy metadata attributes, from the directory at bucket/key. The etag is
// kept: it marks the directory as an object, so a failure before the new
// attributes are stored leaves the object and its versions visible.
func (p *Posix) clearDirObjectAttrs(bucket, key string) error {
	attrs, err := p.meta.ListAttributes(bucket, key)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("list object attributes: %w", err)
	}
	for _, attr := range attrs {
		if isValidMeta(attr) {
			err := p.meta.DeleteAttribute(bucket, key, attr)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return fmt.Errorf("remove %v attribute: %w", attr, err)
			}
		}
	}

	for _, attr := range dirObjectAttrs {
		if attr == etagkey {
			continue
		}
		err := p.meta.DeleteAttribute(bucket, key, attr)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %v attribute: %w", attr, err)
		}
	}
	return nil
}

// Creates a new copy(version) of an object in the versioning directory, and
// returns it. errObjectGone is returned, with no version created, when
// another request removes or replaces the object while it's copied: a
// deleted version isn't brought back.
func (p *Posix) createObjVersion(bucket, key string, size int64, acc auth.Account) (_ *archivedVersion, err error) {
	var versionPath string
	objPath := p.ObjectPath(bucket, key)
	sf, err := os.Open(objPath)
	if versionPathGone(objPath, err) {
		return nil, errObjectGone
	}
	if err != nil {
		return nil, err
	}
	defer sf.Close()

	var versionId string
	data, err := p.meta.RetrieveAttribute(sf, bucket, key, versionIdKey)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return nil, fmt.Errorf("get object versionId: %w", err)
	}
	if err == nil {
		versionId = string(data)
	} else {
		versionId = nullVersionId
	}

	// a directory object version is an empty file carrying the
	// directory object attributes
	isDir := strings.HasSuffix(key, "/")
	attrs := dirObjectAttrs
	if isDir {
		size = 0
		// store legacy metadata attributes as the metadata attribute
		p.loadObjectMetadata(sf, bucket, key)
	} else {
		attrs, err = p.meta.ListAttributes(bucket, key)
		if versionPathGone(objPath, err) {
			return nil, errObjectGone
		}
		if err != nil {
			return nil, fmt.Errorf("load object attributes: %w", err)
		}
	}

	versionBucketPath := filepath.Join(p.versioningDir, bucket)
	versioningKey := filepath.Join(genObjVersionKey(key), versionId)
	versionTmpPath := filepath.Join(versionBucketPath, MetaTmpDir)
	f, err := p.openTmpFile(versionTmpPath, versionBucketPath, versioningKey,
		size, acc, doFalloc, odirectNotAllowed)
	if err != nil {
		return nil, err
	}
	defer f.cleanup()

	originalMTime := time.Now()
	// The version gets its own recorded size and modification time once
	// it is published, unless the object was changed outside of the
	// gateway: it then keeps the ones recorded for the object, so that
	// it is stale too.
	srcStale := false
	srcInfo, serr := sf.Stat()
	if serr == nil {
		originalMTime = srcInfo.ModTime()
		srcStale = p.etagStale(sf, bucket, key, srcInfo)
	}

	if !isDir {
		// Prioritize copy_file_range for internal file-to-file version copies.
		_, err = io.Copy(f.File(), sf)
		if err != nil {
			return nil, err
		}
		// a change made outside of the gateway during the copy is in the
		// version: it keeps the object's record, so that it is stale
		if after, err := sf.Stat(); p.detectStaleEtag && serr == nil && err == nil && !sameObjectData(srcInfo, after) {
			srcStale = true
			originalMTime = after.ModTime()
		}
	}

	// the version keeps the last modified time of the object
	f.setModTime(originalMTime)

	versionPath = filepath.Join(versionBucketPath, versioningKey)

	err = backend.MkdirAll(filepath.Join(versionBucketPath, genObjVersionKey(key)), 0, 0, false, p.newDirPerm)
	if err != nil {
		return nil, err
	}
	defer func() {
		// an empty versioning directory left behind keeps the bucket
		// from being deleted
		if errors.Is(err, errObjectGone) {
			p.removeParents(versionBucketPath, versioningKey)
		}
	}()

	// Copy the object attributes(metadata)
	recordStat := false
	for _, attr := range attrs {
		if attr == etagStatKey && p.detectStaleEtag && !srcStale && !isDir {
			recordStat = true
			continue
		}
		data, err := p.meta.RetrieveAttribute(sf, bucket, key, attr)
		if errors.Is(err, meta.ErrNoSuchKey) {
			// not set on the directory object, or removed since it
			// was listed
			continue
		}
		if versionPathGone(objPath, err) {
			return nil, errObjectGone
		}
		if err != nil {
			return nil, fmt.Errorf("list %v attribute: %w", attr, err)
		}

		err = p.meta.StoreAttribute(f.File(), versionPath, "", attr, data)
		if err != nil {
			return nil, fmt.Errorf("store %v attribute: %w", attr, err)
		}
	}

	if versionId == nullVersionId {
		// the null version id doesn't sort with the ulid version ids, so
		// record its place in the version history: it's the current
		// version, which makes it newer than the versions already in the
		// versioning directory and older than any version created later
		prev, err := newestObjVersionId(filepath.Join(versionBucketPath, genObjVersionKey(key)))
		if err != nil {
			return nil, fmt.Errorf("get newest object version: %w", err)
		}
		err = p.meta.StoreAttribute(f.File(), versionPath, "", nullVersionPrevKey, []byte(prev))
		if err != nil {
			return nil, fmt.Errorf("store %v attribute: %w", nullVersionPrevKey, err)
		}
	}

	var etagfi fs.FileInfo
	if recordStat {
		etagfi, err = p.reserveEtagStat(f, versionPath, "")
		if err != nil {
			return nil, err
		}
	}
	// the copy, which is closed once it's linked
	fi, err := f.File().Stat()
	if err != nil {
		return nil, fmt.Errorf("stat tmp file: %w", err)
	}
	// the open file outlives a removal of the object
	if _, err := os.Lstat(objPath); versionPathGone(objPath, err) {
		return nil, errObjectGone
	}
	if err := f.link(); err != nil {
		return nil, err
	}
	// A version that another request deletes or replaces after the check
	// above isn't brought back: the copy is taken down again, unless
	// another request replaced it meanwhile.
	if p.archivedVersionChanged(bucket, key, objPath, versionId, srcInfo) {
		if cur, err := os.Lstat(versionPath); err == nil && os.SameFile(cur, fi) {
			gone, err := removeVersionFile(versionPath)
			if err == nil && !gone {
				_ = p.meta.DeleteAttributes(filepath.Dir(versionPath), versionId)
			}
		}
		return nil, errObjectGone
	}
	err = p.recordEtagStat(etagfi, versionPath, versionPath, "")
	if err != nil {
		// the object is not replaced, so it must not have a version yet
		_ = os.Remove(versionPath)
		return nil, err
	}

	return &archivedVersion{path: versionPath, fi: fi}, nil
}

// archivedVersionChanged reports whether versionId, the version of bucket/key
// that createObjVersion copied from the file it opened, srcInfo, stopped
// being the current version: the object was removed or replaced, or a
// directory object, which is kept across versions, has another version.
func (p *Posix) archivedVersionChanged(bucket, key, objPath, versionId string, srcInfo fs.FileInfo) bool {
	cur, err := os.Lstat(objPath)
	if err != nil {
		return versionPathGone(objPath, err)
	}
	if !strings.HasSuffix(key, "/") {
		return srcInfo != nil && !os.SameFile(cur, srcInfo)
	}
	isCurrent, err := p.isCurrentObjVersion(bucket, key, versionId)
	return err == nil && !isCurrent
}

// archivedVersion is a copy of the current version of an object that a write
// made in the versioning directory before it replaces the object
type archivedVersion struct {
	path string
	fi   fs.FileInfo
}

// discardArchivedVersion removes a, the copy of the current version of
// bucket/key that a write made before it failed to replace the object. The
// version is still the current one, and its copy would be listed along with
// it, and restored in its place when it's deleted. The write holds the
// publish lock, so no other write relies on the copy. It's kept when the
// version stopped being the current one meanwhile, as a delete of it may
// restore it from the copy, and when the write may have changed the version
// before it failed: the attributes of a file that are kept by path, not on
// the file, are replaced before the new file is published, and are only
// intact in the copy then.
func (p *Posix) discardArchivedVersion(bucket, key string, a *archivedVersion) {
	if a == nil || (!strings.HasSuffix(key, "/") && !p.metaOnFiles()) {
		return
	}
	versionId := filepath.Base(a.path)
	isCurrent, err := p.isCurrentObjVersion(bucket, key, versionId)
	if err != nil || !isCurrent {
		return
	}
	// another write may have made a copy of the version in its place
	fi, err := os.Lstat(a.path)
	if err != nil || !os.SameFile(fi, a.fi) {
		return
	}
	gone, err := removeVersionFile(a.path)
	if gone || err != nil {
		return
	}
	_ = p.meta.DeleteAttributes(filepath.Dir(a.path), versionId)
	p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(key), versionId))
}

func (p *Posix) ListObjectVersions(ctx context.Context, input *s3.ListObjectVersionsInput) (s3response.ListVersionsResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListVersionsResult{}, err
	}
	defer release()

	bucket := *input.Bucket
	var prefix, delim, keyMarker, versionIdMarker string
	var max int

	if !p.isBucketValid(bucket) {
		return s3response.ListVersionsResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	if input.Prefix != nil {
		prefix = *input.Prefix
	}
	if input.Delimiter != nil {
		delim = *input.Delimiter
	}
	if input.KeyMarker != nil {
		keyMarker = *input.KeyMarker
	}
	if input.VersionIdMarker != nil {
		versionIdMarker = *input.VersionIdMarker
	}
	if input.MaxKeys != nil {
		max = int(*input.MaxKeys)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return s3response.ListVersionsResult{}, err
	}

	results, err := backend.WalkVersions(ctx, p.bucketFS(bucket), prefix, delim, keyMarker, versionIdMarker, max,
		p.fileToObjVersions(bucket), p.skipDirs)
	if err != nil {
		return s3response.ListVersionsResult{}, fmt.Errorf("walk %v: %w", bucket, err)
	}

	return s3response.ListVersionsResult{
		CommonPrefixes:      results.CommonPrefixes,
		DeleteMarkers:       results.DelMarkers,
		Delimiter:           &delim,
		IsTruncated:         &results.Truncated,
		KeyMarker:           &keyMarker,
		MaxKeys:             input.MaxKeys,
		Name:                input.Bucket,
		NextKeyMarker:       backend.GetPtrFromString(results.NextMarker),
		NextVersionIdMarker: backend.GetPtrFromString(results.NextVersionIdMarker),
		Prefix:              &prefix,
		VersionIdMarker:     &versionIdMarker,
		Versions:            results.ObjectVersions,
	}, nil
}

func getBoolPtr(b bool) *bool {
	return &b
}

// ensureNotDeleteMarker return a `MethodNotAllowd` error
// if the provided object(version) is a delete marker
func (p *Posix) ensureNotDeleteMarker(bucket, object, versionId string) error {
	if !p.versioningEnabled() {
		return nil
	}

	// With path-based metadata backends (e.g. sidecar), RetrieveAttribute
	// returns ErrNoSuchKey whether the sidecar attribute is absent OR the
	// data file simply doesn't exist — the two cases are indistinguishable
	// from metadata alone.  Verify the data file directly so callers
	// receive the correct NoSuchVersion / NoSuchKey error.
	if _, statErr := os.Stat(p.ObjectPath(bucket, object)); errors.Is(statErr, fs.ErrNotExist) || isErrNotDir(statErr) {
		if versionId != "" {
			return s3err.GetAPIError(s3err.ErrNoSuchVersion)
		}
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	_, err := p.meta.RetrieveAttribute(nil, bucket, object, deleteMarkerKey)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return s3err.GetNoSuchVersionErr(object, versionId)
		}
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get delete marker attr: %w", err)
	}

	return s3err.GetAPIError(s3err.ErrMethodNotAllowed)
}

// Check if the given object is a delete marker
func (p *Posix) isObjDeleteMarker(bucket, object string) (bool, error) {
	_, err := p.meta.RetrieveAttribute(nil, bucket, object, deleteMarkerKey)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		return false, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get object delete-marker: %w", err)
	}

	return true, nil
}

// currentDeleteMarkerVersionId returns the version id of the delete marker
// that the caller found to be the current version of object. A PUT can
// replace the marker after that check, and a version id read by path would
// then be the new object's: a response naming it as the delete marker
// could make a client delete the live object. So the marker is checked again
// and its version id read on one open file. A marker removed or replaced in
// between gives NoSuchKey. A directory object has no open file, so its
// attributes are read by path.
func (p *Posix) currentDeleteMarkerVersionId(ctx context.Context, bucket, object string) (string, error) {
	var f *os.File
	if !strings.HasSuffix(object, "/") {
		var err error
		f, err = openForRead(p.ObjectPath(bucket, object), false)
		if IsEntryGone(err) {
			return "", s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil {
			return "", fmt.Errorf("open delete marker: %w", err)
		}
		defer f.Close()
	}

	_, err := p.meta.RetrieveAttribute(f, bucket, object, deleteMarkerKey)
	if errors.Is(err, meta.ErrNoSuchKey) || IsEntryGone(err) {
		return "", s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return "", fmt.Errorf("get object delete-marker: %w", err)
	}

	return p.liveObjVersionId(ctx, f, bucket, object)
}

// checkCopySourceDeleteMarker rejects a copy whose source resolves to a
// delete marker: the key has no current version when the marker is the
// latest, and a marker named by version id holds no data to copy.
func (p *Posix) checkCopySourceDeleteMarker(bucket, object, versionId string) error {
	isDel, err := p.isObjDeleteMarker(bucket, object)
	if err != nil {
		return err
	}
	if !isDel {
		return nil
	}
	if versionId != "" {
		return s3err.GetAPIError(s3err.ErrCopySourceDeleteMarker)
	}

	return s3err.GetAPIError(s3err.ErrNoSuchKey)
}

// Converts the file to object version. Finds all the object versions,
// delete markers from the versioning directory and returns
func (p *Posix) fileToObjVersions(bucket string) backend.GetVersionsFunc {
	return func(path, versionIdMarker string, availableObjCount int, d fs.DirEntry) (*backend.ObjVersionFuncResult, error) {
		var objects []s3response.ObjectVersion
		var delMarkers []s3response.DeleteMarkerEntry
		var lastVersionId string
		pastVersionIdMarker := versionIdMarker == ""
		// result returns the listed versions. The listing is truncated
		// when a version is left out because the listing is full.
		result := func(truncated bool) *backend.ObjVersionFuncResult {
			return &backend.ObjVersionFuncResult{
				ObjectVersions:      objects,
				DelMarkers:          delMarkers,
				NextVersionIdMarker: lastVersionId,
				Truncated:           truncated,
			}
		}
		// a directory is listed under the key with the trailing slash
		key := path
		if d.IsDir() {
			key = path + "/"
		}
		// the walk is over the keys, the object is stored at the encoded key
		path = p.encodeKey(path)

		// get object info and fill out object data. An object removed
		// while it's read is left out, with its versions: the walk doesn't
		// find a key with no current version either.
		etagBytes, err := p.meta.RetrieveAttribute(nil, bucket, path, etagkey)
		if IsEntryGone(err) {
			return nil, backend.ErrSkipObj
		}
		if d.IsDir() && errors.Is(err, meta.ErrNoSuchKey) {
			// a directory is listed only if it's a directory object
			return nil, backend.ErrSkipObj
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get etag: %w", err)
		}
		// note: meta.ErrNoSuchKey will return etagBytes = []byte{}
		// so this will just set etag to "" if its not already set
		etag := string(etagBytes)

		// If the object doesn't have versionId, it's 'null'
		versionId := "null"
		versionIdBytes, err := p.meta.RetrieveAttribute(nil, bucket, path, versionIdKey)
		if err == nil {
			versionId = string(versionIdBytes)
		}
		// the version id marker is the version listed last, so the
		// listing continues with the version following it
		if !pastVersionIdMarker {
			pastVersionIdMarker = versionId == versionIdMarker
		} else {
			if availableObjCount == 0 {
				return result(true), nil
			}

			fi, err := d.Info()
			if IsEntryGone(err) {
				return nil, backend.ErrSkipObj
			}
			if err != nil {
				return nil, fmt.Errorf("get fileinfo: %w", err)
			}

			isDel, err := p.isObjDeleteMarker(bucket, path)
			if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) || IsEntryGone(err) {
				return nil, backend.ErrSkipObj
			}
			if err != nil {
				return nil, err
			}

			if isDel {
				delMarkers = append(delMarkers, s3response.DeleteMarkerEntry{
					IsLatest:     getBoolPtr(true),
					VersionId:    &versionId,
					LastModified: backend.GetTimePtr(fi.ModTime()),
					Key:          &key,
				})
			} else {
				// Retrieve checksum
				checksum, err := p.retrieveChecksums(nil, bucket, path)
				if IsEntryGone(err) {
					return nil, backend.ErrSkipObj
				}
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
					return nil, fmt.Errorf("get checksum: %w", err)
				}
				if e, sfi, stale := p.staleEntry(p.ObjectPath(bucket, path), bucket, path, fi); stale {
					etag, fi = e, sfi
					checksum = s3response.Checksum{}
				}
				size, err := p.objectSize(bucket, path, fi)
				if err != nil {
					return nil, backend.ErrSkipObj
				}

				objects = append(objects, s3response.ObjectVersion{
					ETag:              &etag,
					Key:               &key,
					LastModified:      backend.GetTimePtr(fi.ModTime()),
					Size:              &size,
					VersionId:         &versionId,
					IsLatest:          getBoolPtr(true),
					StorageClass:      types.ObjectVersionStorageClassStandard,
					ChecksumAlgorithm: []types.ChecksumAlgorithm{checksum.Algorithm},
					ChecksumType:      checksum.Type,
				})
			}

			availableObjCount--
			lastVersionId = versionId
		}

		if !p.versioningEnabled() {
			return result(false), nil
		}

		// List all the versions of the object in the versioning directory
		versionPath := p.genObjVersionPath(bucket, p.encodeKey(key))
		dirEnts, err := os.ReadDir(versionPath)
		if IsEntryGone(err) {
			return result(false), nil
		}
		if err != nil {
			return nil, fmt.Errorf("read version dir: %w", err)
		}

		if len(dirEnts) == 0 {
			return result(false), nil
		}

		// First find the null versionId object(if exists)
		// before starting the object versions listing
		var nullVersionIdObj *s3response.ObjectVersion
		var nullObjDelMarker *s3response.DeleteMarkerEntry
		var nullPos nullVersionPos
		nf, err := os.Stat(filepath.Join(versionPath, nullVersionId))
		if err != nil && !IsEntryGone(err) {
			return nil, err
		}
		// readNullVersion fills in nullPos and the null version, which is
		// left out of the listing when it's removed while being read
		readNullVersion := func() error {
			pos, err := p.getNullVersionPos(versionPath, nf)
			if IsEntryGone(err) {
				return nil
			}
			if err != nil {
				return err
			}
			nullPos = pos

			isDel, err := p.isObjDeleteMarker(versionPath, nullVersionId)
			if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) || IsEntryGone(err) {
				return nil
			}
			if err != nil {
				return err
			}

			// Check to see if the null versionId object is delete marker or not
			if isDel {
				nullObjDelMarker = &s3response.DeleteMarkerEntry{
					VersionId:    backend.GetPtrFromString("null"),
					LastModified: backend.GetTimePtr(nf.ModTime()),
					Key:          &key,
					IsLatest:     getBoolPtr(false),
				}
			} else {
				etagBytes, err := p.meta.RetrieveAttribute(nil, versionPath, nullVersionId, etagkey)
				if IsEntryGone(err) {
					return nil
				}
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
					return fmt.Errorf("get etag: %w", err)
				}
				// note: meta.ErrNoSuchKey will return etagBytes = []byte{}
				// so this will just set etag to "" if its not already set
				etag := string(etagBytes)
				// Retrieve checksum
				checksum, err := p.retrieveChecksums(nil, versionPath, nullVersionId)
				if IsEntryGone(err) {
					return nil
				}
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
					return fmt.Errorf("get checksum: %w", err)
				}
				// the version holds the content of the object when it was
				// archived, which may have been changed outside of the gateway
				if e, sfi, stale := p.staleEntry(filepath.Join(versionPath, nullVersionId), versionPath, nullVersionId, nf); stale {
					etag, nf = e, sfi
					checksum = s3response.Checksum{}
				}
				size, err := p.objectSize(versionPath, nullVersionId, nf)
				if err != nil {
					return nil
				}

				nullVersionIdObj = &s3response.ObjectVersion{
					ETag:         &etag,
					Key:          &key,
					LastModified: backend.GetTimePtr(nf.ModTime()),
					Size:         &size,
					VersionId:    backend.GetPtrFromString("null"),
					IsLatest:     getBoolPtr(false),
					StorageClass: types.ObjectVersionStorageClassStandard,
					ChecksumAlgorithm: []types.ChecksumAlgorithm{
						checksum.Algorithm,
					},
					ChecksumType: checksum.Type,
				}
			}
			return nil
		}
		if err == nil {
			if err := readNullVersion(); err != nil {
				return nil, err
			}
		}

		isNullVersionIdObjFound := nullVersionIdObj != nil || nullObjDelMarker != nil
		isNullVersionIdObjAdded := false

		// addNullVersion lists the null version at its place in the
		// version history, or continues the listing after it when it's
		// the version id marker. It returns the truncated result when
		// the listing is full before the null version.
		addNullVersion := func() *backend.ObjVersionFuncResult {
			isNullVersionIdObjAdded = true
			if !pastVersionIdMarker {
				pastVersionIdMarker = versionIdMarker == nullVersionId
				return nil
			}
			if availableObjCount == 0 {
				return result(true)
			}

			if nullVersionIdObj != nil {
				objects = append(objects, *nullVersionIdObj)
			}
			if nullObjDelMarker != nil {
				delMarkers = append(delMarkers, *nullObjDelMarker)
			}

			availableObjCount--
			lastVersionId = nullVersionId
			return nil
		}

		for _, dEntry := range slices.Backward(dirEnts) {

			// Skip the null versionId object to not
			// break the object versions list
			if dEntry.Name() == nullVersionId {
				continue
			}

			f, err := dEntry.Info()
			if IsEntryGone(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("get fileinfo: %w", err)
			}

			// If the null versionId object is found, first push it
			// by checking its place in the version history, then
			// continue the adding
			if isNullVersionIdObjFound && !isNullVersionIdObjAdded && nullPos.isNewerThan(f) {
				if res := addNullVersion(); res != nil {
					return res, nil
				}
			}
			versionId := f.Name()

			if !pastVersionIdMarker {
				pastVersionIdMarker = versionId == versionIdMarker
				continue
			}
			if availableObjCount == 0 {
				return result(true), nil
			}

			etagBytes, err := p.meta.RetrieveAttribute(nil, versionPath, versionId, etagkey)
			if IsEntryGone(err) {
				continue
			}
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return nil, fmt.Errorf("get etag: %w", err)
			}
			// note: meta.ErrNoSuchKey will return etagBytes = []byte{}
			// so this will just set etag to "" if its not already set
			etag := string(etagBytes)

			isDel, err := p.isObjDeleteMarker(versionPath, versionId)
			if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) || IsEntryGone(err) {
				continue
			}
			if err != nil {
				return nil, err
			}

			if isDel {
				delMarkers = append(delMarkers, s3response.DeleteMarkerEntry{
					VersionId:    &versionId,
					LastModified: backend.GetTimePtr(f.ModTime()),
					Key:          &key,
					IsLatest:     getBoolPtr(false),
				})
			} else {
				// Retrieve checksum
				checksum, err := p.retrieveChecksums(nil, versionPath, versionId)
				if IsEntryGone(err) {
					continue
				}
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
					return nil, fmt.Errorf("get checksum: %w", err)
				}
				if e, sfi, stale := p.staleEntry(filepath.Join(versionPath, versionId), versionPath, versionId, f); stale {
					etag, f = e, sfi
					checksum = s3response.Checksum{}
				}
				size, err := p.objectSize(versionPath, versionId, f)
				if err != nil {
					continue
				}
				objects = append(objects, s3response.ObjectVersion{
					ETag:              &etag,
					Key:               &key,
					LastModified:      backend.GetTimePtr(f.ModTime()),
					Size:              &size,
					VersionId:         &versionId,
					IsLatest:          getBoolPtr(false),
					StorageClass:      types.ObjectVersionStorageClassStandard,
					ChecksumAlgorithm: []types.ChecksumAlgorithm{checksum.Algorithm},
					ChecksumType:      checksum.Type,
				})
			}

			availableObjCount--
			lastVersionId = versionId
		}

		// If null versionId object is found but not yet pushed,
		// push it after the listing, as it's the oldest object version
		if isNullVersionIdObjFound && !isNullVersionIdObjAdded {
			if res := addNullVersion(); res != nil {
				return res, nil
			}
		}

		return result(false), nil
	}
}

func (p *Posix) CreateMultipartUpload(ctx context.Context, mpu s3response.CreateMultipartUploadInput) (_ s3response.InitiateMultipartUploadResult, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(mpu.SSECustomerAlgorithm, mpu.SSECustomerKey, mpu.SSECustomerKeyMD5) {
		return s3response.InitiateMultipartUploadResult{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.InitiateMultipartUploadResult{}, err
	}
	defer release()

	if mpu.Key == nil {
		return s3response.InitiateMultipartUploadResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	bucket := *mpu.Bucket
	object := *mpu.Key

	if !p.isBucketValid(bucket) {
		return s3response.InitiateMultipartUploadResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return s3response.InitiateMultipartUploadResult{}, err
	}

	err = p.ValidateObjectKey(bucket, object)
	if err != nil {
		return s3response.InitiateMultipartUploadResult{}, err
	}

	if strings.HasSuffix(*mpu.Key, "/") {
		// directory objects can't be uploaded with multipart uploads
		// because posix directories can't contain data
		return s3response.InitiateMultipartUploadResult{}, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
	}

	// parse object tags
	tags, err := backend.ParseObjectTags(getString(mpu.Tagging))
	if err != nil {
		return s3response.InitiateMultipartUploadResult{}, err
	}

	dataKey, err := p.newDataKey(bucket, object, encryptionRequest{
		algorithm:   mpu.ServerSideEncryption,
		customerKey: mpu.SSECustomerKey,
		kmsKeyID:    mpu.SSEKMSKeyId,
		kmsContext:  mpu.SSEKMSEncryptionContext,
		bucketKey:   mpu.BucketKeyEnabled,
	})
	if err != nil {
		return s3response.InitiateMultipartUploadResult{}, err
	}

	// generate random uuid for upload id
	uploadID := uuid.New().String()
	// hash object name for multipart container
	objNameSum := sha256.Sum256([]byte(*mpu.Key))
	// multiple uploads for same object name allowed,
	// they will all go into the same hashed name directory
	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", objNameSum))
	tmppath := p.ObjectPath(bucket, objdir)
	// the unique upload id is a directory for all of the parts
	// associated with this specific multipart upload
	err = backend.MkdirAll(filepath.Join(tmppath, uploadID), 0, 0, false, p.newDirPerm)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			return s3response.InitiateMultipartUploadResult{}, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			return s3response.InitiateMultipartUploadResult{}, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return s3response.InitiateMultipartUploadResult{}, fmt.Errorf("create upload temp dir: %w", err)
	}

	// set an attribute with the original object name so that we can
	// map the hashed name back to the original object name
	err = p.meta.StoreAttribute(nil, bucket, objdir, onameAttr, []byte(object))
	if err != nil {
		// if we fail, cleanup the container directories
		// but ignore errors because there might still be
		// other uploads for the same object name outstanding
		_ = p.removeUpload(bucket, object, uploadID)
		return s3response.InitiateMultipartUploadResult{}, fmt.Errorf("set name attr for upload: %w", err)
	}

	// set object tagging
	if tags != nil {
		err := p.storeObjectTags(nil, bucket, filepath.Join(objdir, uploadID), tags)
		if err != nil {
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, err
		}
	}

	err = p.storeObjectMetaProperties(nil, bucket, filepath.Join(objdir, uploadID),
		metaProperties{
			ContentType:             mpu.ContentType,
			ContentEncoding:         mpu.ContentEncoding,
			ContentDisposition:      mpu.ContentDisposition,
			ContentLanguage:         mpu.ContentLanguage,
			CacheControl:            mpu.CacheControl,
			Expires:                 mpu.Expires,
			WebsiteRedirectLocation: mpu.WebsiteRedirectLocation,
			Metadata:                mpu.Metadata,
		})
	if err != nil {
		// cleanup object if returning error
		_ = p.removeUpload(bucket, object, uploadID)
		return s3response.InitiateMultipartUploadResult{}, err
	}

	// every part is encrypted with the data key of the object
	err = p.storeEncryption(nil, bucket, filepath.Join(objdir, uploadID), dataKey.Envelope(), 0, 0)
	if err != nil {
		// cleanup object if returning error
		_ = p.removeUpload(bucket, object, uploadID)
		return s3response.InitiateMultipartUploadResult{}, err
	}

	// set object legal hold
	if mpu.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn {
		err := p.isBucketObjectLockEnabled(bucket)
		if err == nil {
			err = p.meta.StoreAttribute(nil, bucket, filepath.Join(objdir, uploadID), objectLegalHoldKey, []byte{1})
		}
		if err != nil {
			if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
				err = s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
			}
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, err
		}
	}

	// Set object retention
	if mpu.ObjectLockMode != "" {
		retention := types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionMode(mpu.ObjectLockMode),
			RetainUntilDate: mpu.ObjectLockRetainUntilDate,
		}
		retParsed, err := json.Marshal(retention)
		if err != nil {
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, fmt.Errorf("parse object lock retention: %w", err)
		}
		err = p.isBucketObjectLockEnabled(bucket)
		if err == nil {
			err = p.meta.StoreAttribute(nil, bucket, filepath.Join(objdir, uploadID), objectRetentionKey, retParsed)
		}
		if err != nil {
			if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
				err = s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
			}
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, err
		}
	}

	// An upload without Object Lock parameters of its own gets the retention
	// of the bucket's default rule as of now: a rule set or removed later
	// changes neither the object's retention nor what the upload's parts
	// need.
	lockParams := mpu.ObjectLockLegalHoldStatus != "" || mpu.ObjectLockMode != ""
	if !lockParams {
		retention, err := p.bucketDefaultRetention(bucket)
		if err == nil && retention != nil {
			lockParams = true
			err = p.meta.StoreAttribute(nil, bucket, filepath.Join(objdir, uploadID), objectRetentionKey, retention)
		}
		if err != nil {
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, err
		}
	}

	// Mark an upload with Object Lock parameters, so that each of its parts
	// is required to carry an integrity check.
	if lockParams {
		err := p.meta.StoreAttribute(nil, bucket, filepath.Join(objdir, uploadID), mpObjectLockKey, []byte{1})
		if err != nil {
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, fmt.Errorf("store mp object lock: %w", err)
		}
	}

	// Set object checksum algorithm
	if mpu.ChecksumAlgorithm != "" {
		err := p.storeChecksums(nil, bucket, filepath.Join(objdir, uploadID), s3response.Checksum{
			Algorithm: mpu.ChecksumAlgorithm,
			Type:      mpu.ChecksumType,
		})
		if err != nil {
			// cleanup object if returning error
			_ = p.removeUpload(bucket, object, uploadID)
			return s3response.InitiateMultipartUploadResult{}, fmt.Errorf("store mp checksum algorithm: %w", err)
		}
	}

	return s3response.InitiateMultipartUploadResult{
		Bucket:   bucket,
		Key:      object,
		UploadId: uploadID,

		ServerSideEncryption:    dataKey.Envelope().ServerSideEncryption(),
		SSEKMSKeyId:             dataKey.Envelope().ReportedKMSKeyID(),
		SSEKMSEncryptionContext: dataKey.Envelope().ReportedKMSContext(),
		BucketKeyEnabled:        dataKey.Envelope().ReportedBucketKey(),
		SSECustomerAlgorithm:    mpu.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       mpu.SSECustomerKeyMD5,
	}, nil
}

// getChownIDs returns the uid and gid that should be used for chowning
// the object to the account uid/gid. It also returns a boolean indicating
// if chowning is needed.
func (p *Posix) getChownIDs(acct auth.Account) (int, int, bool) {
	uid := p.euid
	gid := p.egid
	var needsChown bool
	if p.chownuid && acct.UserID != p.euid {
		uid = acct.UserID
		needsChown = true
	}
	if p.chowngid && acct.GroupID != p.egid {
		gid = acct.GroupID
		needsChown = true
	}

	return uid, gid, needsChown
}

func getPartChecksum(algo types.ChecksumAlgorithm, part types.CompletedPart) string {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return backend.GetStringFromPtr(part.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return backend.GetStringFromPtr(part.ChecksumCRC32C)
	case types.ChecksumAlgorithmSha1:
		return backend.GetStringFromPtr(part.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return backend.GetStringFromPtr(part.ChecksumSHA256)
	case types.ChecksumAlgorithmCrc64nvme:
		return backend.GetStringFromPtr(part.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha512:
		return backend.GetStringFromPtr(part.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return backend.GetStringFromPtr(part.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash64:
		return backend.GetStringFromPtr(part.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash3:
		return backend.GetStringFromPtr(part.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash128:
		return backend.GetStringFromPtr(part.ChecksumXXHASH128)
	default:
		return ""
	}
}

func setUploadPartChecksum(res *s3.UploadPartOutput, algo types.ChecksumAlgorithm, sum *string) {
	if sum == nil {
		return
	}

	switch algo {
	case types.ChecksumAlgorithmCrc32:
		res.ChecksumCRC32 = sum
	case types.ChecksumAlgorithmCrc32c:
		res.ChecksumCRC32C = sum
	case types.ChecksumAlgorithmSha1:
		res.ChecksumSHA1 = sum
	case types.ChecksumAlgorithmSha256:
		res.ChecksumSHA256 = sum
	case types.ChecksumAlgorithmCrc64nvme:
		res.ChecksumCRC64NVME = sum
	case types.ChecksumAlgorithmSha512:
		res.ChecksumSHA512 = sum
	case types.ChecksumAlgorithmMd5:
		res.ChecksumMD5 = sum
	case types.ChecksumAlgorithmXxhash64:
		res.ChecksumXXHASH64 = sum
	case types.ChecksumAlgorithmXxhash3:
		res.ChecksumXXHASH3 = sum
	case types.ChecksumAlgorithmXxhash128:
		res.ChecksumXXHASH128 = sum
	}
}

func (p *Posix) CompleteMultipartUpload(ctx context.Context, input *s3.CompleteMultipartUploadInput) (s3response.CompleteMultipartUploadResult, string, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.CompleteMultipartUploadResult{}, "", err
	}
	defer release()

	return p.CompleteMultipartUploadWithCopy(ctx, input, nil)
}

type onlyRead struct {
	io.Reader
}

// CustomCopyFunc implements copying/moving data from one file descriptor
// to another. The bool return signifies if function is idempotent. If true
// the system will allow clients to retry CompleteMultipartUpload. If
// false, then once a copy function is called successfully the upload will
// be completely aborted on any subsequent failure.
type CustomCopyFunc func(from *os.File, to *os.File) (bool, error)

func (p *Posix) CompleteMultipartUploadWithCopy(ctx context.Context, input *s3.CompleteMultipartUploadInput, customCopy CustomCopyFunc) (_ s3response.CompleteMultipartUploadResult, _ string, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return s3response.CompleteMultipartUploadResult{}, "", s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	res := s3response.CompleteMultipartUploadResult{}

	if input.Key == nil {
		return res, "", s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if input.UploadId == nil {
		return res, "", s3err.GetNoSuchUploadErr("")
	}
	if input.MultipartUpload == nil {
		return res, "", s3err.GetAPIError(s3err.ErrInvalidRequest)
	}

	bucket := *input.Bucket
	key := *input.Key
	object := p.encodeKey(key)
	uploadID := *input.UploadId
	parts := input.MultipartUpload.Parts

	if !p.isBucketValid(bucket) {
		return res, "", s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return res, "", err
	}

	err = p.validateObjectName(bucket, object)
	if err != nil {
		return res, "", err
	}

	if err := p.ValidateUploadID(uploadID); err != nil {
		return res, "", err
	}

	// Rename the upload directory to <uploadId><ETag> to claim the
	// processing slot. A concurrent call with the same uploadId will compute
	// the same ETag, so it will either find the directory still present (still
	// processing) or gone (already completed) and react accordingly.
	sum := sha256.Sum256([]byte(key))
	objdirFull := filepath.Join(p.BucketPath(bucket), MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	uploadIDDir := filepath.Join(objdirFull, uploadID)
	// Compute the default multipart ETag token used for claim naming.
	// In standard mode this is the S3-compatible multipart MD5 ETag; in
	// dataIntegrityEtag mode it may fall back to a deterministic claim token.
	multipartClaimToken, err := backend.ComputeMultipartETagFromPartETags(uploadID, parts)
	if err != nil {
		if !p.dataIntegrityEtag {
			return res, "", err
		}

		// dataIntegrityEtag allows non-MD5 multipart part ETags (for example,
		// "CRC64NVME-<checksum>"). In that mode, ComputeMultipartETagFromPartETags
		// cannot decode part ETags as hex MD5 bytes. Build a deterministic
		// claim token from part-number/etag pairs so concurrent complete calls
		// still contend on the same in-progress directory name.
		h := sha256.New()
		for _, part := range parts {
			if part.ETag == nil || part.PartNumber == nil {
				return res, "", s3err.GetAPIError(s3err.ErrMalformedXML)
			}
			_, _ = h.Write([]byte(strconv.FormatInt(int64(*part.PartNumber), 10)))
			_, _ = h.Write([]byte{':'})
			_, _ = h.Write([]byte(strings.Trim(*part.ETag, "\"")))
			_, _ = h.Write([]byte{';'})
		}
		multipartClaimToken = fmt.Sprintf("\"%x-%d\"", h.Sum(nil), len(parts))
	}
	activeUploadName := fmt.Sprintf("%s.%s%s", uploadID, strings.Trim(multipartClaimToken, "\""), inProgressSuffix)
	uploadIDInProgress := filepath.Join(objdirFull, activeUploadName)
	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))

	predictDataIntegrityFinalETag := func(uploadName string) (string, error) {
		envelope, err := p.loadEnvelope(bucket, filepath.Join(objdir, uploadName))
		if err != nil {
			return "", err
		}
		if envelope.OpaqueETag() {
			return multipartClaimToken, nil
		}

		checksums, err := p.retrieveChecksums(nil, bucket, filepath.Join(objdir, uploadName))
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return "", fmt.Errorf("get mp checksums: %w", err)
		}

		mpChecksumType := checksums.Type
		if checksums.Type == "" {
			checksums.Type = types.ChecksumTypeFullObject
			checksums.Algorithm = types.ChecksumAlgorithmCrc64nvme
		}

		var compositeChecksumRdr *utils.CompositeChecksumReader
		if checksums.Type == types.ChecksumTypeComposite {
			compositeChecksumRdr, err = utils.NewCompositeChecksumReader(utils.HashType(strings.ToLower(string(checksums.Algorithm))))
			if err != nil {
				return "", fmt.Errorf("initialize composite checksum reader: %w", err)
			}
		}

		var value string
		var composableCsum string
		for i, part := range parts {
			if part.PartNumber == nil || part.ETag == nil {
				return "", s3err.GetAPIError(s3err.ErrMalformedXML)
			}

			partObjPath := filepath.Join(objdir, uploadName, fmt.Sprintf("%v", *part.PartNumber))
			fi, err := os.Lstat(p.ObjectPath(bucket, partObjPath))
			if err != nil {
				return "", s3err.GetInvalidPartErr(uploadID, *part.PartNumber, backend.GetStringFromPtr(part.ETag))
			}

			switch checksums.Type {
			case types.ChecksumTypeFullObject:
				var pcs string
				if mpChecksumType != "" {
					pcs = getPartChecksum(checksums.Algorithm, part)
				} else {
					crc64nvme, err := p.meta.RetrieveAttribute(nil, bucket, partObjPath, partCrc64nvme)
					if err != nil {
						return "", fmt.Errorf("retrieve part internal crc64nvme: %w", err)
					}
					pcs = string(crc64nvme)
				}

				if i == 0 {
					composableCsum = pcs
				} else {
					size, err := p.objectSize(bucket, partObjPath, fi)
					if err != nil {
						return "", fmt.Errorf("get size of part %v: %w", *part.PartNumber, err)
					}
					composableCsum, err = utils.AddCRCChecksum(checksums.Algorithm, composableCsum, pcs, size)
					if err != nil {
						return "", fmt.Errorf("add part %v checksum: %w", *part.PartNumber, err)
					}
				}
			case types.ChecksumTypeComposite:
				if err := compositeChecksumRdr.Process(getPartChecksum(checksums.Algorithm, part)); err != nil {
					return "", fmt.Errorf("process %v part checksum: %w", *part.PartNumber, err)
				}
			}
		}

		switch checksums.Type {
		case types.ChecksumTypeComposite:
			value = fmt.Sprintf("%s-%v", compositeChecksumRdr.Sum(), len(parts))
		case types.ChecksumTypeFullObject:
			value = composableCsum
		}

		if checksums.Algorithm == "" || value == "" {
			return multipartClaimToken, nil
		}
		return fmt.Sprintf("\"%s-%s\"", strings.ToUpper(string(checksums.Algorithm)), value), nil
	}

	// A rename alone does not make the claim exclusive: FreeBSD looks up the
	// source and the target of a rename separately, and a rename whose source
	// and target are the same directory succeeds without doing anything. A
	// call that finds the upload directory before a concurrent call renames it
	// and the in-progress directory after would claim the slot as well. The
	// publish lock of the object keeps the claiming renames from overlapping.
	unlockClaim, err := p.lockObjectPublish(ctx, bucket, object)
	if err != nil {
		return res, "", err
	}
	err = os.Rename(uploadIDDir, uploadIDInProgress)
	unlockClaim()
	if errors.Is(err, fs.ErrNotExist) {
		// Another call already claimed this slot and is still assembling the object.
		if _, statErr := os.Stat(uploadIDInProgress); statErr == nil {
			etag := multipartClaimToken
			if p.dataIntegrityEtag {
				etag, err = predictDataIntegrityFinalETag(activeUploadName)
				if err != nil {
					return res, "", err
				}
			}
			envelope, err := p.completedEnvelope(bucket, filepath.Join(objdir, activeUploadName), input.SSECustomerKey)
			if err != nil {
				return res, "", err
			}
			// Still in progress — treat as success for idempotency.
			return s3response.CompleteMultipartUploadResult{
				Bucket: &bucket,
				ETag:   &etag,
				Key:    &key,

				ServerSideEncryption: envelope.ServerSideEncryption(),
				SSEKMSKeyId:          envelope.ReportedKMSKeyID(),
				BucketKeyEnabled:     envelope.ReportedBucketKey(),
				SSECustomerAlgorithm: envelope.CustomerAlgorithm(),
				SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
			}, "", nil
		}
		// Directory is gone: a completed upload is linked before its
		// in-progress directory is removed, so it is the object at this key
		// carrying this upload ID. No object, or an object written any other
		// way (a PutObject or another upload), means there is no such upload.
		// Multipart uploads are never created for keys with a trailing slash,
		// and a directory at the object path is the object of such a key.
		if strings.HasSuffix(object, "/") {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}
		fi, err := os.Stat(p.ObjectPath(bucket, object))
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}
		if isErrNameTooLong(err) {
			return res, "", s3err.GetKeyTooLongErr(int64(len(key)), 1024)
		}
		if err != nil {
			return res, "", fmt.Errorf("stat object: %w", err)
		}
		if fi.IsDir() {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}
		mpMetaBytes, err := p.meta.RetrieveAttribute(nil, bucket, object, mpMetaKey)
		if errors.Is(err, meta.ErrNoSuchKey) || errors.Is(err, fs.ErrNotExist) {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}
		if err != nil {
			return res, "", fmt.Errorf("get object multipart metadata: %w", err)
		}
		mpMeta, err := backend.UnmarshalMpUploadMetadata(mpMetaBytes, false)
		if err != nil {
			return res, "", fmt.Errorf("parse object multipart metadata: %w", err)
		}
		if mpMeta.UploadID != uploadID {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}

		etagBytes, err := p.meta.RetrieveAttribute(nil, bucket, object, etagkey)
		if err != nil {
			return res, "", fmt.Errorf("get object etag: %w", err)
		}
		etag := string(etagBytes)
		// A retry has to list the parts the upload was completed with. The
		// data integrity ETag is the object checksum rather than the ETag of
		// the parts, so only the upload ID is checked in that mode.
		if !p.dataIntegrityEtag && etag != multipartClaimToken {
			return res, "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
		}

		versionID, err := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return res, "", fmt.Errorf("get object version id: %w", err)
		}
		envelope, err := p.completedEnvelope(bucket, object, input.SSECustomerKey)
		if err != nil {
			return res, "", err
		}

		return s3response.CompleteMultipartUploadResult{
			Bucket: &bucket,
			ETag:   &etag,
			Key:    &key,

			ServerSideEncryption: envelope.ServerSideEncryption(),
			SSEKMSKeyId:          envelope.ReportedKMSKeyID(),
			BucketKeyEnabled:     envelope.ReportedBucketKey(),
			SSECustomerAlgorithm: envelope.CustomerAlgorithm(),
			SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
		}, string(versionID), nil
	}
	if err != nil {
		return res, "", fmt.Errorf("rename upload to etag dir: %w", err)
	}

	// Rename sidecar metadata to match the new data directory path.
	// For xattr this is a no-op since attributes follow the inode.
	metaObjDir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	oldMetaObj := filepath.Join(metaObjDir, uploadID)
	newMetaObj := filepath.Join(metaObjDir, activeUploadName)
	if err := p.meta.RenameObject(bucket, oldMetaObj, newMetaObj); err != nil {
		// Roll back the data directory rename so a future retry can succeed.
		if rbErr := os.Rename(uploadIDInProgress, uploadIDDir); rbErr != nil {
			debuglogger.Logf("rollback rename multipart upload dir (%q -> %q): %v", uploadIDInProgress, uploadIDDir, rbErr)
		}
		return res, "", fmt.Errorf("rename metadata for in-progress: %w", err)
	}

	// Best-effort rename back on failure so a future retry can still
	// complete, unless a non-idempotent copy has consumed the parts: the
	// upload can no longer be retried then and is removed. On success the
	// upload is removed below.
	var abortOnErr bool
	defer func() {
		if err == nil {
			return
		}
		if abortOnErr {
			_ = p.removeUpload(bucket, key, activeUploadName)
			if rmErr := p.removeUploadMetaRetry(bucket, filepath.Join(objdir, uploadID)); rmErr != nil {
				debuglogger.Logf("failed to remove multipart upload metadata (%q/%q): %v", bucket, filepath.Join(objdir, uploadID), rmErr)
			}
			return
		}
		if rbErr := p.restoreClaimedUploadMeta(bucket, newMetaObj, oldMetaObj); rbErr != nil {
			debuglogger.Logf("rollback rename multipart metadata (%q -> %q): %v", newMetaObj, oldMetaObj, rbErr)
		}
		if rbErr := os.Rename(uploadIDInProgress, uploadIDDir); rbErr != nil {
			debuglogger.Logf("rollback rename multipart upload dir (%q -> %q): %v", uploadIDInProgress, uploadIDDir, rbErr)
		}
	}()

	// Fast-fail precondition and directory checks before the parts are
	// assembled. These are only advisory: the authoritative checks are
	// repeated while holding the object publish lock just before the final
	// link.
	err = p.checkPutPreconditions(bucket, object, input.IfMatch, input.IfNoneMatch)
	if err != nil {
		return res, "", err
	}
	if d, err := os.Stat(p.ObjectPath(bucket, object)); err == nil && d.IsDir() {
		return res, "", s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}

	checksums, err := p.retrieveChecksums(nil, bucket, filepath.Join(objdir, activeUploadName))
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return res, "", fmt.Errorf("get mp checksums: %w", err)
	}

	// ChecksumType should be the same as specified on CreateMultipartUpload
	if input.ChecksumType != "" && checksums.Type != input.ChecksumType {
		checksumType := checksums.Type
		if checksumType == "" {
			checksumType = types.ChecksumType("null")
		}

		return res, "", s3err.GetChecksumTypeMismatchOnMpErr(checksumType)
	}

	// mpChecksumType holds the multipart upload checksum type
	mpChecksumType := checksums.Type

	// The checksum type/algorithm should default to FULL_OBJECT(crc64nvme)
	if checksums.Type == "" {
		checksums.Type = types.ChecksumTypeFullObject
		checksums.Algorithm = types.ChecksumAlgorithmCrc64nvme
	}

	// Initialize composite checksum reader
	var compositeChecksumRdr *utils.CompositeChecksumReader
	if checksums.Type == types.ChecksumTypeComposite {
		compositeChecksumRdr, err = utils.NewCompositeChecksumReader(utils.HashType(strings.ToLower(string(checksums.Algorithm))))
		if err != nil {
			return res, "", fmt.Errorf("initialize composite checksum reader: %w", err)
		}
	}

	envelope, err := p.completeEnvelope(bucket, filepath.Join(objdir, activeUploadName),
		input.SSECustomerKey, mpChecksumType != "")
	if err != nil {
		return res, "", err
	}
	// objLayout is the layout of the file an encrypted object is assembled in
	var objLayout *sse.Layout
	if envelope != nil {
		objLayout = &sse.Layout{Envelope: *envelope}
	}

	// check all parts ok
	last := len(parts) - 1
	// totalsize is the size of the object, and stagedSize of its file
	var totalsize, stagedSize int64
	// cumulative byte offsets: partSizes[i] = sum of sizes of parts 1..i+1
	var partSizes []int64
	var partETags []string
	var composableCsum string

	// The initial value is the lower limit of partNumber: 0
	var partNumber int32
	var nonConsecutive bool
	for i, part := range parts {
		if part.PartNumber == nil {
			return res, "", s3err.GetAPIError(s3err.ErrMalformedXML)
		}
		if *part.PartNumber < 1 {
			return res, "", s3err.GetInvalidArgumentErr(s3err.InvalidArgCompleteMpPartNumber, fmt.Sprint(*part.PartNumber))
		}
		if *part.PartNumber <= partNumber {
			return res, "", s3err.GetInvalidPartOrderErr(uploadID)
		}
		if *part.PartNumber != int32(i+1) {
			nonConsecutive = true
		}

		partNumber = *part.PartNumber

		partObjPath := filepath.Join(objdir, activeUploadName, fmt.Sprintf("%v", *part.PartNumber))
		fullPartPath := p.ObjectPath(bucket, partObjPath)
		fi, err := os.Lstat(fullPartPath)
		if err != nil {
			return res, "", s3err.GetInvalidPartErr(uploadID, *part.PartNumber, backend.GetStringFromPtr(part.ETag))
		}

		partSize := fi.Size()
		if objLayout != nil {
			layout, err := p.partLayout(fullPartPath)
			if err != nil {
				return res, "", fmt.Errorf("read part %v: %w", *part.PartNumber, err)
			}
			objLayout.AppendFile(layout, fi.Size())
			partSize = layout.Size()
		}

		stagedSize += fi.Size()
		totalsize += partSize
		partSizes = append(partSizes, totalsize)
		// all parts except the last need to be greater, than or equal to
		// the minimum allowed size (5 Mib)
		if i < last && partSize < backend.MinPartSize {
			return res, "", s3err.GetEntityTooSmallErr(partSize, backend.MinPartSize)
		}

		b, err := p.meta.RetrieveAttribute(nil, bucket, partObjPath, etagkey)
		etag := string(b)
		if err != nil {
			etag = ""
		}
		if parts[i].ETag == nil {
			return res, "", s3err.GetAPIError(s3err.ErrMalformedXML)
		}
		if !backend.AreEtagsSame(etag, *parts[i].ETag) {
			return res, "", s3err.GetInvalidPartErr(uploadID, *part.PartNumber, *parts[i].ETag)
		}
		partETags = append(partETags, etag)

		partChecksum, err := p.retrieveChecksums(nil, bucket, partObjPath)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return res, "", fmt.Errorf("get part checksum: %w", err)
		}

		// If checksum has been provided on mp initialization
		err = validatePartChecksum(partChecksum, part, uploadID)
		if err != nil {
			return res, "", err
		}

		// Accumulate checksum state.
		switch checksums.Type {
		case types.ChecksumTypeFullObject:
			var pcs string
			if mpChecksumType != "" {
				pcs = getPartChecksum(checksums.Algorithm, part)
			} else {
				crc64nvme, err := p.meta.RetrieveAttribute(nil, bucket, partObjPath, partCrc64nvme)
				if err != nil {
					return res, "", fmt.Errorf("retrieve part internal crc64nvme: %w", err)
				}
				pcs = string(crc64nvme)
			}
			if i == 0 {
				composableCsum = pcs
			} else {
				composableCsum, err = utils.AddCRCChecksum(checksums.Algorithm, composableCsum, pcs, partSize)
				if err != nil {
					return res, "", fmt.Errorf("add part %v checksum: %w", *part.PartNumber, err)
				}
			}
		case types.ChecksumTypeComposite:
			if err := compositeChecksumRdr.Process(getPartChecksum(checksums.Algorithm, part)); err != nil {
				return res, "", fmt.Errorf("process %v part checksum: %w", *part.PartNumber, err)
			}
		}
	}

	if input.MpuObjectSize != nil && totalsize != *input.MpuObjectSize {
		return res, "", s3err.GetIncorrectMpObjectSizeErr(totalsize, *input.MpuObjectSize)
	}

	// Compute the final checksum value.
	var value string
	switch checksums.Type {
	case types.ChecksumTypeComposite:
		value = fmt.Sprintf("%s-%v", compositeChecksumRdr.Sum(), len(parts))
	case types.ChecksumTypeFullObject:
		value = composableCsum
	}

	var crc32 *string
	var crc32c *string
	var sha1 *string
	var sha256 *string
	var crc64nvme *string
	var sha512 *string
	var md5sum *string
	var xxhash64 *string
	var xxhash3 *string
	var xxhash128 *string
	var gotSum *string

	switch checksums.Algorithm {
	case types.ChecksumAlgorithmCrc32:
		gotSum = input.ChecksumCRC32
		checksums.CRC32 = &value
		crc32 = &value
	case types.ChecksumAlgorithmCrc32c:
		gotSum = input.ChecksumCRC32C
		checksums.CRC32C = &value
		crc32c = &value
	case types.ChecksumAlgorithmSha1:
		gotSum = input.ChecksumSHA1
		checksums.SHA1 = &value
		sha1 = &value
	case types.ChecksumAlgorithmSha256:
		gotSum = input.ChecksumSHA256
		checksums.SHA256 = &value
		sha256 = &value
	case types.ChecksumAlgorithmCrc64nvme:
		gotSum = input.ChecksumCRC64NVME
		checksums.CRC64NVME = &value
		crc64nvme = &value
	case types.ChecksumAlgorithmSha512:
		gotSum = input.ChecksumSHA512
		checksums.SHA512 = &value
		sha512 = &value
	case types.ChecksumAlgorithmMd5:
		gotSum = input.ChecksumMD5
		checksums.MD5 = &value
		md5sum = &value
	case types.ChecksumAlgorithmXxhash64:
		gotSum = input.ChecksumXXHASH64
		checksums.XXHASH64 = &value
		xxhash64 = &value
	case types.ChecksumAlgorithmXxhash3:
		gotSum = input.ChecksumXXHASH3
		checksums.XXHASH3 = &value
		xxhash3 = &value
	case types.ChecksumAlgorithmXxhash128:
		gotSum = input.ChecksumXXHASH128
		checksums.XXHASH128 = &value
		xxhash128 = &value
	}

	// Check if the provided checksum and the calculated one are the same.
	if mpChecksumType != "" && gotSum != nil {
		s := *gotSum
		if checksums.Type == types.ChecksumTypeComposite && !strings.Contains(s, "-") {
			s = fmt.Sprintf("%s-%v", s, len(parts))
		}
		if s != value {
			return res, "", s3err.GetChecksumBadDigestErr(checksums.Algorithm)
		}
	}

	// Determine the ETag that will be stored on the final object and returned
	// to the client.  By default this is the S3-compatible MD5-of-part-ETags
	// value.  When dataIntegrityEtag is enabled, embed the checksum algorithm
	// and computed value instead:
	//   CRC64NVME full-object:  "CRC64NVME-<whole-file-checksum>"
	//   composite other algo:   "ALGO-<composite-checksum>-<part-count>"
	//   full-object other algo: "ALGO-<whole-file-checksum>"
	finalEtag := multipartClaimToken
	if p.dataIntegrityEtag && !envelope.OpaqueETag() && checksums.Algorithm != "" && value != "" {
		finalEtag = fmt.Sprintf("\"%s-%s\"", strings.ToUpper(string(checksums.Algorithm)), value)
	}

	f, err := p.openObjectTmpFile(bucket, object,
		stagedSize, acct, skipFalloc, odirectNotAllowed)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			return res, "", s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			return res, "", s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return res, "", fmt.Errorf("open temp file: %w", err)
	}
	defer f.cleanup()

	for _, part := range parts {
		partObjPath := filepath.Join(objdir, activeUploadName, fmt.Sprintf("%v", *part.PartNumber))
		fullPartPath := p.ObjectPath(bucket, partObjPath)
		pf, err := os.Open(fullPartPath)
		if err != nil {
			return res, "", fmt.Errorf("open part %v: %v", *part.PartNumber, err)
		}

		if customCopy != nil {
			idemp, err := customCopy(pf, f.File())
			if err != nil {
				// Fail back to standard copy
				debuglogger.Logf("custom data block move failed (%q/%q): %v, failing back to io.Copy()",
					bucket, object, err)
				_, _ = f.File().Seek(0, io.SeekEnd)
				if p.forceNoCopyFileRange {
					_, err = io.Copy(f, &onlyRead{pf})
				} else {
					// Keep both endpoints as *os.File here so
					// io.Copy can use copy_file_range.
					_, err = io.Copy(f.File(), pf)
				}
			}
			if !idemp && err == nil {
				// a successful non-idempotent call means we can no longer
				// retry this upload. any failure needs to abort the complete
				// upload.
				abortOnErr = true
			}
		} else {
			if p.forceNoCopyFileRange {
				_, err = io.Copy(f, &onlyRead{pf})
			} else {
				// Keep both endpoints as *os.File here so
				// io.Copy can use copy_file_range.
				_, err = io.Copy(f.File(), pf)
			}
		}
		pf.Close()
		if err != nil {
			if errors.Is(err, syscall.EDQUOT) {
				return res, "", s3err.GetAPIError(s3err.ErrQuotaExceeded)
			}
			if errors.Is(err, syscall.ENOSPC) {
				return res, "", s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
			}
			return res, "", fmt.Errorf("copy part %v: %v", part.PartNumber, err)
		}
	}

	if objLayout != nil {
		footerSize, err := p.writeFooter(f.File(), objLayout)
		if err != nil {
			return res, "", err
		}
		stagedSize += footerSize
	}

	// The parts are fully assembled into the staging file; serialize the
	// commit phase (condition evaluation, metadata stores, and final link)
	// with competing writers to the same key.
	unlock, err := p.lockObjectPublish(ctx, bucket, object)
	if err != nil {
		return res, "", err
	}
	defer unlock()

	// authoritative precondition check under the publish lock
	err = p.checkPutPreconditions(bucket, object, input.IfMatch, input.IfNoneMatch)
	if err != nil {
		return res, "", err
	}

	upiddir := filepath.Join(objdir, activeUploadName)

	objname := p.ObjectPath(bucket, object)
	dir := filepath.Dir(objname)
	if dir != "" {
		uid, gid, doChown := p.getChownIDs(acct)
		err = p.mkdirAll(dir, uid, gid, doChown)
		if err != nil {
			return res, "", err
		}
	}

	vStatus, err := p.getBucketVersioningStatus(ctx, bucket)
	if err != nil {
		return res, "", err
	}
	vEnabled := p.isBucketVersioningEnabled(vStatus)

	d, err := os.Stat(objname)
	if err == nil && d.IsDir() {
		// the directory is the object of the key with a trailing slash, or
		// the parent of other objects: its attributes are not this object's
		return res, "", s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}

	// Snapshot the object that is about to be replaced before any metadata
	// of the new object is stored: with path-based metadata (sidecar) the
	// new object's attributes are written at the object path, so storing
	// them first would archive them with the previous version.
	var archived *archivedVersion
	var absent bool
	archived, absent, err = p.snapshotObjVersion(bucket, object, vStatus, acct)
	if err != nil {
		return res, "", err
	}
	defer func() {
		if err != nil {
			p.discardArchivedVersion(bucket, object, archived)
		}
	}()

	// The new object starts with none of the replaced object's attributes,
	// whether or not they were archived above: the null version and the
	// unversioned object are replaced without a snapshot.
	keep := []string{etagkey, checksumsKey, mpMetaKey}
	if envelope != nil {
		keep = append(keep, ssekey)
	}
	if p.versioningEnabled() && vEnabled {
		keep = append(keep, versionIdKey)
	}
	err = p.meta.ReplaceObject(bucket, object, keep)
	if err != nil {
		return res, "", fmt.Errorf("remove replaced object attributes: %w", err)
	}

	// With versioning suspended the new object becomes the null version:
	// it replaces the null version in the versioning directory, if any.
	if p.isBucketVersioningSuspended(vStatus) {
		err = p.deleteNullVersionIdObject(bucket, object)
		if err != nil {
			return res, "", err
		}
	}

	objMeta := p.loadObjectMetaProperties(nil, bucket, upiddir, nil)
	err = p.storeObjectMetaProperties(f.File(), bucket, object, objMeta)
	if err != nil {
		return res, "", err
	}

	// if the versioning is enabled, generate a new versionID for the object
	var versionID string
	if p.versioningEnabled() && vEnabled {
		versionID = ulid.Make().String()

		err := p.meta.StoreAttribute(f.File(), bucket, object, versionIdKey, []byte(versionID))
		if err != nil {
			return res, "", fmt.Errorf("set versionId attr: %w", err)
		}
	}

	// load and set tagging
	tagging, err := p.meta.RetrieveAttribute(nil, bucket, upiddir, tagHdr)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return res, "", fmt.Errorf("get object tagging: %w", err)
	}
	if err == nil {
		err := p.meta.StoreAttribute(f.File(), bucket, object, tagHdr, tagging)
		if err != nil {
			return res, "", fmt.Errorf("set object tagging: %w", err)
		}
	}

	// load and set legal hold
	lHold, err := p.meta.RetrieveAttribute(nil, bucket, upiddir, objectLegalHoldKey)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return res, "", fmt.Errorf("get object legal hold: %w", err)
	}
	if err == nil {
		err := p.meta.StoreAttribute(f.File(), bucket, object, objectLegalHoldKey, lHold)
		if err != nil {
			return res, "", fmt.Errorf("set object legal hold: %w", err)
		}
	}

	err = p.storeChecksums(f.File(), bucket, object, checksums)
	if err != nil {
		return res, "", fmt.Errorf("store object checksum: %w", err)
	}

	err = p.storeEncryption(f.File(), bucket, object, envelope, totalsize, stagedSize)
	if err != nil {
		return res, "", err
	}

	// load and set retention
	ret, err := p.meta.RetrieveAttribute(nil, bucket, upiddir, objectRetentionKey)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return res, "", fmt.Errorf("get object retention: %w", err)
	}
	if err == nil {
		err := p.meta.StoreAttribute(f.File(), bucket, object, objectRetentionKey, ret)
		if err != nil {
			return res, "", fmt.Errorf("set object retention: %w", err)
		}
	}

	err = p.meta.StoreAttribute(f.File(), bucket, object, etagkey, []byte(finalEtag))
	if err != nil {
		return res, "", fmt.Errorf("set etag attr: %w", err)
	}

	// Store multipart upload metadata on the final object so that GetObject /
	// HeadObject can serve individual parts by part-number.
	mpMeta := backend.MpUploadMetadata{UploadID: uploadID, Parts: partSizes, Consecutive: !nonConsecutive}
	if mpMeta.Consecutive {
		// GetPart answers with the ETags of the parts, and never for an upload
		// with non-consecutive parts. The storer leaves them out when the
		// metadata doesn't fit with them.
		mpMeta.ETags = partETags
	}
	mpMetaBytes, err := backend.MarshalMpUploadMetadata(mpMeta, false)
	if err != nil {
		return res, "", fmt.Errorf("marshal object multipart metadata: %w", err)
	}

	err = p.meta.StoreAttribute(f.File(), bucket, object, mpMetaKey, mpMetaBytes)
	if err != nil {
		return res, "", fmt.Errorf("set object multipart metadata: %w", err)
	}

	etagfi, err := p.reserveEtagStat(f, bucket, object)
	if err != nil {
		return res, "", err
	}
	err = p.linkNewVersion(f, bucket, object, vStatus, acct, absent, &archived)
	if err != nil {
		return res, "", publishErr(objname, err)
	}
	err = p.recordEtagStat(etagfi, objname, bucket, object)
	if err != nil {
		return res, "", err
	}

	// cleanup tmp dirs
	_ = p.removeUpload(bucket, key, activeUploadName)
	if rmErr := p.removeUploadMetaRetry(bucket, filepath.Join(objdir, uploadID)); rmErr != nil {
		debuglogger.Logf("failed to remove multipart upload metadata (%q/%q): %v", bucket, filepath.Join(objdir, uploadID), rmErr)
	}

	return s3response.CompleteMultipartUploadResult{
		Bucket:            &bucket,
		ETag:              &finalEtag,
		Key:               &key,
		ChecksumCRC32:     crc32,
		ChecksumCRC32C:    crc32c,
		ChecksumSHA1:      sha1,
		ChecksumSHA256:    sha256,
		ChecksumCRC64NVME: crc64nvme,
		ChecksumSHA512:    sha512,
		ChecksumMD5:       md5sum,
		ChecksumXXHASH64:  xxhash64,
		ChecksumXXHASH3:   xxhash3,
		ChecksumXXHASH128: xxhash128,
		ChecksumType:      &checksums.Type,

		ServerSideEncryption: envelope.ServerSideEncryption(),
		SSEKMSKeyId:          envelope.ReportedKMSKeyID(),
		BucketKeyEnabled:     envelope.ReportedBucketKey(),
		SSECustomerAlgorithm: envelope.CustomerAlgorithm(),
		SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
	}, versionID, nil
}

func validatePartChecksum(checksum s3response.Checksum, part types.CompletedPart, uploadId string) error {
	n, argValue := numberOfChecksums(part)
	if n > 1 {
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumPart, argValue)
	}
	if checksum.Algorithm == "" {
		if n != 0 {
			return s3err.GetInvalidPartErr(uploadId, *part.PartNumber, *part.ETag)
		}

		return nil
	}

	algo := checksum.Algorithm
	if n == 0 {
		return s3err.APIError{
			Code:           "InvalidRequest",
			Description:    fmt.Sprintf("The upload was created using a %v checksum. The complete request must include the checksum for each part. It was missing for part %v in the request.", strings.ToLower(string(algo)), *part.PartNumber),
			HTTPStatusCode: http.StatusBadRequest,
		}
	}

	for _, cs := range []struct {
		checksum         *string
		expectedChecksum string
		algo             types.ChecksumAlgorithm
	}{
		{part.ChecksumCRC32, getString(checksum.CRC32), types.ChecksumAlgorithmCrc32},
		{part.ChecksumCRC32C, getString(checksum.CRC32C), types.ChecksumAlgorithmCrc32c},
		{part.ChecksumSHA1, getString(checksum.SHA1), types.ChecksumAlgorithmSha1},
		{part.ChecksumSHA256, getString(checksum.SHA256), types.ChecksumAlgorithmSha256},
		{part.ChecksumCRC64NVME, getString(checksum.CRC64NVME), types.ChecksumAlgorithmCrc64nvme},
		{part.ChecksumSHA512, getString(checksum.SHA512), types.ChecksumAlgorithmSha512},
		{part.ChecksumMD5, getString(checksum.MD5), types.ChecksumAlgorithmMd5},
		{part.ChecksumXXHASH64, getString(checksum.XXHASH64), types.ChecksumAlgorithmXxhash64},
		{part.ChecksumXXHASH3, getString(checksum.XXHASH3), types.ChecksumAlgorithmXxhash3},
		{part.ChecksumXXHASH128, getString(checksum.XXHASH128), types.ChecksumAlgorithmXxhash128},
	} {
		if cs.checksum == nil {
			continue
		}

		if !utils.IsValidChecksum(*cs.checksum, cs.algo) {
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgChecksumPart, *cs.checksum)
		}

		if *cs.checksum != cs.expectedChecksum {
			if algo == cs.algo {
				return s3err.GetInvalidPartErr(uploadId, *part.PartNumber, *part.ETag)
			}

			return s3err.APIError{
				Code:           "BadDigest",
				Description:    fmt.Sprintf("The %v you specified for part %v did not match what we received.", strings.ToLower(string(cs.algo)), *part.PartNumber),
				HTTPStatusCode: http.StatusBadRequest,
			}
		}
	}

	return nil
}

func numberOfChecksums(part types.CompletedPart) (int, string) {
	counter := 0
	builder := &strings.Builder{}

	for _, ch := range []struct {
		algo  types.ChecksumAlgorithm
		value *string
	}{
		{types.ChecksumAlgorithmCrc32, part.ChecksumCRC32},
		{types.ChecksumAlgorithmCrc32c, part.ChecksumCRC32C},
		{types.ChecksumAlgorithmCrc64nvme, part.ChecksumCRC64NVME},
		{types.ChecksumAlgorithmSha1, part.ChecksumSHA1},
		{types.ChecksumAlgorithmSha256, part.ChecksumSHA256},
	} {
		if getString(ch.value) != "" {
			counter++
			fmt.Fprintf(builder, "%s:%s;", string(ch.algo), getString(ch.value))
		}
	}
	if getString(part.ChecksumSHA512) != "" {
		counter++
	}
	if getString(part.ChecksumMD5) != "" {
		counter++
	}
	if getString(part.ChecksumXXHASH64) != "" {
		counter++
	}
	if getString(part.ChecksumXXHASH3) != "" {
		counter++
	}
	if getString(part.ChecksumXXHASH128) != "" {
		counter++
	}

	return counter, builder.String()
}

// ValidateUploadID returns NoSuchUpload for an upload ID this backend never
// generates. Upload IDs are UUIDs in canonical form, and each one names its
// upload's directory, so an ID holding a path separator or ".." would
// otherwise reach a path outside the bucket.
func (p *Posix) ValidateUploadID(uploadID string) error {
	return backend.ValidateUUIDUploadID(uploadID)
}

func (p *Posix) checkUploadIDExists(bucket, object, uploadID string) ([32]byte, error) {
	if err := p.ValidateUploadID(uploadID); err != nil {
		return [32]byte{}, err
	}

	sum := sha256.Sum256([]byte(object))
	objdir := filepath.Join(p.BucketPath(bucket), MetaTmpMultipartDir, fmt.Sprintf("%x", sum))

	_, err := os.Stat(filepath.Join(objdir, uploadID))
	if errors.Is(err, fs.ErrNotExist) {
		return [32]byte{}, s3err.GetNoSuchUploadErr(uploadID)
	}
	if err != nil {
		return [32]byte{}, fmt.Errorf("stat upload: %w", err)
	}
	return sum, nil
}

type metaProperties struct {
	ContentType             *string
	ContentEncoding         *string
	ContentDisposition      *string
	ContentLanguage         *string
	CacheControl            *string
	Expires                 *string
	WebsiteRedirectLocation *string
	Metadata                map[string]string
}

// loadObjectMetadata loads the given object metadata, if it fails to load
// it falls back to the old metadata key -> xattr key mapping mechanism
// and converts the old metadata storing schema with the new one
func (p *Posix) loadObjectMetadata(f *os.File, bucket, object string) map[string]string {
	m, err := p.meta.RetrieveAttribute(f, bucket, object, metadataHdr)
	if err != nil {
		if errors.Is(err, meta.ErrNoSuchKey) {
			// fallback to the deprecated mechanism
			ents, err := p.meta.ListAttributes(bucket, object)
			if err != nil || len(ents) == 0 {
				return nil
			}
			result := map[string]string{}

			legacyAttrs := make([]string, 0, len(ents))
			for _, e := range ents {
				if !isValidMeta(e) {
					continue
				}
				b, err := p.meta.RetrieveAttribute(f, bucket, object, e)
				if err != nil {
					continue
				}
				if b == nil {
					b = []byte{}
				}

				legacyAttrs = append(legacyAttrs, e)
				result[strings.TrimPrefix(e, fmt.Sprintf("%v.", oldMetaHdr))] = string(b)
			}

			if len(result) != 0 {
				err = p.storeObjectMetadata(f, bucket, object, result)
				if err == nil {
					// if it succeeded to store the metadata as a json
					// object in user.metadata, cleanup the legacy X-Amz-Meta.
					// attributes
					for _, attr := range legacyAttrs {
						_ = p.meta.DeleteAttribute(bucket, object, attr)
					}
				}
			}

			return result
		}

		return nil
	}

	var metadata map[string]string
	_ = json.Unmarshal(m, &metadata)
	return metadata
}

// loadObjectMetaProperties loads the given object meta properties
// including Content-Type, Cache-Control ... and the object Metadata
func (p *Posix) loadObjectMetaProperties(f *os.File, bucket, object string, fi *os.FileInfo) metaProperties {
	var result metaProperties

	b, err := p.meta.RetrieveAttribute(f, bucket, object, contentTypeHdr)
	if err == nil {
		result.ContentType = backend.GetPtrFromString(string(b))
	}

	if (result.ContentType == nil || *result.ContentType == "") && fi != nil {
		if (*fi).IsDir() {
			// this is the media type for directories in AWS and Nextcloud
			result.ContentType = backend.GetPtrFromString("application/x-directory")
		}
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, contentEncHdr)
	if err == nil {
		result.ContentEncoding = backend.GetPtrFromString(string(b))
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, contentDispHdr)
	if err == nil {
		result.ContentDisposition = backend.GetPtrFromString(string(b))
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, contentLangHdr)
	if err == nil {
		result.ContentLanguage = backend.GetPtrFromString(string(b))
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, cacheCtrlHdr)
	if err == nil {
		result.CacheControl = backend.GetPtrFromString(string(b))
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, expiresHdr)
	if err == nil {
		result.Expires = backend.GetPtrFromString(string(b))
	}

	b, err = p.meta.RetrieveAttribute(f, bucket, object, websiteRedirectHdr)
	if err == nil {
		result.WebsiteRedirectLocation = backend.GetPtrFromString(string(b))
	}

	result.Metadata = p.loadObjectMetadata(f, bucket, object)

	return result
}

// storeObjectMetadata parses the given metadata map[string]string
// to raw json to store in file/directory meta storage and checks/cleans up
// any legacy metadata persent in the object meta storage
func (p *Posix) storeObjectMetadata(f *os.File, bucket, object string, meta map[string]string) error {
	if len(meta) == 0 {
		return nil
	}

	parsed, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	err = p.meta.StoreAttribute(f, bucket, object, metadataHdr, parsed)
	if err != nil {
		return err
	}

	// cleanup any previously set legacy metadata
	ents, err := p.meta.ListAttributes(bucket, object)
	if err != nil || len(ents) == 0 {
		return nil
	}

	for _, ent := range ents {
		if !isValidMeta(ent) {
			continue
		}

		_ = p.meta.DeleteAttribute(bucket, object, ent)
	}

	return nil
}

// storeObjectMetaProperties stores the object meta properties like:
// Content-Type, Content-Encoding, object Metadata ...
func (p *Posix) storeObjectMetaProperties(f *os.File, bucket, object string, m metaProperties) error {
	if getString(m.ContentType) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, contentTypeHdr, []byte(*m.ContentType))
		if err != nil {
			return fmt.Errorf("set content-type: %w", err)
		}
	}
	if getString(m.ContentEncoding) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, contentEncHdr, []byte(*m.ContentEncoding))
		if err != nil {
			return fmt.Errorf("set content-encoding: %w", err)
		}
	}
	if getString(m.ContentDisposition) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, contentDispHdr, []byte(*m.ContentDisposition))
		if err != nil {
			return fmt.Errorf("set content-disposition: %w", err)
		}
	}
	if getString(m.ContentLanguage) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, contentLangHdr, []byte(*m.ContentLanguage))
		if err != nil {
			return fmt.Errorf("set content-language: %w", err)
		}
	}
	if getString(m.CacheControl) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, cacheCtrlHdr, []byte(*m.CacheControl))
		if err != nil {
			return fmt.Errorf("set cache-control: %w", err)
		}
	}
	if getString(m.Expires) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, expiresHdr, []byte(*m.Expires))
		if err != nil {
			return fmt.Errorf("set expires: %w", err)
		}
	}
	if getString(m.WebsiteRedirectLocation) != "" {
		err := p.meta.StoreAttribute(f, bucket, object, websiteRedirectHdr, []byte(*m.WebsiteRedirectLocation))
		if err != nil {
			return fmt.Errorf("set website-redirect-location: %w", err)
		}
	}
	if m.Metadata != nil {
		err := p.storeObjectMetadata(f, bucket, object, m.Metadata)
		if err != nil {
			return fmt.Errorf("set metadata: %w", err)
		}
	}

	return nil
}

func isValidMeta(val string) bool {
	return strings.HasPrefix(val, oldMetaHdr)
}

func (p *Posix) AbortMultipartUpload(ctx context.Context, mpu *s3.AbortMultipartUploadInput) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if mpu.Key == nil {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if mpu.UploadId == nil {
		return s3err.GetNoSuchUploadErr("")
	}

	bucket := *mpu.Bucket
	object := *mpu.Key
	uploadID := *mpu.UploadId

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if err := p.ValidateUploadID(uploadID); err != nil {
		return err
	}

	sum := sha256.Sum256([]byte(object))
	objdirRel := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	upiddir := filepath.Join(objdirRel, uploadID)
	upiddirPath := p.ObjectPath(bucket, upiddir)
	abortingPath := p.ObjectPath(bucket, filepath.Join(objdirRel, uploadID+abortingSuffix))

	fi, err := os.Stat(upiddirPath)
	if err == nil {
		if mpu.IfMatchInitiatedTime != nil {
			if mpu.IfMatchInitiatedTime.Unix() != fi.ModTime().Unix() {
				return s3err.GetPreconditionFailedErr(s3err.ConditionIfMatchInitiatedTime)
			}
		}
		if err := os.Rename(upiddirPath, abortingPath); err != nil {
			if !isParentDirGone(err) {
				return fmt.Errorf("retire multipart upload container: %w", err)
			}
			if _, statErr := os.Stat(abortingPath); statErr != nil {
				if isParentDirGone(statErr) {
					return s3err.GetNoSuchUploadErr(uploadID)
				}
				return fmt.Errorf("stat aborting multipart upload: %w", statErr)
			}
		}
	} else if isParentDirGone(err) {
		if _, statErr := os.Stat(abortingPath); statErr != nil {
			if isParentDirGone(statErr) {
				return s3err.GetNoSuchUploadErr(uploadID)
			}
			return fmt.Errorf("stat aborting multipart upload: %w", statErr)
		}
	} else {
		return fmt.Errorf("stat multipart upload: %w", err)
	}

	if err := p.removeUploadMetaRetry(bucket, upiddir); err != nil {
		return fmt.Errorf("remove multipart upload metadata: %w", err)
	}
	if err := removeDirRetry(abortingPath); err != nil {
		return fmt.Errorf("remove multipart upload container: %w", err)
	}
	p.cleanupEmptyMultipartObjDir(bucket, object, objdirRel)
	return nil
}

// maxDirRemoveRetries bounds how many times removing a retired multipart
// upload directory or its sidecar metadata is retried when a concurrent
// operation leaves it non-empty or invalidates a directory handle.
const maxDirRemoveRetries = 10

// removeUpload removes the directory of the upload uploadName of key with its
// parts, and the directory of key once no other upload of key remains. The
// metadata of the removed directories is removed with them: sidecar metadata
// is stored apart from the directories and would otherwise be left behind.
func (p *Posix) removeUpload(bucket, key, uploadName string) error {
	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	upiddir := filepath.Join(objdir, uploadName)
	upiddirPath := p.ObjectPath(bucket, upiddir)

	if err := removeDirRetry(upiddirPath); err != nil {
		return fmt.Errorf("remove multipart upload container: %w", err)
	}
	if err := p.removeUploadMetaRetry(bucket, upiddir); err != nil {
		debuglogger.Logf("failed to remove multipart upload metadata (%q/%q): %v", bucket, upiddir, err)
	}
	p.cleanupEmptyMultipartObjDir(bucket, key, objdir)
	return nil
}

// removeDirRetry removes path recursively, retrying when a concurrent write
// leaves the directory non-empty or invalidates a directory handle.
func removeDirRetry(path string) error {
	var err error
	backoffMs := initialBackoffMs
	for attempt := 0; ; attempt++ {
		err = os.RemoveAll(path)
		if err == nil || !(isErrDirNotEmpty(err) || isErrStale(err)) || attempt == maxDirRemoveRetries {
			return err
		}
		sleepWithJitter(backoffMs)
		backoffMs = min(backoffMs*2, maxBackoffMs)
	}
}

// cleanupEmptyMultipartObjDir removes the per-object multipart directory and
// its object-name attribute when no uploads remain for key.
func (p *Posix) cleanupEmptyMultipartObjDir(bucket, key, objdir string) {
	// Remove fails while other uploads of key remain
	if os.Remove(p.ObjectPath(bucket, objdir)) != nil {
		return
	}
	if err := p.meta.DeleteAttributes(bucket, objdir); err != nil {
		debuglogger.Logf("failed to remove multipart object name metadata (%q/%q): %v", bucket, objdir, err)
	}
	// A new upload of key can make the directory again and store the name
	// of key before the metadata of the removed directory is removed
	if _, err := os.Stat(p.ObjectPath(bucket, objdir)); err == nil {
		_ = p.meta.StoreAttribute(nil, bucket, objdir, onameAttr, []byte(key))
	}
}

// removeUploadMetaRetry removes the stored metadata for upiddir, retrying when
// a concurrent part write leaves a sidecar directory non-empty or invalidates
// a directory handle.
func (p *Posix) removeUploadMetaRetry(bucket, upiddir string) error {
	var err error
	backoffMs := initialBackoffMs
	for attempt := 0; ; attempt++ {
		err = p.meta.RemoveObject(bucket, upiddir)
		if err == nil || !(isErrDirNotEmpty(err) || isErrStale(err)) || attempt == maxDirRemoveRetries {
			return err
		}
		sleepWithJitter(backoffMs)
		backoffMs = min(backoffMs*2, maxBackoffMs)
	}
}

// restoreClaimedUploadMeta moves an in-progress upload's sidecar metadata back
// to oldMetaObj when CompleteMultipartUpload rolls back, clearing any stale
// entries created at oldMetaObj while the upload was claimed.
func (p *Posix) restoreClaimedUploadMeta(bucket, newMetaObj, oldMetaObj string) error {
	var err error
	backoffMs := initialBackoffMs
	for attempt := 0; ; attempt++ {
		_ = p.removeUploadMetaRetry(bucket, oldMetaObj)
		err = p.meta.RenameObject(bucket, newMetaObj, oldMetaObj)
		if err == nil || !(isErrDirNotEmpty(err) || errors.Is(err, fs.ErrExist) || isDirDeletePending(err)) || attempt == maxDirRemoveRetries {
			return err
		}
		sleepWithJitter(backoffMs)
		backoffMs = min(backoffMs*2, maxBackoffMs)
	}
}

func (p *Posix) ListMultipartUploads(ctx context.Context, mpu *s3.ListMultipartUploadsInput) (s3response.ListMultipartUploadsResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListMultipartUploadsResult{}, err
	}
	defer release()

	var lmu s3response.ListMultipartUploadsResult

	bucket := *mpu.Bucket

	if !p.isBucketValid(bucket) {
		return lmu, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	var delimiter string
	if mpu.Delimiter != nil {
		delimiter = *mpu.Delimiter
	}
	var prefix string
	if mpu.Prefix != nil {
		prefix = *mpu.Prefix
	}
	var keyMarker string
	if mpu.KeyMarker != nil {
		keyMarker = *mpu.KeyMarker
	}
	var uploadIDMarker string
	if mpu.UploadIdMarker != nil {
		uploadIDMarker = *mpu.UploadIdMarker
	}
	maxUploads := int(*mpu.MaxUploads)

	err = p.doesBucketExist(bucket)
	if err != nil {
		return lmu, err
	}

	// ignore readdir error and use the empty list returned
	objs, _ := os.ReadDir(p.ObjectPath(bucket, MetaTmpMultipartDir))

	var uploads []s3response.Upload

	for _, obj := range objs {
		if !obj.IsDir() {
			continue
		}

		b, err := p.meta.RetrieveAttribute(nil, bucket, filepath.Join(MetaTmpMultipartDir, obj.Name()), onameAttr)
		if err != nil {
			continue
		}
		objectName := string(b)
		// filter by prefix
		if prefix != "" && !strings.HasPrefix(objectName, prefix) {
			continue
		}
		// filter by keyMarker, keeping the uploads of the key-marker
		// itself when an upload-id-marker is set
		if keyMarker != "" && (objectName < keyMarker || (objectName == keyMarker && uploadIDMarker == "")) {
			continue
		}

		upids, err := os.ReadDir(filepath.Join(p.BucketPath(bucket), MetaTmpMultipartDir, obj.Name()))
		if err != nil {
			continue
		}

		for _, upid := range upids {
			if !upid.IsDir() {
				continue
			}
			// skip directories that are currently being completed or aborted
			if strings.HasSuffix(upid.Name(), inProgressSuffix) || strings.HasSuffix(upid.Name(), abortingSuffix) {
				continue
			}

			fi, err := upid.Info()
			if err != nil {
				if isParentDirGone(err) {
					continue
				}
				return lmu, fmt.Errorf("stat %q: %w", upid.Name(), err)
			}

			uploadID := upid.Name()

			checksum, err := p.retrieveChecksums(nil, bucket, filepath.Join(MetaTmpMultipartDir, obj.Name(), uploadID))
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				if isParentDirGone(err) {
					continue
				}
				return lmu, fmt.Errorf("get mp checksum: %w", err)
			}

			uploads = append(uploads, s3response.Upload{
				Key:               objectName,
				UploadID:          uploadID,
				StorageClass:      types.StorageClassStandard,
				Initiated:         fi.ModTime(),
				ChecksumAlgorithm: checksum.Algorithm,
				ChecksumType:      checksum.Type,
			})
		}
	}

	// Sort once: Key asc, Initiated asc, UploadID asc
	// UploadID is a tie-breaker for uploads that share both key and
	// initiated time, since directory mtime resolution isn't always
	// fine-grained enough to distinguish uploads created back to back.
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key != uploads[j].Key {
			return uploads[i].Key < uploads[j].Key
		}
		if !uploads[i].Initiated.Equal(uploads[j].Initiated) {
			return uploads[i].Initiated.Before(uploads[j].Initiated)
		}
		return uploads[i].UploadID < uploads[j].UploadID
	})

	result, err := backend.ListMultipartUploads(uploads, prefix, delimiter, keyMarker, uploadIDMarker, maxUploads)
	if err != nil {
		return lmu, err
	}

	return s3response.ListMultipartUploadsResult{
		Bucket:             bucket,
		Delimiter:          delimiter,
		KeyMarker:          keyMarker,
		MaxUploads:         maxUploads,
		Prefix:             prefix,
		NextKeyMarker:      result.NextKeyMarker,
		NextUploadIDMarker: result.NextUploadIDMarker,
		UploadIDMarker:     uploadIDMarker,
		IsTruncated:        result.IsTruncated,
		Uploads:            result.Uploads,
		CommonPrefixes:     result.CommonPrefixes,
	}, nil
}

func (p *Posix) ListParts(ctx context.Context, input *s3.ListPartsInput) (s3response.ListPartsResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListPartsResult{}, err
	}
	defer release()

	var lpr s3response.ListPartsResult

	if input.Key == nil {
		return lpr, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if input.UploadId == nil {
		return lpr, s3err.GetNoSuchUploadErr("")
	}

	bucket := *input.Bucket
	object := *input.Key
	uploadID := *input.UploadId

	if !p.isBucketValid(bucket) {
		return lpr, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	stringMarker := ""
	if input.PartNumberMarker != nil {
		stringMarker = *input.PartNumberMarker
	}

	maxParts := int(*input.MaxParts)

	var partNumberMarker int
	if stringMarker != "" {
		var err error
		partNumberMarker, err = strconv.Atoi(stringMarker)
		if err != nil {
			return lpr, s3err.GetInvalidArgMaxLimiter("part-number-marker", *input.PartNumberMarker)
		}
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return lpr, err
	}

	sum, err := p.checkUploadIDExists(bucket, object, uploadID)
	if err != nil {
		return lpr, err
	}

	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	tmpdir := p.ObjectPath(bucket, objdir)

	ents, err := os.ReadDir(filepath.Join(tmpdir, uploadID))
	if errors.Is(err, fs.ErrNotExist) {
		return lpr, s3err.GetNoSuchUploadErr(uploadID)
	}
	if err != nil {
		return lpr, fmt.Errorf("readdir upload: %w", err)
	}

	checksum, err := p.retrieveChecksums(nil, bucket, filepath.Join(objdir, uploadID))
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return lpr, fmt.Errorf("get mp checksum: %w", err)
	}
	if checksum.Algorithm != "" {
		err = p.checkListPartsKey(bucket, filepath.Join(objdir, uploadID), input.SSECustomerKey)
		if err != nil {
			return lpr, err
		}
	} else {
		checksum.Algorithm = types.ChecksumAlgorithm("null")
	}
	if checksum.Type == "" {
		checksum.Type = types.ChecksumType("null")
	}

	parts := make([]s3response.Part, 0, len(ents))
	for i, e := range ents {
		if i%128 == 0 {
			select {
			case <-ctx.Done():
				return s3response.ListPartsResult{}, ctx.Err()
			default:
			}
		}
		pn, err := strconv.Atoi(e.Name())
		if err != nil {
			// file is not a valid part file
			continue
		}
		if pn <= partNumberMarker {
			continue
		}

		partPath := filepath.Join(objdir, uploadID, e.Name())
		b, err := p.meta.RetrieveAttribute(nil, bucket, partPath, etagkey)
		etag := string(b)
		if err != nil {
			etag = ""
		}

		checksum, err := p.retrieveChecksums(nil, bucket, partPath)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			continue
		}

		fi, err := os.Lstat(p.ObjectPath(bucket, partPath))
		if err != nil {
			continue
		}
		size, err := p.objectSize(bucket, partPath, fi)
		if err != nil {
			continue
		}

		parts = append(parts, s3response.Part{
			PartNumber:        pn,
			ETag:              etag,
			LastModified:      fi.ModTime(),
			Size:              size,
			ChecksumCRC32:     checksum.CRC32,
			ChecksumCRC32C:    checksum.CRC32C,
			ChecksumSHA1:      checksum.SHA1,
			ChecksumSHA256:    checksum.SHA256,
			ChecksumCRC64NVME: checksum.CRC64NVME,
			ChecksumSHA512:    checksum.SHA512,
			ChecksumMD5:       checksum.MD5,
			ChecksumXXHASH64:  checksum.XXHASH64,
			ChecksumXXHASH3:   checksum.XXHASH3,
			ChecksumXXHASH128: checksum.XXHASH128,
		})
	}

	sort.Slice(parts,
		func(i int, j int) bool { return parts[i].PartNumber < parts[j].PartNumber })

	oldLen := len(parts)
	if len(parts) > maxParts {
		parts = parts[:maxParts]
	}
	newLen := len(parts)

	nextpart := 0
	if len(parts) != 0 {
		nextpart = parts[len(parts)-1].PartNumber
	}

	return s3response.ListPartsResult{
		Bucket:               bucket,
		IsTruncated:          maxParts != 0 && oldLen != newLen,
		Key:                  object,
		MaxParts:             maxParts,
		NextPartNumberMarker: nextpart,
		PartNumberMarker:     partNumberMarker,
		Parts:                parts,
		UploadID:             uploadID,
		StorageClass:         types.StorageClassStandard,
		ChecksumAlgorithm:    checksum.Algorithm,
		ChecksumType:         checksum.Type,
	}, nil
}

func (p *Posix) GetPart(ctx context.Context, input *s3.GetPartInput) (*s3.GetPartOutput, error) {
	return p.GetPartWithPreReadFunc(ctx, input, nil)
}

// GetPartWithPreReadFunc is GetPart with a hook that can reject the read of
// a completed upload's part. preRead gets the opened object file after the
// part and the range are resolved, so their errors come first. A nil preRead
// is skipped.
//
// The output is returned with an error too whenever the upload is found, for
// the caller to tell what kind of upload the part belongs to.
func (p *Posix) GetPartWithPreReadFunc(ctx context.Context, input *s3.GetPartInput, preRead func(f *os.File) error) (*s3.GetPartOutput, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if input.UploadId == nil || input.PartNumber == nil {
		return nil, s3err.GetNoSuchPartUploadErr(getString(input.UploadId))
	}

	bucket := *input.Bucket
	key := *input.Key
	uploadID := *input.UploadId

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	object := p.encodeKey(key)
	err = p.validateObjectName(bucket, object)
	if err != nil {
		return nil, err
	}

	if p.ValidateUploadID(uploadID) != nil {
		return nil, s3err.GetNoSuchPartUploadErr(uploadID)
	}

	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	uploadDir := filepath.Join(objdir, uploadID)

	// An upload is in its directory until it's completed. Then the directory
	// is renamed while the object is assembled, and removed once the object
	// is linked, or renamed back when it can't be.
	for range 2 {
		res, err := p.getUploadPart(bucket, uploadDir, input)
		if !errors.Is(err, errUploadDirGone) {
			return res, err
		}

		// The parts stay in the renamed directory until the object is
		// linked, and are removed right after. So a part that can't be read
		// there is looked for in the object before that is reported.
		claimedDir := p.claimedUploadDir(bucket, objdir, uploadID)
		var claimedRes *s3.GetPartOutput
		claimedErr := errUploadDirGone
		if claimedDir != "" {
			claimedRes, claimedErr = p.getUploadPart(bucket, claimedDir, input)
			if claimedErr == nil {
				return claimedRes, nil
			}
		}

		res, err = p.getCompletedPart(ctx, bucket, object, input, preRead)
		if !errors.Is(err, errNoUploadObject) {
			return res, err
		}
		if !errors.Is(claimedErr, errUploadDirGone) {
			return claimedRes, claimedErr
		}
		if claimedDir != "" {
			// the upload is between its directory and its object
			return nil, s3err.GetAPIError(s3err.ErrSlowDown)
		}

		// a failed CompleteMultipartUpload puts the directory back
		if _, err := os.Stat(p.ObjectPath(bucket, uploadDir)); err != nil {
			break
		}
	}

	return nil, s3err.GetNoSuchPartUploadErr(uploadID)
}

var (
	// errUploadDirGone is returned for an upload without a directory of its
	// own: it never existed, was aborted, or is past its completion
	errUploadDirGone = errors.New("upload directory is gone")
	// errNoUploadObject is returned when no object was written by the upload
	errNoUploadObject = errors.New("no object of the upload")
)

// getUploadPart reads a part of an upload that hasn't been completed, from
// the directory of the upload mpPath. The part file is opened first and
// everything else is read from the open file: an UploadPart replacing the
// part links a new file in its place, and an abort or a completion takes the
// directory away, while this one keeps its own ETag, checksum and data.
func (p *Posix) getUploadPart(bucket, mpPath string, input *s3.GetPartInput) (*s3.GetPartOutput, error) {
	uploadID := *input.UploadId
	partNumber := *input.PartNumber
	partPath := filepath.Join(mpPath, fmt.Sprintf("%v", partNumber))
	fullPartPath := p.ObjectPath(bucket, partPath)

	found := &s3.GetPartOutput{
		MultipartUploadStatus: types.MultipartUploadStatusInProgress,
	}

	f, err := openForRead(fullPartPath, p.enableODirect)
	if IsEntryGone(err) {
		// the part is missing, or the whole upload is
		_, err := os.Stat(p.ObjectPath(bucket, mpPath))
		if IsEntryGone(err) {
			return nil, errUploadDirGone
		}
		if err != nil {
			return nil, fmt.Errorf("stat upload: %w", err)
		}
		return found, s3err.GetNoSuchPartErr(uploadID, partNumber)
	}
	if err != nil {
		return nil, fmt.Errorf("open part: %w", err)
	}
	bodyOwned := false
	defer func() {
		if !bodyOwned {
			f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat part: %w", err)
	}

	b, err := p.meta.RetrieveAttribute(f, bucket, partPath, etagkey)
	if IsEntryGone(err) || errors.Is(err, meta.ErrNoSuchKey) {
		// A part is stored with its ETag, so the ETag is missing only when
		// the metadata is kept apart from the part file and went away with
		// the directory
		return nil, errUploadDirGone
	}
	if err != nil {
		return nil, fmt.Errorf("get part etag: %w", err)
	}
	etag := string(b)

	data, err := p.openPartData(f, bucket, partPath, fi)
	if err != nil {
		return found, err
	}
	size := data.size
	start, length, isValid, err := backend.ParseObjectRange(size, getString(input.Range))
	if err != nil {
		return found, err
	}
	var contentRange *string
	if isValid {
		contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %v-%v/%v", start, start+length-1, size))
	}

	// the checksum is of the whole part
	var checksums s3response.Checksum
	if input.ChecksumMode == types.ChecksumModeEnabled && length == size {
		checksums, err = p.retrieveChecksums(f, bucket, partPath)
		if IsEntryGone(err) {
			return nil, errUploadDirGone
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get part checksum: %w", err)
		}
		if checksums.Algorithm == "" {
			// a part of an upload without a checksum algorithm has the
			// crc64nvme its object's checksum is built from
			crc64nvme, err := p.meta.RetrieveAttribute(f, bucket, partPath, partCrc64nvme)
			if IsEntryGone(err) {
				return nil, errUploadDirGone
			}
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return nil, fmt.Errorf("get part crc64nvme: %w", err)
			}
			if err == nil {
				checksums.CRC64NVME = backend.GetPtrFromString(string(crc64nvme))
			}
		}
	}

	body, err := data.reader(start, length, func(off, length int64) (io.ReadCloser, error) {
		return buildGetObjectBody(f, fullPartPath, off, length, fi.Size(), p.enableODirect, p.ioBufferSize)
	})
	if err != nil {
		return nil, fmt.Errorf("build part body: %w", err)
	}
	// The body owns the file and closes it when the response is consumed.
	bodyOwned = true

	return &s3.GetPartOutput{
		AcceptRanges:          backend.GetPtrFromString("bytes"),
		Body:                  body,
		ContentLength:         &length,
		ContentRange:          contentRange,
		ETag:                  &etag,
		MultipartUploadStatus: types.MultipartUploadStatusInProgress,
		StorageClass:          types.StorageClassStandard,
		ChecksumCRC32:         checksums.CRC32,
		ChecksumCRC32C:        checksums.CRC32C,
		ChecksumSHA1:          checksums.SHA1,
		ChecksumSHA256:        checksums.SHA256,
		ChecksumCRC64NVME:     checksums.CRC64NVME,
		ChecksumSHA512:        checksums.SHA512,
		ChecksumMD5:           checksums.MD5,
		ChecksumXXHASH64:      checksums.XXHASH64,
		ChecksumXXHASH3:       checksums.XXHASH3,
		ChecksumXXHASH128:     checksums.XXHASH128,
		ServerSideEncryption:  data.envelope.ServerSideEncryption(),
		SSEKMSKeyId:           data.envelope.ReportedKMSKeyID(),
		BucketKeyEnabled:      data.envelope.ReportedBucketKey(),
	}, nil
}

// claimedUploadDir returns the directory of the upload while a
// CompleteMultipartUpload has it renamed to assemble the object, and "" when
// none has
func (p *Posix) claimedUploadDir(bucket, objdir, uploadID string) string {
	ents, err := os.ReadDir(p.ObjectPath(bucket, objdir))
	if err != nil {
		return ""
	}

	prefix := uploadID + "."
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), inProgressSuffix) {
			return filepath.Join(objdir, e.Name())
		}
	}
	return ""
}

// getCompletedPart reads a part of a completed upload from the object the
// upload was assembled into
func (p *Posix) getCompletedPart(ctx context.Context, bucket, object string, input *s3.GetPartInput, preRead func(f *os.File) error) (*s3.GetPartOutput, error) {
	uploadID := *input.UploadId
	partNumber := *input.PartNumber

	upload, err := p.openUploadObject(ctx, bucket, object, uploadID)
	if err != nil {
		return nil, err
	}
	f := upload.f
	bodyOwned := false
	defer func() {
		if !bodyOwned {
			f.Close()
		}
	}()

	found := &s3.GetPartOutput{
		MultipartUploadStatus: types.MultipartUploadStatusCompleted,
	}
	if upload.versionId != "" {
		found.VersionId = &upload.versionId
	}

	// The offsets are of parts 1..len(parts) only when the upload is known to
	// have been completed with those part numbers. An object completed before
	// that was recorded is answered the same as one completed with others.
	if !upload.mpMeta.Consecutive {
		return found, s3err.GetAPIError(s3err.ErrGetPartNonConsecutiveParts)
	}
	parts := upload.mpMeta.Parts
	if int(partNumber) > len(parts) {
		return found, s3err.GetNoSuchPartErr(uploadID, partNumber)
	}

	// parts holds the offsets the parts end at
	var offset int64
	if partNumber > 1 {
		offset = parts[partNumber-2]
	}
	size := parts[partNumber-1] - offset

	start, length, isValid, err := backend.ParseObjectRange(size, getString(input.Range))
	if err != nil {
		return found, err
	}
	var contentRange *string
	if isValid {
		contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %v-%v/%v", start, start+length-1, size))
	}

	if preRead != nil {
		err = preRead(f)
		if err != nil {
			return found, err
		}
	}

	data, err := p.openPartData(f, upload.bucket, upload.object, upload.fi)
	if err != nil {
		return found, err
	}

	// Only the parts of a composite checksum are checksums of their own
	var algo types.ChecksumAlgorithm
	if input.ChecksumMode == types.ChecksumModeEnabled && length == size {
		objChecksums, err := p.retrieveChecksums(f, upload.bucket, upload.object)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get object checksums: %w", err)
		}
		if objChecksums.Type == types.ChecksumTypeComposite {
			algo = objChecksums.Algorithm
		}
	}

	// The ETag the part was uploaded with is stored with the object when it
	// fits there. The part is read for it otherwise, and for its checksum.
	var etag string
	if len(upload.mpMeta.ETags) == len(parts) {
		etag = upload.mpMeta.ETags[partNumber-1]
	}
	var checksums s3response.Checksum
	if etag == "" || algo != "" {
		hashedETag, sum, err := p.hashObjectPart(f, data, offset, size, etag == "", algo)
		if err != nil {
			return nil, err
		}
		if etag == "" {
			etag = hashedETag
		}
		if algo != "" {
			checksums.SetSum(algo, &sum)
		}
	}

	body, err := data.reader(offset+start, length, func(off, length int64) (io.ReadCloser, error) {
		return buildGetObjectBody(f, upload.path, off, length, upload.fi.Size(), false, p.ioBufferSize)
	})
	if err != nil {
		return nil, fmt.Errorf("build part body: %w", err)
	}
	// The body owns the file and closes it when the response is consumed.
	bodyOwned = true

	return &s3.GetPartOutput{
		AcceptRanges:          backend.GetPtrFromString("bytes"),
		Body:                  body,
		ContentLength:         &length,
		ContentRange:          contentRange,
		ETag:                  &etag,
		MultipartUploadStatus: types.MultipartUploadStatusCompleted,
		StorageClass:          types.StorageClassStandard,
		VersionId:             found.VersionId,
		ChecksumCRC32:         checksums.CRC32,
		ChecksumCRC32C:        checksums.CRC32C,
		ChecksumSHA1:          checksums.SHA1,
		ChecksumSHA256:        checksums.SHA256,
		ChecksumCRC64NVME:     checksums.CRC64NVME,
		ChecksumSHA512:        checksums.SHA512,
		ChecksumMD5:           checksums.MD5,
		ChecksumXXHASH64:      checksums.XXHASH64,
		ChecksumXXHASH3:       checksums.XXHASH3,
		ChecksumXXHASH128:     checksums.XXHASH128,
		ServerSideEncryption:  data.envelope.ServerSideEncryption(),
		SSEKMSKeyId:           data.envelope.ReportedKMSKeyID(),
		BucketKeyEnabled:      data.envelope.ReportedBucketKey(),
	}, nil
}

// uploadObject is the open file of an object written by a multipart upload.
// bucket and object are the names its attributes are stored under, which are
// those of its place in the versioning directory for a noncurrent version.
type uploadObject struct {
	f         *os.File
	path      string
	fi        fs.FileInfo
	bucket    string
	object    string
	versionId string
	mpMeta    backend.MpUploadMetadata
}

// openUploadObject opens the object the upload was completed into: the
// object at the key, or one of its versions when the object was replaced or
// deleted since. It returns errNoUploadObject when there is none.
func (p *Posix) openUploadObject(ctx context.Context, bucket, object, uploadID string) (*uploadObject, error) {
	upload, err := p.openObjectOfUpload(bucket, object, uploadID)
	if err == nil {
		if p.versioningEnabled() {
			upload.versionId, err = p.liveObjVersionId(ctx, upload.f, bucket, object)
			if err != nil {
				upload.f.Close()
				return nil, err
			}
		}
		return upload, nil
	}
	if !errors.Is(err, errNoUploadObject) || !p.versioningEnabled() {
		return nil, err
	}

	versionBucket := filepath.Join(p.versioningDir, bucket)
	versionDir := genObjVersionKey(object)
	ents, err := os.ReadDir(p.ObjectPath(versionBucket, versionDir))
	if IsEntryGone(err) {
		return nil, errNoUploadObject
	}
	if err != nil {
		return nil, fmt.Errorf("read object versions: %w", err)
	}

	for i, e := range ents {
		if i%128 == 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
		}

		upload, err := p.openObjectOfUpload(versionBucket, filepath.Join(versionDir, e.Name()), uploadID)
		if errors.Is(err, errNoUploadObject) {
			continue
		}
		if err != nil {
			return nil, err
		}
		upload.versionId = e.Name()
		return upload, nil
	}

	return nil, errNoUploadObject
}

// openObjectOfUpload opens the object file at bucket/object when it holds
// the data of the upload. The upload ID is read from the open file, so the
// data served is the one of that upload even if the object is replaced
// right after.
func (p *Posix) openObjectOfUpload(bucket, object, uploadID string) (_ *uploadObject, err error) {
	path := p.ObjectPath(bucket, object)

	// The part may have to be hashed before it's sent, which takes buffered
	// reads: the file isn't opened with O_DIRECT.
	f, err := openForRead(path, false)
	if IsEntryGone(err) || isErrNameTooLong(err) {
		return nil, errNoUploadObject
	}
	if err != nil {
		return nil, fmt.Errorf("open object: %w", err)
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat object: %w", err)
	}
	if fi.IsDir() {
		return nil, errNoUploadObject
	}

	mpMetaBytes, err := p.meta.RetrieveAttribute(f, bucket, object, mpMetaKey)
	if errors.Is(err, meta.ErrNoSuchKey) || IsEntryGone(err) {
		return nil, errNoUploadObject
	}
	if err != nil {
		return nil, fmt.Errorf("get object multipart metadata: %w", err)
	}
	mpMeta, err := backend.UnmarshalMpUploadMetadata(mpMetaBytes, false)
	if err != nil {
		return nil, fmt.Errorf("parse object multipart metadata: %w", err)
	}
	if mpMeta.UploadID != uploadID {
		return nil, errNoUploadObject
	}
	// an object changed outside of the gateway no longer holds the data of
	// the upload, and GetObject serves it as a single part
	if p.etagStale(f, bucket, object, fi) {
		return nil, errNoUploadObject
	}

	return &uploadObject{
		f:      f,
		path:   path,
		fi:     fi,
		bucket: bucket,
		object: object,
		mpMeta: mpMeta,
	}, nil
}

// hashObjectPart reads the size bytes at offset of a completed upload's
// object, whose data in f is data, for what isn't stored about the part there:
// with withETag the ETag it was uploaded with, and with algo its checksum
func (p *Posix) hashObjectPart(f *os.File, data *objectData, offset, size int64, withETag bool, algo types.ChecksumAlgorithm) (etag string, checksum string, err error) {
	rdr, err := data.sectionReader(f, offset, size)
	if err != nil {
		return "", "", fmt.Errorf("read part: %w", err)
	}

	// the ETag of a part is its MD5, or its crc64nvme with dataIntegrityEtag
	var md5hash hash.Hash
	var crc64nvmeRdr *utils.HashReader
	if withETag && p.dataIntegrityEtag {
		crc64nvmeRdr, err = utils.NewHashReader(rdr, "", utils.HashTypeCRC64NVME)
		if err != nil {
			return "", "", fmt.Errorf("initialize crc64nvme hash reader: %w", err)
		}
		rdr = crc64nvmeRdr
	} else if withETag {
		md5hash = md5.New()
		rdr = io.TeeReader(rdr, md5hash)
	}

	var checksumRdr *utils.HashReader
	if algo != "" {
		checksumRdr, err = utils.NewHashReader(rdr, "", utils.HashType(strings.ToLower(string(algo))))
		if err != nil {
			return "", "", fmt.Errorf("initialize hash reader: %w", err)
		}
		rdr = checksumRdr
	}

	buf := p.getIOBuffer()
	defer p.putIOBuffer(buf)

	var read int64
	for {
		n, err := rdr.Read(buf)
		read += int64(n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("read part: %w", err)
		}
	}
	if read != size {
		return "", "", fmt.Errorf("read part: %w", io.ErrUnexpectedEOF)
	}

	switch {
	case crc64nvmeRdr != nil:
		etag = fmt.Sprintf("\"CRC64NVME-%s\"", crc64nvmeRdr.Sum())
	case md5hash != nil:
		etag = backend.GenerateEtag(md5hash)
	}
	if withETag {
		etag, err = data.key.ETag(etag)
		if err != nil {
			return "", "", fmt.Errorf("get encrypted part etag: %w", err)
		}
	}
	if checksumRdr != nil {
		checksum = checksumRdr.Sum()
	}

	return etag, checksum, nil
}

type hashConfig struct {
	value    *string
	hashType utils.HashType
}

func (p *Posix) UploadPart(ctx context.Context, input *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	return p.UploadPartWithPostFunc(ctx, input, func(*os.File) error { return nil })
}

func (p *Posix) UploadPartWithPostFunc(ctx context.Context, input *s3.UploadPartInput, postprocess func(f *os.File) error) (_ *s3.UploadPartOutput, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	if input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	bucket := *input.Bucket
	object := *input.Key
	uploadID := *input.UploadId

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	part := input.PartNumber
	length := int64(0)
	if input.ContentLength != nil {
		length = *input.ContentLength
	}
	r := input.Body

	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	if err := p.ValidateUploadID(uploadID); err != nil {
		return nil, err
	}

	sum := sha256.Sum256([]byte(object))
	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	mpPath := filepath.Join(objdir, uploadID)

	_, err = os.Stat(p.ObjectPath(bucket, mpPath))
	if isParentDirGone(err) {
		return nil, s3err.GetNoSuchUploadErr(uploadID)
	}
	if err != nil {
		return nil, fmt.Errorf("stat uploadid: %w", err)
	}

	// A part of an upload with Object Lock parameters needs an integrity
	// check of its body
	if !backend.UploadPartHasIntegrityCheck(input) {
		_, err := p.meta.RetrieveAttribute(nil, bucket, mpPath, mpObjectLockKey)
		if err == nil {
			return nil, s3err.GetAPIError(s3err.ErrObjectLockPartChecksumRequired)
		}
		if !errors.Is(err, meta.ErrNoSuchKey) {
			if noSuch := p.noSuchUploadIfGone(bucket, mpPath, uploadID, err); noSuch != nil {
				return nil, noSuch
			}
			return nil, fmt.Errorf("get mp object lock: %w", err)
		}
	}

	dataKey, err := p.uploadDataKey(bucket, mpPath, input.SSECustomerKey)
	if err != nil {
		return nil, err
	}
	stagedSize, err := dataKey.Envelope().FileSize(length)
	if err != nil {
		return nil, fmt.Errorf("get encrypted part size: %w", err)
	}

	partPath := filepath.Join(mpPath, fmt.Sprintf("%v", *part))
	partTarget := uploadPartTarget{
		bucket:   bucket,
		objdir:   objdir,
		mpPath:   mpPath,
		partPath: partPath,
		uploadID: uploadID,
	}

	f, err := p.openTmpFile(p.ObjectPath(bucket, MetaTmpDir),
		bucket, partPath, stagedSize, acct, doFalloc, odirectAllowed)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			drainBody(r)
			return nil, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			drainBody(r)
			return nil, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return nil, fmt.Errorf("open temp file: %w", err)
	}
	f.setNoRecreateDir()
	defer f.cleanup()

	// When dataIntegrityEtag is enabled, MD5 is never used for the part ETag,
	// so skip both md5.New() and the per-byte TeeReader overhead.
	var md5hash hash.Hash
	var tr io.Reader
	if p.dataIntegrityEtag {
		tr = r
	} else {
		md5hash = md5.New()
		tr = io.TeeReader(r, md5hash)
	}

	chRdr, chunkUpload := input.Body.(middlewares.ChecksumReader)
	isTrailingChecksum := chunkUpload && chRdr.Algorithm() != ""

	// user input checksum algorithm: either with chunk uploads or with request headers
	var inputChAlgo utils.HashType
	// user input checksum value specified with request headers
	var inputSum string

	if !isTrailingChecksum {
		hashConfigs := []hashConfig{
			{input.ChecksumCRC32, utils.HashTypeCRC32},
			{input.ChecksumCRC32C, utils.HashTypeCRC32C},
			{input.ChecksumSHA1, utils.HashTypeSha1},
			{input.ChecksumSHA256, utils.HashTypeSha256},
			{input.ChecksumCRC64NVME, utils.HashTypeCRC64NVME},
			{input.ChecksumSHA512, utils.HashTypeSha512},
			{input.ChecksumMD5, utils.HashTypeMd5},
			{input.ChecksumXXHASH64, utils.HashTypeXXHASH64},
			{input.ChecksumXXHASH3, utils.HashTypeXXHASH3},
			{input.ChecksumXXHASH128, utils.HashTypeXXHASH128},
		}

		for _, config := range hashConfigs {
			if config.value != nil {
				inputChAlgo = config.hashType
				inputSum = *config.value
				break
			}
		}
	} else {
		inputChAlgo = utils.HashType(chRdr.Algorithm())
	}

	exposeChecksum := inputChAlgo != ""

	checksums, err := p.retrieveChecksums(nil, bucket, mpPath)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		if noSuch := p.noSuchUploadIfGone(bucket, mpPath, uploadID, err); noSuch != nil {
			return nil, noSuch
		}
		return nil, fmt.Errorf("retrieve mp checksum: %w", err)
	}

	// If checksum isn't provided for the part,
	// but it has been provided on mp initialization
	// and checksum type is 'COMPOSITE', return mismatch error
	if inputChAlgo == "" && checksums.Type == types.ChecksumTypeComposite {
		return nil, s3err.GetChecksumTypeMismatchErr(checksums.Algorithm, "null")
	}

	// Check if the provided checksum algorithm match
	// the one specified on mp initialization
	if inputChAlgo != "" && checksums.Type != "" {
		algo := types.ChecksumAlgorithm(strings.ToUpper(string(inputChAlgo)))
		if checksums.Algorithm != algo {
			return nil, s3err.GetChecksumTypeMismatchErr(checksums.Algorithm, algo)
		}
	}

	if inputChAlgo == "" {
		// default to crc64nvme
		inputChAlgo = utils.HashTypeCRC64NVME
	}

	// hashreader is responsible to calculate and validate
	// user input checksums
	var hashRdr *utils.HashReader
	// crc64nvmeRdr is used to calculate the object crc64nvme
	// only for internal usage
	var crc64nvmeRdr *utils.HashReader

	if checksums.Type == "" {
		if inputChAlgo != utils.HashTypeCRC64NVME {
			// if the input checksum algorithm isn't crc64nvme, create a
			// crc64nvme reader no matter if checksum is
			// received from chunk reader or request headers.
			crc64nvmeRdr, err = utils.NewHashReader(tr, "", utils.HashTypeCRC64NVME)
			if err != nil {
				return nil, fmt.Errorf("initialize crc64nvme hash reader: %w", err)
			}
			tr = crc64nvmeRdr
		}

		if !isTrailingChecksum {
			// create a new hash reader for the user input checksum for calculation
			// if the checksum doesn't come from chunk readers
			hashRdr, err = utils.NewHashReader(tr, inputSum, inputChAlgo)
			if err != nil {
				return nil, fmt.Errorf("initialize hash reader: %w", err)
			}

			tr = hashRdr
		}
	} else {
		// if no checksum algorithm or precalculated checksum is
		// provided, but one has been on multipart upload initialization,
		// anyways calculate and store the uploaded part checksum
		if !isTrailingChecksum {
			chAlgo := utils.HashType(strings.ToLower(string(checksums.Algorithm)))
			hashRdr, err = utils.NewHashReader(tr, inputSum, chAlgo)
			if err != nil {
				return nil, fmt.Errorf("initialize hash reader: %w", err)
			}

			tr = hashRdr
		}
		// When dataIntegrityEtag is enabled and the mp algo isn't CRC64NVME,
		// wrap the reader chain with an internal CRC64NVME reader so the part
		// ETag can be CRC64NVME-based (trailing or non-trailing).
		if p.dataIntegrityEtag && checksums.Algorithm != types.ChecksumAlgorithmCrc64nvme {
			crc64nvmeRdr, err = utils.NewHashReader(tr, "", utils.HashTypeCRC64NVME)
			if err != nil {
				return nil, fmt.Errorf("initialize internal crc64nvme reader: %w", err)
			}
			tr = crc64nvmeRdr
		}
	}

	var encrypter *sse.Encrypter
	if dataKey != nil {
		encrypter, err = p.encryptData(tr, dataKey, partPath)
		if err != nil {
			return nil, fmt.Errorf("initialize encryption: %w", err)
		}
		tr = encrypter
	}

	buf := p.getIOBuffer()
	defer p.putIOBuffer(buf)

	_, err = f.copyFrom(tr, buf)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			drainBody(tr)
			return nil, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			drainBody(tr)
			return nil, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		// Return the error itself, if it implements the s3err.S3Error interface
		if _, ok := err.(s3err.S3Error); ok {
			return nil, err
		}
		return nil, fmt.Errorf("write part data: %w", err)
	}

	// Generate the part ETag.
	// When dataIntegrityEtag is enabled, use CRC64NVME instead of MD5.
	// CRC64NVME is available from: hashRdr/chRdr when the mp or input algo
	// is already CRC64NVME, or from crc64nvmeRdr which is always set up in
	// the non-CRC64NVME paths (checksums.Type=="" branch) or was just added
	// above in the storeChecksum branch.
	var etag string
	if p.dataIntegrityEtag {
		var crc64Sum string
		isCrc64 := checksums.Algorithm == types.ChecksumAlgorithmCrc64nvme ||
			(checksums.Type == "" && inputChAlgo == utils.HashTypeCRC64NVME)
		if isCrc64 {
			if isTrailingChecksum {
				crc64Sum = chRdr.Checksum()
			} else {
				crc64Sum = hashRdr.Sum()
			}
		} else {
			crc64Sum = crc64nvmeRdr.Sum()
		}
		etag = fmt.Sprintf("\"CRC64NVME-%s\"", crc64Sum)
	} else {
		etag = backend.GenerateEtag(md5hash)
	}
	etag, err = dataKey.ETag(etag)
	if err != nil {
		return nil, fmt.Errorf("get encrypted part etag: %w", err)
	}

	err = postprocess(f.File())
	if err != nil {
		return nil, fmt.Errorf("upload part post process failed: %w", err)
	}

	if _, err := os.Stat(p.ObjectPath(bucket, mpPath)); isParentDirGone(err) {
		return nil, s3err.GetNoSuchUploadErr(uploadID)
	}

	err = p.meta.StoreAttribute(f.File(), bucket, partPath, etagkey, []byte(etag))
	if err != nil {
		return nil, p.uploadPartMetaErr(partTarget, "set etag attr", err)
	}

	if encrypter != nil {
		err = p.storeEncryption(f.File(), bucket, partPath, dataKey.Envelope(), encrypter.Size(), stagedSize)
		if err != nil {
			return nil, p.uploadPartMetaErr(partTarget, "store part encryption", err)
		}
	}

	res := &s3.UploadPartOutput{
		ETag:                 &etag,
		ServerSideEncryption: dataKey.Envelope().ServerSideEncryption(),
		SSEKMSKeyId:          dataKey.Envelope().ReportedKMSKeyID(),
		BucketKeyEnabled:     dataKey.Envelope().ReportedBucketKey(),
		SSECustomerAlgorithm: input.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
	}

	// if a checksum algorithm has been provided on mp initiation
	// the checksums should be stored, otherwise only returned
	// in the response without storing
	storeChecksum := checksums.Type != ""

	if storeChecksum {
		checksum := s3response.Checksum{
			Algorithm: checksums.Algorithm,
		}

		var sum string
		if isTrailingChecksum {
			sum = chRdr.Checksum()
		}
		if hashRdr != nil {
			sum = hashRdr.Sum()
		}

		checksum.SetSum(checksums.Algorithm, &sum)
		setUploadPartChecksum(res, checksums.Algorithm, &sum)

		err := p.storeChecksums(f.File(), bucket, partPath, checksum)
		if err != nil {
			return nil, p.uploadPartMetaErr(partTarget, "store checksum", err)
		}
	} else {
		var internalCrc64NvmeSum string
		if inputChAlgo == utils.HashTypeCRC64NVME {
			if isTrailingChecksum {
				internalCrc64NvmeSum = chRdr.Checksum()
			} else {
				internalCrc64NvmeSum = hashRdr.Sum()
			}
		} else {
			internalCrc64NvmeSum = crc64nvmeRdr.Sum()
		}

		err := p.meta.StoreAttribute(f.File(), bucket, partPath, partCrc64nvme, []byte(internalCrc64NvmeSum))
		if err != nil {
			return nil, p.uploadPartMetaErr(partTarget, "store part internal crc64nvme", err)
		}

		if exposeChecksum {
			var sumToReturn string
			if isTrailingChecksum {
				sumToReturn = chRdr.Checksum()
			} else {
				sumToReturn = hashRdr.Sum()
			}

			switch inputChAlgo {
			case utils.HashTypeCRC32:
				res.ChecksumCRC32 = &sumToReturn
			case utils.HashTypeCRC32C:
				res.ChecksumCRC32C = &sumToReturn
			case utils.HashTypeSha1:
				res.ChecksumSHA1 = &sumToReturn
			case utils.HashTypeSha256:
				res.ChecksumSHA256 = &sumToReturn
			case utils.HashTypeCRC64NVME:
				res.ChecksumCRC64NVME = &sumToReturn
			case utils.HashTypeSha512:
				res.ChecksumSHA512 = &sumToReturn
			case utils.HashTypeMd5:
				res.ChecksumMD5 = &sumToReturn
			case utils.HashTypeXXHASH64:
				res.ChecksumXXHASH64 = &sumToReturn
			case utils.HashTypeXXHASH3:
				res.ChecksumXXHASH3 = &sumToReturn
			case utils.HashTypeXXHASH128:
				res.ChecksumXXHASH128 = &sumToReturn
			}
		}
	}

	err = f.link()
	if err != nil {
		return nil, p.uploadPartMetaErr(partTarget, "link object in namespace", err)
	}

	return res, nil
}

// uploadPartTarget identifies a multipart upload and a part within it for
// error mapping and sidecar cleanup when an upload disappears concurrently.
type uploadPartTarget struct {
	bucket   string
	objdir   string
	mpPath   string
	partPath string
	uploadID string
}

// noSuchUploadIfGone returns NoSuchUpload when err indicates a missing
// upload directory or a follow-up stat confirms mpPath is gone. Otherwise
// it returns nil so the caller can return the original error.
func (p *Posix) noSuchUploadIfGone(bucket, mpPath, uploadID string, err error) error {
	if isParentDirGone(err) {
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	if _, statErr := os.Stat(p.ObjectPath(bucket, mpPath)); isParentDirGone(statErr) {
		return s3err.GetNoSuchUploadErr(uploadID)
	}
	return nil
}

// uploadMissingAndUnclaimed reports whether the upload directory is gone and
// has no active CompleteMultipartUpload claim (.inprogress). Aborting
// tombstones (.aborting) are not live claims.
func (p *Posix) uploadMissingAndUnclaimed(part uploadPartTarget) bool {
	if _, err := os.Stat(p.ObjectPath(part.bucket, part.mpPath)); !isParentDirGone(err) {
		return false
	}
	entries, err := os.ReadDir(p.ObjectPath(part.bucket, part.objdir))
	if err != nil {
		return isParentDirGone(err)
	}
	prefix := part.uploadID + "."
	for _, e := range entries {
		if e.Name() == part.uploadID || (strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), inProgressSuffix)) {
			return false
		}
	}
	return true
}

// cleanupAbortedPartMeta deletes stale part sidecar attributes written after
// the upload was aborted or finished, leaving attributes untouched while an
// active upload or .inprogress completion claim still exists.
func (p *Posix) cleanupAbortedPartMeta(part uploadPartTarget) {
	if p.uploadMissingAndUnclaimed(part) {
		_ = p.meta.DeleteAttributes(part.bucket, part.partPath)
	}
}

// uploadPartMetaErr maps a part metadata or publish error to NoSuchUpload
// when the upload directory is gone, cleaning up any orphaned part sidecar
// metadata before returning.
func (p *Posix) uploadPartMetaErr(part uploadPartTarget, op string, err error) error {
	if noSuch := p.noSuchUploadIfGone(part.bucket, part.mpPath, part.uploadID, err); noSuch != nil {
		p.cleanupAbortedPartMeta(part)
		return noSuch
	}
	return fmt.Errorf("%s: %w", op, err)
}

func (p *Posix) UploadPartCopy(ctx context.Context, upi *s3.UploadPartCopyInput) (_ s3response.CopyPartResult, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(upi.SSECustomerAlgorithm, upi.SSECustomerKey, upi.SSECustomerKeyMD5,
		upi.CopySourceSSECustomerAlgorithm, upi.CopySourceSSECustomerKey, upi.CopySourceSSECustomerKeyMD5) {
		return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}
	defer release()

	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	if upi.Key == nil {
		return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	if !p.isBucketValid(*upi.Bucket) {
		return s3response.CopyPartResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, *upi.Bucket)
	}

	err = p.doesBucketExist(*upi.Bucket)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	if err := p.ValidateUploadID(*upi.UploadId); err != nil {
		return s3response.CopyPartResult{}, err
	}

	sum := sha256.Sum256([]byte(*upi.Key))
	objdir := filepath.Join(MetaTmpMultipartDir, fmt.Sprintf("%x", sum))
	mpPath := filepath.Join(objdir, *upi.UploadId)

	_, err = os.Stat(p.ObjectPath(*upi.Bucket, mpPath))
	if isParentDirGone(err) {
		return s3response.CopyPartResult{}, s3err.GetNoSuchUploadErr(*upi.UploadId)
	}
	if isErrNameTooLong(err) {
		return s3response.CopyPartResult{}, s3err.GetKeyTooLongErr(int64(len(*upi.Key)), 1024)
	}
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("stat uploadid: %w", err)
	}

	dataKey, err := p.uploadDataKey(*upi.Bucket, mpPath, upi.SSECustomerKey)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	partPath := filepath.Join(mpPath, fmt.Sprintf("%v", *upi.PartNumber))
	partTarget := uploadPartTarget{
		bucket:   *upi.Bucket,
		objdir:   objdir,
		mpPath:   mpPath,
		partPath: partPath,
		uploadID: *upi.UploadId,
	}

	srcBucket, srcKey, srcVersionId, err := backend.ParseCopySource(*upi.CopySource)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}
	srcObject := p.encodeKey(srcKey)
	if err := p.validateVersionId(srcVersionId); err != nil {
		return s3response.CopyPartResult{}, err
	}
	if !p.isBucketValid(srcBucket) {
		return s3response.CopyPartResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, srcBucket)
	}

	err = p.doesBucketExist(srcBucket)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	err = p.validateObjectName(srcBucket, srcObject)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	if upi.ExpectedSourceBucketOwner != nil && *upi.ExpectedSourceBucketOwner != "" {
		aclData, err := p.meta.RetrieveAttribute(nil, srcBucket, "", aclkey)
		if err != nil {
			return s3response.CopyPartResult{}, fmt.Errorf("get src bucket acl: %w", err)
		}
		srcAcl, err := auth.ParseACL(aclData)
		if err != nil {
			return s3response.CopyPartResult{}, err
		}
		if srcAcl.Owner != *upi.ExpectedSourceBucketOwner {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrAccessDenied)
		}
	}

	vStatus, err := p.getBucketVersioningStatus(ctx, srcBucket)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}
	vEnabled := p.isBucketVersioningEnabled(vStatus)

	if srcVersionId != "" {
		if !p.versioningEnabled() || !vEnabled {
			return s3response.CopyPartResult{}, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, srcVersionId)
		}
		vId, err := p.meta.RetrieveAttribute(nil, srcBucket, srcObject, versionIdKey)
		if errors.Is(err, fs.ErrNotExist) {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyPartResult{}, fmt.Errorf("get src object version id: %w", err)
		}

		if string(vId) != srcVersionId {
			srcBucket = filepath.Join(p.versioningDir, srcBucket)
			srcObject = filepath.Join(genObjVersionKey(srcObject), srcVersionId)
		}
	}

	objPath := p.ObjectPath(srcBucket, srcObject)
	fi, err := os.Stat(objPath)
	if errors.Is(err, fs.ErrNotExist) {
		if p.versioningEnabled() && vEnabled {
			return s3response.CopyPartResult{}, s3err.GetNoSuchVersionErr(srcKey, srcVersionId)
		}
		return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if isErrNameTooLong(err) {
		return s3response.CopyPartResult{}, s3err.GetKeyTooLongErr(int64(len(srcKey)), 1024)
	}
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("stat object: %w", err)
	}
	if strings.HasSuffix(srcObject, "/") != fi.IsDir() {
		return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := p.checkCopySourceDeleteMarker(srcBucket, srcObject, srcVersionId); err != nil {
		return s3response.CopyPartResult{}, err
	}
	if fi.IsDir() {
		isObj, err := p.isDirObject(srcBucket, srcObject)
		if err != nil {
			return s3response.CopyPartResult{}, err
		}
		if !isObj {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}

	srcf, err := os.Open(objPath)
	if errors.Is(err, fs.ErrNotExist) {
		return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("open object: %w", err)
	}
	defer srcf.Close()

	// the size, the etag and the data are those of the file that is copied
	fi, err = srcf.Stat()
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("stat object: %w", err)
	}
	srcData, err := p.openObjectData(srcf, srcBucket, srcObject, fi, nil)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	startOffset, length, err := backend.ParseCopySourceRange(srcData.size, *upi.CopySourceRange)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}
	if length > p.copyObjectThreshold {
		return s3response.CopyPartResult{}, s3err.GetCopySourceObjectTooLargeErr(p.copyObjectThreshold)
	}

	// evaluate preconditions
	srcEtag, _, _ := p.objectEtag(srcf, srcBucket, srcObject, fi)

	err = backend.EvaluateCopySourcePreconditions(srcEtag, fi.ModTime(), backend.PreConditions{
		IfMatch:       upi.CopySourceIfMatch,
		IfNoneMatch:   upi.CopySourceIfNoneMatch,
		IfModSince:    upi.CopySourceIfModifiedSince,
		IfUnmodeSince: upi.CopySourceIfUnmodifiedSince,
	})
	if err != nil {
		return s3response.CopyPartResult{}, err
	}

	err = p.unlock(srcData, upi.CopySourceSSECustomerKey, s3err.ErrSSECKeyMismatch)
	if err != nil {
		return s3response.CopyPartResult{}, err
	}
	stagedSize, err := dataKey.Envelope().FileSize(length)
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("get encrypted part size: %w", err)
	}

	f, err := p.openTmpFile(p.ObjectPath(*upi.Bucket, MetaTmpDir),
		*upi.Bucket, partPath, stagedSize, acct, doFalloc, odirectNotAllowed)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return s3response.CopyPartResult{}, fmt.Errorf("open temp file: %w", err)
	}
	f.setNoRecreateDir()
	defer f.cleanup()

	tr, err := srcData.sectionReader(srcf, startOffset, length)
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("read object: %w", err)
	}
	var md5hash hash.Hash
	if !p.dataIntegrityEtag {
		md5hash = md5.New()
		tr = io.TeeReader(tr, md5hash)
	}

	mpChecksums, err := p.retrieveChecksums(nil, *upi.Bucket, mpPath)
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		if noSuch := p.noSuchUploadIfGone(*upi.Bucket, mpPath, *upi.UploadId, err); noSuch != nil {
			return s3response.CopyPartResult{}, noSuch
		}
		return s3response.CopyPartResult{}, fmt.Errorf("retrieve mp checksums: %w", err)
	}

	var checksums s3response.Checksum
	var hashRdr *utils.HashReader
	var crc64nvmeRdr *utils.HashReader
	if mpChecksums.Algorithm != "" {
		hashRdr, err = utils.NewHashReader(tr, "", utils.HashType(strings.ToLower(string(mpChecksums.Algorithm))))
		if err != nil {
			return s3response.CopyPartResult{}, fmt.Errorf("initialize hash reader: %w", err)
		}
		tr = hashRdr
	} else {
		// if no checksum has been specified on multipart upload initiation
		// create an internal crc64nvme reader to calculate and stored the internal crc64nvme
		crc64nvmeRdr, err = utils.NewHashReader(tr, "", utils.HashTypeCRC64NVME)
		if err != nil {
			return s3response.CopyPartResult{}, fmt.Errorf("initialize internal crc64nvme reader: %w", err)
		}
		tr = crc64nvmeRdr
	}

	mpIsCrc64 := mpChecksums.Algorithm == types.ChecksumAlgorithmCrc64nvme
	if p.dataIntegrityEtag && crc64nvmeRdr == nil && !mpIsCrc64 {
		// still need a crc64nvme-derived ETag even though a different checksum is already being computed
		crc64nvmeRdr, err = utils.NewHashReader(tr, "", utils.HashTypeCRC64NVME)
		if err != nil {
			return s3response.CopyPartResult{}, fmt.Errorf("initialize etag crc64nvme reader: %w", err)
		}
		tr = crc64nvmeRdr
	}

	if dataKey != nil {
		tr, err = p.encryptData(tr, dataKey, partPath)
		if err != nil {
			return s3response.CopyPartResult{}, fmt.Errorf("initialize encryption: %w", err)
		}
	}

	_, err = io.Copy(f, tr)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			return s3response.CopyPartResult{}, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return s3response.CopyPartResult{}, fmt.Errorf("copy part data: %w", err)
	}

	if _, err := os.Stat(p.ObjectPath(*upi.Bucket, mpPath)); isParentDirGone(err) {
		return s3response.CopyPartResult{}, s3err.GetNoSuchUploadErr(*upi.UploadId)
	}

	if hashRdr != nil {
		algo := types.ChecksumAlgorithm(strings.ToUpper(string(hashRdr.Type())))
		checksums = s3response.Checksum{
			Algorithm: algo,
		}

		sum := hashRdr.Sum()
		checksums.SetSum(algo, &sum)

		err := p.storeChecksums(f.File(), *upi.Bucket, partPath, checksums)
		if err != nil {
			return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "store part checksum", err)
		}
	}

	if crc64nvmeRdr != nil {
		// store the internal crc64nvme
		internalCrc64NvmeSum := crc64nvmeRdr.Sum()
		err := p.meta.StoreAttribute(f.File(), *upi.Bucket, partPath, partCrc64nvme, []byte(internalCrc64NvmeSum))
		if err != nil {
			return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "store part internal crc64nvme", err)
		}
	} else if mpIsCrc64 && mpChecksums.Type == "" {
		// completion reads the internal crc64nvme when the checksum type is omitted
		err := p.meta.StoreAttribute(f.File(), *upi.Bucket, partPath, partCrc64nvme, []byte(hashRdr.Sum()))
		if err != nil {
			return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "store part internal crc64nvme", err)
		}
	}

	var etag string
	if p.dataIntegrityEtag {
		crcSum := ""
		if mpIsCrc64 {
			crcSum = hashRdr.Sum()
		} else {
			crcSum = crc64nvmeRdr.Sum()
		}
		etag = fmt.Sprintf("\"CRC64NVME-%s\"", crcSum)
	} else {
		etag = backend.GenerateEtag(md5hash)
	}
	etag, err = dataKey.ETag(etag)
	if err != nil {
		return s3response.CopyPartResult{}, fmt.Errorf("get encrypted part etag: %w", err)
	}
	err = p.meta.StoreAttribute(f.File(), *upi.Bucket, partPath, etagkey, []byte(etag))
	if err != nil {
		return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "set etag attr", err)
	}

	err = p.storeEncryption(f.File(), *upi.Bucket, partPath, dataKey.Envelope(), length, stagedSize)
	if err != nil {
		return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "store part encryption", err)
	}

	err = f.link()
	if err != nil {
		return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "link object in namespace", err)
	}

	fi, err = os.Stat(p.ObjectPath(*upi.Bucket, partPath))
	if err != nil {
		return s3response.CopyPartResult{}, p.uploadPartMetaErr(partTarget, "stat part path", err)
	}

	return s3response.CopyPartResult{
		ETag:                &etag,
		LastModified:        fi.ModTime(),
		CopySourceVersionId: srcVersionId,
		ChecksumCRC32:       checksums.CRC32,
		ChecksumCRC32C:      checksums.CRC32C,
		ChecksumSHA1:        checksums.SHA1,
		ChecksumSHA256:      checksums.SHA256,
		ChecksumCRC64NVME:   checksums.CRC64NVME,
		ChecksumSHA512:      checksums.SHA512,
		ChecksumMD5:         checksums.MD5,
		ChecksumXXHASH64:    checksums.XXHASH64,
		ChecksumXXHASH3:     checksums.XXHASH3,
		ChecksumXXHASH128:   checksums.XXHASH128,

		ServerSideEncryption: dataKey.Envelope().ServerSideEncryption(),
		SSEKMSKeyId:          dataKey.Envelope().ReportedKMSKeyID(),
		BucketKeyEnabled:     dataKey.Envelope().ReportedBucketKey(),
		SSECustomerAlgorithm: upi.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    upi.SSECustomerKeyMD5,
	}, nil
}

// getEmptyChecksumValue returns the base64-encoded checksum
// for an empty payload for the given algorithm defaulting to crc64nvme
func getEmptyChecksumValue(algo types.ChecksumAlgorithm) string {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return "AAAAAA=="
	case types.ChecksumAlgorithmCrc32c:
		return "AAAAAA=="
	case types.ChecksumAlgorithmSha1:
		return "2jmj7l5rSw0yVb/vlWAYkK/YBwk="
	case types.ChecksumAlgorithmSha256:
		return "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	case types.ChecksumAlgorithmSha512:
		return "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="
	case types.ChecksumAlgorithmMd5:
		return "1B2M2Y8AsgTpgAmY7PhCfg=="
	case types.ChecksumAlgorithmXxhash64:
		return "70bbN1HY6Zk="
	case types.ChecksumAlgorithmXxhash3:
		return "LQaABTjTlMI="
	case types.ChecksumAlgorithmXxhash128:
		return "maoG0wFHmNhgAcMkRo1Jfw=="
	default:
		// default to crc64nvme
		return "AAAAAAAAAAA="
	}
}

// checkPutPreconditions evaluates the conditional write headers against the
// object's current etag. Callers that publish an object must repeat this
// check while holding the object publish lock (lockObjectPublish) so that
// evaluation and publication are atomic per bucket/key.
func (p *Posix) checkPutPreconditions(bucket, object string, ifMatch, ifNoneMatch *string) error {
	if ifMatch == nil && ifNoneMatch == nil {
		return nil
	}
	if p.objectLockMode == ObjectLockModeNone {
		return s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	// the etag at the object path may be the one of the key with or
	// without the trailing slash
	fi, err := p.statLiveObject(bucket, object)
	if errors.Is(err, fs.ErrNotExist) {
		return backend.EvaluateObjectPutPreconditions("", ifMatch, ifNoneMatch, false)
	}

	// A delete marker as the current version leaves the key without an
	// object, although the directory of a directory object's delete marker
	// keeps the etag of the version it hides.
	isDel, err := p.isObjDeleteMarker(bucket, object)
	if isDel || errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
		return backend.EvaluateObjectPutPreconditions("", ifMatch, ifNoneMatch, false)
	}
	if err != nil {
		return err
	}

	f, fi := p.openForEtag(p.ObjectPath(bucket, object), fi)
	if f != nil {
		defer f.Close()
	}
	etagBytes, err := p.meta.RetrieveAttribute(f, bucket, object, etagkey)
	if err == nil && p.etagStale(f, bucket, object, fi) {
		etagBytes = []byte(staleEtag(fi))
	}
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, meta.ErrNoSuchKey) {
		return backend.EvaluateObjectPutPreconditions(string(etagBytes), ifMatch, ifNoneMatch, err == nil)
	}

	return nil
}

// checkDeletePreconditions evaluates the conditions of a delete of the
// current version of key. A key with no current version, including one
// whose current version is a delete marker, fails them with NoSuchKey.
func (p *Posix) checkDeletePreconditions(bucket, object string, conds backend.ObjectDeletePreconditions) error {
	if !conds.IsSet() {
		return nil
	}

	// the entry at the object path may be the object of the key with or
	// without the trailing slash
	fi, err := p.statLiveObject(bucket, object)
	if errors.Is(err, fs.ErrNotExist) {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if isErrNameTooLong(err) {
		return s3err.GetKeyTooLongErr(int64(len(object)), 1024)
	}
	if err != nil {
		return fmt.Errorf("stat object: %w", err)
	}

	// the directory of a directory object's delete marker keeps the etag
	// of the version it hides
	isDel, err := p.isObjDeleteMarker(bucket, object)
	if err != nil {
		return err
	}
	if isDel {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	f, fi := p.openForEtag(p.ObjectPath(bucket, object), fi)
	if f != nil {
		defer f.Close()
	}
	etag, _, _ := p.objectEtag(f, bucket, object, fi)
	size, err := p.objectSize(bucket, object, fi)
	if err != nil {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	return backend.EvaluateObjectDeletePreconditions(etag, fi.ModTime(), size, conds)
}

// snapshotObjVersion copies the current object at bucket/key into the
// versioning directory before the object is replaced, if versioning is
// configured for the bucket and there is an object to snapshot. An object
// that another request removes while it's copied isn't archived: the object
// path is looked at again then, as the removal may have restored another
// version there. The copy is returned, nil if none was made: a write that
// fails before it replaces the object discards it with
// discardArchivedVersion. absent reports that there was no object at the
// path to archive, which linkNewVersion publishes the new object over.
func (p *Posix) snapshotObjVersion(bucket, key string, vStatus types.BucketVersioningStatus, acct auth.Account) (_ *archivedVersion, absent bool, _ error) {
	if !p.versioningEnabled() || vStatus == "" {
		return nil, false, nil
	}

	for attempt := 0; ; attempt++ {
		archived, absent, err := p.snapshotCurrentObjVersion(bucket, key, vStatus, acct)
		if !errors.Is(err, errObjectGone) {
			return archived, absent, err
		}
		if attempt == maxVersionRestoreRetries {
			return nil, false, s3err.GetAPIError(s3err.ErrSlowDown)
		}
	}
}

// snapshotCurrentObjVersion makes one attempt of snapshotObjVersion.
// errObjectGone is returned when another request removes the object.
func (p *Posix) snapshotCurrentObjVersion(bucket, key string, vStatus types.BucketVersioningStatus, acct auth.Account) (_ *archivedVersion, absent bool, _ error) {
	isDir := strings.HasSuffix(key, "/")
	d, err := os.Stat(p.ObjectPath(bucket, key))
	if err != nil || d.IsDir() != isDir {
		// nothing to snapshot
		return nil, IsEntryGone(err), nil
	}
	if isDir {
		isObj, err := p.isDirObject(bucket, key)
		if err != nil {
			return nil, false, err
		}
		if !isObj {
			// nothing to snapshot
			return nil, false, nil
		}
	}

	var isVersionIdMissing bool
	if p.isBucketVersioningSuspended(vStatus) {
		vIdBytes, err := p.meta.RetrieveAttribute(nil, bucket, key, versionIdKey)
		if objPath := p.ObjectPath(bucket, key); versionPathGone(objPath, err) {
			return nil, false, errObjectGone
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, false, fmt.Errorf("get object versionId: %w", err)
		}
		isVersionIdMissing = len(vIdBytes) == 0
	}
	if isVersionIdMissing {
		return nil, false, nil
	}
	archived, err := p.createObjVersion(bucket, key, d.Size(), acct)
	if errors.Is(err, errObjectGone) {
		return nil, false, err
	}
	if err != nil {
		return nil, false, etagStatErr("create object version", err)
	}
	return archived, false, nil
}

// linkNewVersion publishes f, a new object at bucket/key, in place of the
// object that snapshotObjVersion archived as *archived, or found absent. A
// delete of the current version removes the object before it restores the
// previous version in its place: a snapshot in between finds no object, and
// the restored version would be replaced without being archived. The new
// object doesn't replace anything then, and when a version was restored in
// its place, that version is archived and replaced, up to
// maxVersionRestoreRetries times before SlowDown. *archived is set to the
// copy made. With metadata kept by path, the attributes of the new object are
// stored at the path already: the publish lock, which a delete of the current
// version holds too, keeps the restore out then, where it excludes.
func (p *Posix) linkNewVersion(f *tmpfile, bucket, key string, vStatus types.BucketVersioningStatus, acct auth.Account, absent bool, archived **archivedVersion) error {
	guard := absent && p.metaOnFiles()
	for attempt := 0; ; attempt++ {
		if guard {
			f.setNoReplace()
		} else {
			f.clearNoReplace()
		}
		err := f.link()
		if !f.linkRetryable(err) {
			return err
		}
		if attempt == maxVersionRestoreRetries {
			return s3err.GetAPIError(s3err.ErrSlowDown)
		}
		a, absent, err := p.snapshotObjVersion(bucket, key, vStatus, acct)
		if err != nil {
			return err
		}
		*archived = a
		guard = absent
	}
}

func (p *Posix) PutObject(ctx context.Context, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	defer release()

	return p.PutObjectWithPostFunc(ctx, po, func(*os.File) error { return nil })
}

func (p *Posix) PutObjectWithPostFunc(ctx context.Context, po s3response.PutObjectInput, postprocess func(f *os.File) error) (s3response.PutObjectOutput, error) {
	return p.putObject(ctx, po, nil, postprocess)
}

// putObject is PutObjectWithPostFunc, with copiedTags, when not nil, used as
// the object's tags instead of po.Tagging. CopyObject passes the source
// object's stored tags this way, so they are not validated again as if a
// client had sent them.
func (p *Posix) putObject(ctx context.Context, po s3response.PutObjectInput, copiedTags map[string]string, postprocess func(f *os.File) error) (_ s3response.PutObjectOutput, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(po.SSECustomerAlgorithm, po.SSECustomerKey, po.SSECustomerKeyMD5) {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	if po.Key == nil {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if !p.isBucketValid(*po.Bucket) {
		return s3response.PutObjectOutput{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, *po.Bucket)
	}
	err = p.doesBucketExist(*po.Bucket)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	object := p.encodeKey(*po.Key)
	err = p.validateObjectName(*po.Bucket, object)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	tags := copiedTags
	if tags == nil {
		tags, err = backend.ParseObjectTags(getString(po.Tagging))
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}
	}

	dataKey, err := p.newDataKey(*po.Bucket, *po.Key, encryptionRequest{
		algorithm:   po.ServerSideEncryption,
		customerKey: po.SSECustomerKey,
		kmsKeyID:    po.SSEKMSKeyId,
		kmsContext:  po.SSEKMSEncryptionContext,
		bucketKey:   po.BucketKeyEnabled,
	})
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	name := p.ObjectPath(*po.Bucket, object)

	// Fast-fail precondition check before the request body is staged. This
	// is only advisory: the authoritative check is repeated while holding
	// the object publish lock at commit time so that evaluation and
	// publication are atomic under concurrent writers.
	err = p.checkPutPreconditions(*po.Bucket, object, po.IfMatch, po.IfNoneMatch)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	uid, gid, doChown := p.getChownIDs(acct)

	contentLength := int64(0)
	if po.ContentLength != nil {
		contentLength = *po.ContentLength
	}

	chRdr, chunkUpload := po.Body.(middlewares.ChecksumReader)
	isTrailingChecksum := chunkUpload && chRdr.Algorithm() != ""

	checksumAlgorithm := po.ChecksumAlgorithm
	checksumValue := ""

	if isTrailingChecksum {
		checksumAlgorithm = types.ChecksumAlgorithm(strings.ToUpper(chRdr.Algorithm()))
		checksumValue = chRdr.Checksum()
	} else {
		hashConfigs := []hashConfig{
			{po.ChecksumCRC32, utils.HashTypeCRC32},
			{po.ChecksumCRC32C, utils.HashTypeCRC32C},
			{po.ChecksumSHA1, utils.HashTypeSha1},
			{po.ChecksumSHA256, utils.HashTypeSha256},
			{po.ChecksumCRC64NVME, utils.HashTypeCRC64NVME},
			{po.ChecksumSHA512, utils.HashTypeSha512},
			{po.ChecksumMD5, utils.HashTypeMd5},
			{po.ChecksumXXHASH64, utils.HashTypeXXHASH64},
			{po.ChecksumXXHASH3, utils.HashTypeXXHASH3},
			{po.ChecksumXXHASH128, utils.HashTypeXXHASH128},
		}

		for _, config := range hashConfigs {
			if config.value != nil {
				checksumAlgorithm = types.ChecksumAlgorithm(strings.ToUpper(string(config.hashType)))
				checksumValue = *config.value
				break
			}
		}

		if checksumAlgorithm == "" {
			// default to crc64nvme
			checksumAlgorithm = types.ChecksumAlgorithmCrc64nvme
		}
	}

	if strings.HasSuffix(object, "/") {
		// object is directory
		if contentLength != 0 {
			// posix directories can't contain data, send error
			// if reuests has a data payload associated with a
			// directory object
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrDirectoryObjectContainsData)
		}

		// serialize with competing writers to the same key and repeat the
		// precondition check authoritatively under the publish lock
		unlock, err := p.lockObjectPublish(ctx, *po.Bucket, object)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}
		defer unlock()

		err = p.checkPutPreconditions(*po.Bucket, object, po.IfMatch, po.IfNoneMatch)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}

		expectedSum := getEmptyChecksumValue(checksumAlgorithm)
		if checksumValue != "" && expectedSum != checksumValue {
			return s3response.PutObjectOutput{}, s3err.GetChecksumBadDigestErr(checksumAlgorithm)
		}

		// reject object lock settings the bucket doesn't support before
		// the directory object is changed
		if po.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn || po.ObjectLockMode != "" {
			err = p.isBucketObjectLockEnabled(*po.Bucket)
			if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
				return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
			}
			if err != nil {
				return s3response.PutObjectOutput{}, err
			}
		}

		vStatus, err := p.getBucketVersioningStatus(ctx, *po.Bucket)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}
		versioned := p.versioningEnabled() && vStatus != ""

		// In a versioned bucket the directory is kept across versions: its
		// current version is copied to the versioning directory first. A
		// put that fails before it stores its own version on the directory
		// leaves the version as it was, and discards the copy.
		archived, _, err := p.snapshotObjVersion(*po.Bucket, object, vStatus, acct)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}

		// makeDir makes the directory of the object
		makeDir := func() error {
			err := p.mkdirAll(name, uid, gid, doChown)
			if errors.Is(err, syscall.EDQUOT) {
				return s3err.GetAPIError(s3err.ErrQuotaExceeded)
			}
			if errors.Is(err, syscall.ENOSPC) {
				return s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
			}
			return err
		}

		// the null version is only removed below once the directory is
		// there, so that a put that can't make it removes nothing
		err = makeDir()
		if err != nil {
			p.discardArchivedVersion(*po.Bucket, object, archived)
			return s3response.PutObjectOutput{}, err
		}

		var versionID string
		if versioned {
			if p.isBucketVersioningSuspended(vStatus) {
				err = p.deleteNullVersionIdObject(*po.Bucket, object)
				if err != nil {
					p.discardArchivedVersion(*po.Bucket, object, archived)
					return s3response.PutObjectOutput{}, err
				}
			} else {
				versionID = ulid.Make().String()
			}
		}

		dirETag := emptyMD5
		if p.dataIntegrityEtag {
			dirETag = fmt.Sprintf("\"%s-%s\"", strings.ToUpper(string(checksumAlgorithm)), expectedSum)
		}
		dirETag, err = dataKey.ETag(dirETag)
		if err != nil {
			p.discardArchivedVersion(*po.Bucket, object, archived)
			return s3response.PutObjectOutput{}, fmt.Errorf("get encrypted object etag: %w", err)
		}

		// set empty checksum
		checksum := s3response.Checksum{
			Type:      types.ChecksumTypeFullObject,
			Algorithm: checksumAlgorithm,
		}

		checksum.SetSum(checksumAlgorithm, &expectedSum)

		// storeDirObject makes the directory, again when a delete removed
		// it, and stores the attributes of the new object on it
		storeDirObject := func() error {
			err := makeDir()
			if err != nil {
				return err
			}

			// The directory outlives the object it replaces, whether or
			// not the bucket is versioned: the new object starts with none
			// of the replaced object's attributes.
			err = p.clearDirObjectAttrs(*po.Bucket, object)
			if err != nil {
				return err
			}

			err = p.storeObjectMetadata(nil, *po.Bucket, object, po.Metadata)
			if err != nil {
				return fmt.Errorf("set object metadata: %w", err)
			}

			// set etag attribute to signify this dir was specifically put
			err = p.meta.StoreAttribute(nil, *po.Bucket, object, etagkey,
				[]byte(dirETag))
			if err != nil {
				return fmt.Errorf("set etag attr: %w", err)
			}

			err = p.storeEncryption(nil, *po.Bucket, object, dataKey.Envelope(), 0, 0)
			if err != nil {
				return err
			}

			// set "application/x-directory" content-type
			err = p.meta.StoreAttribute(nil, *po.Bucket, object, contentTypeHdr,
				[]byte(backend.DirContentType))
			if err != nil {
				return fmt.Errorf("set content-type attr: %w", err)
			}

			if getString(po.WebsiteRedirectLocation) != "" {
				err = p.meta.StoreAttribute(nil, *po.Bucket, object, websiteRedirectHdr,
					[]byte(*po.WebsiteRedirectLocation))
				if err != nil {
					return fmt.Errorf("set website-redirect-location attr: %w", err)
				}
			}

			err = p.storeChecksums(nil, *po.Bucket, object, checksum)
			if err != nil {
				return fmt.Errorf("store checksum: %w", err)
			}

			if versionID != "" {
				err = p.meta.StoreAttribute(nil, *po.Bucket, object, versionIdKey, []byte(versionID))
				if err != nil {
					return fmt.Errorf("set versionId attr: %w", err)
				}
			}
			return nil
		}

		// A delete of the current version by version id takes no lock, so
		// it can remove the directory while the new object is stored on
		// it, and make it again for a version it restores. The object is
		// stored again then, on the directory as it is by now: the new
		// object replaces the deleted one.
		for attempt := 0; ; attempt++ {
			err = storeDirObject()
			if err == nil {
				break
			}
			if !IsEntryGone(err) {
				return s3response.PutObjectOutput{}, err
			}
			if attempt == maxVersionRestoreRetries {
				return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrSlowDown)
			}
		}

		if versioned {
			// The directory mtime is the version's last modified time.
			// Setting it needs the directory to be owned by the gateway,
			// otherwise it's left as is.
			now := time.Now()
			_ = os.Chtimes(name, now, now)
		}

		// Set object tagging once the etag makes the directory an object
		if tags != nil {
			err := p.PutObjectTagging(withCtxNoSlot(ctx), *po.Bucket, *po.Key, "", tags)
			if err != nil {
				return s3response.PutObjectOutput{}, err
			}
		}

		err = p.putObjectLockSettings(ctx, po)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}

		// A directory object has no staged file to carry these attributes
		// before it is visible, so flush them here.
		if err := p.syncObjectMeta(*po.Bucket, object); err != nil {
			return s3response.PutObjectOutput{}, err
		}

		return s3response.PutObjectOutput{
			ETag:              dirETag,
			VersionID:         versionID,
			Size:              &contentLength,
			ChecksumType:      checksum.Type,
			ChecksumCRC32:     checksum.CRC32,
			ChecksumCRC32C:    checksum.CRC32C,
			ChecksumCRC64NVME: checksum.CRC64NVME,
			ChecksumSHA1:      checksum.SHA1,
			ChecksumSHA256:    checksum.SHA256,
			ChecksumSHA512:    checksum.SHA512,
			ChecksumMD5:       checksum.MD5,
			ChecksumXXHASH64:  checksum.XXHASH64,
			ChecksumXXHASH3:   checksum.XXHASH3,
			ChecksumXXHASH128: checksum.XXHASH128,

			ServerSideEncryption:    dataKey.Envelope().ServerSideEncryption(),
			SSEKMSKeyId:             dataKey.Envelope().ReportedKMSKeyID(),
			SSEKMSEncryptionContext: dataKey.Envelope().ReportedKMSContext(),
			BucketKeyEnabled:        dataKey.Envelope().ReportedBucketKey(),
			SSECustomerAlgorithm:    po.SSECustomerAlgorithm,
			SSECustomerKeyMD5:       po.SSECustomerKeyMD5,
		}, nil
	}

	vStatus, err := p.getBucketVersioningStatus(ctx, *po.Bucket)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	vEnabled := p.isBucketVersioningEnabled(vStatus)

	// object is file
	d, err := os.Stat(name)
	if err == nil && d.IsDir() {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}

	// Version snapshots are taken under the object publish lock below. This
	// keeps concurrent versioned overwrites ordered with their publications.
	conditional := po.IfMatch != nil || po.IfNoneMatch != nil
	if isErrNameTooLong(err) {
		return s3response.PutObjectOutput{}, s3err.GetKeyTooLongErr(int64(len(*po.Key)), 1024)
	}
	if isErrNotDir(err) {
		parentErr := handleParentDirError(name)
		if parentErr != nil {
			return s3response.PutObjectOutput{}, parentErr
		}
		// No parent is a file: the object is missing, and its parent
		// directories are made when it is published.
		err = fs.ErrNotExist
	}
	// A stale handle is a parent directory another client removed: like a
	// missing one, it is made again when the object is published.
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !isErrStale(err) {
		return s3response.PutObjectOutput{}, fmt.Errorf("stat object: %w", err)
	}

	stagedSize, err := dataKey.Envelope().FileSize(contentLength)
	if err != nil {
		return s3response.PutObjectOutput{}, fmt.Errorf("get encrypted object size: %w", err)
	}
	f, err := p.openObjectTmpFile(*po.Bucket, object, stagedSize,
		acct, doFalloc, odirectAllowed)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			drainBody(po.Body)
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			drainBody(po.Body)
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		return s3response.PutObjectOutput{}, fmt.Errorf("open temp file: %w", err)
	}
	defer f.cleanup()

	objsize := f.size

	// When dataIntegrityEtag is enabled the MD5 is never used, so skip
	// both the allocating md5.New() and the per-byte TeeReader overhead.
	var md5hash hash.Hash
	var rdr io.Reader
	if p.dataIntegrityEtag {
		rdr = po.Body
	} else {
		md5hash = md5.New()
		rdr = io.TeeReader(po.Body, md5hash)
	}

	var hashRdr *utils.HashReader
	if !isTrailingChecksum {
		hashRdr, err = utils.NewHashReader(rdr, checksumValue, utils.HashType(strings.ToLower(string(checksumAlgorithm))))
		if err != nil {
			return s3response.PutObjectOutput{}, fmt.Errorf("initialize hash reader: %w", err)
		}

		rdr = hashRdr
	}

	var encrypter *sse.Encrypter
	if dataKey != nil {
		encrypter, err = p.encryptData(rdr, dataKey, object)
		if err != nil {
			return s3response.PutObjectOutput{}, fmt.Errorf("initialize encryption: %w", err)
		}
		rdr = encrypter
	}

	buf := p.getIOBuffer()
	defer p.putIOBuffer(buf)

	_, err = f.copyFrom(rdr, buf)
	if err != nil {
		if errors.Is(err, syscall.EDQUOT) {
			drainBody(rdr)
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrQuotaExceeded)
		}
		if errors.Is(err, syscall.ENOSPC) {
			drainBody(rdr)
			return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
		}
		// Return the error itself, if it implements the s3err.S3Error interface
		if _, ok := err.(s3err.S3Error); ok {
			return s3response.PutObjectOutput{}, err
		}
		return s3response.PutObjectOutput{}, fmt.Errorf("write object data: %w", err)
	}

	// If the file was pre-allocated (via fallocate) to a size larger than the
	// bytes actually written, truncate it to the real content size. This can
	// happen when Content-Length includes epilogue bytes after the multipart
	// final boundary (e.g. browser-based POST Object with trailing data).
	if f.size > 0 {
		objsize -= f.size
		if err := f.File().Truncate(objsize); err != nil {
			return s3response.PutObjectOutput{}, fmt.Errorf("truncate object to actual size: %w", err)
		}
	}
	// the file has what was written, which is more than the data of an
	// encrypted object
	stagedSize = objsize
	if encrypter != nil {
		objsize = encrypter.Size()
	}

	// if the versioning is enabled, generate a new versionID for the object
	var versionID string
	if p.versioningEnabled() && vEnabled {
		versionID = ulid.Make().String()
	}

	// Run the backend post-process hook on the staged file before taking
	// the publish lock and before any path-based metadata is written, so
	// that a failing hook neither holds up other writers nor leaves
	// partial metadata behind.
	err = postprocess(f.File())
	if err != nil {
		return s3response.PutObjectOutput{},
			fmt.Errorf("put object post process failed: %w", err)
	}

	// The body is fully staged; serialize the commit phase (condition
	// evaluation, metadata stores, and final link) with competing writers
	// to the same key.
	unlock, err := p.lockObjectPublish(ctx, *po.Bucket, object)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	defer unlock()

	if conditional {
		// authoritative precondition check under the publish lock
		err = p.checkPutPreconditions(*po.Bucket, object, po.IfMatch, po.IfNoneMatch)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}

	}

	// The path may have become a directory while the body was staged: the
	// attributes there belong to the directory, not to this object.
	d, err = os.Stat(name)
	if err == nil && d.IsDir() {
		return s3response.PutObjectOutput{}, s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}

	// Snapshot the object that is about to be replaced only after the
	// conditional check has succeeded and while holding the publish lock.
	var archived *archivedVersion
	var absent bool
	archived, absent, err = p.snapshotObjVersion(*po.Bucket, object, vStatus, acct)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	defer func() {
		if err != nil {
			p.discardArchivedVersion(*po.Bucket, object, archived)
		}
	}()

	// The new object starts with none of the replaced object's attributes,
	// whether or not they were archived above: the null version and the
	// unversioned object are replaced without a snapshot.
	keep := []string{etagkey, checksumsKey}
	if dataKey != nil {
		keep = append(keep, ssekey)
	}
	if versionID != "" {
		keep = append(keep, versionIdKey)
	}
	err = p.meta.ReplaceObject(*po.Bucket, object, keep)
	if err != nil {
		return s3response.PutObjectOutput{}, fmt.Errorf("remove replaced object attributes: %w", err)
	}

	// Before finalizing the object creation remove
	// null versionId object from versioning directory
	// if it exists and the versioning status is Suspended
	if p.isBucketVersioningSuspended(vStatus) {
		err = p.deleteNullVersionIdObject(*po.Bucket, object)
		if err != nil {
			return s3response.PutObjectOutput{}, err
		}
		versionID = nullVersionId
	}

	var sum string

	if isTrailingChecksum {
		sum = chRdr.Checksum()
	} else {
		sum = hashRdr.Sum()
	}

	// Generate the ETag for this object.
	// When dataIntegrityEtag is enabled, embed the checksum algorithm name and
	// value directly in the ETag (e.g. "CRC64NVME-<base64>") instead of the
	// standard MD5 digest.  The checksum is always available here: either
	// supplied by the client or computed internally as CRC64NVME by default.
	var etag string
	if p.dataIntegrityEtag {
		etag = fmt.Sprintf("\"%s-%s\"", strings.ToUpper(string(checksumAlgorithm)), sum)
	} else {
		etag = backend.GenerateEtag(md5hash)
	}
	etag, err = dataKey.ETag(etag)
	if err != nil {
		return s3response.PutObjectOutput{}, fmt.Errorf("get encrypted object etag: %w", err)
	}

	checksum := s3response.Checksum{
		Type:      types.ChecksumTypeFullObject,
		Algorithm: checksumAlgorithm,
	}

	checksum.SetSum(checksumAlgorithm, &sum)
	err = p.storeChecksums(f.File(), *po.Bucket, object, checksum)
	if err != nil {
		return s3response.PutObjectOutput{}, fmt.Errorf("store checksum: %w", err)
	}

	err = p.storeEncryption(f.File(), *po.Bucket, object, dataKey.Envelope(), objsize, stagedSize)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	err = p.meta.StoreAttribute(f.File(), *po.Bucket, object, etagkey, []byte(etag))
	if err != nil {
		return s3response.PutObjectOutput{}, fmt.Errorf("set etag attr: %w", err)
	}

	err = p.storeObjectMetaProperties(f.File(), *po.Bucket, object,
		metaProperties{
			ContentType:             po.ContentType,
			ContentEncoding:         po.ContentEncoding,
			ContentLanguage:         po.ContentLanguage,
			ContentDisposition:      po.ContentDisposition,
			CacheControl:            po.CacheControl,
			Expires:                 po.Expires,
			WebsiteRedirectLocation: po.WebsiteRedirectLocation,
			Metadata:                po.Metadata,
		})
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	if versionID != "" && versionID != nullVersionId {
		err := p.meta.StoreAttribute(f.File(), *po.Bucket, object, versionIdKey, []byte(versionID))
		if err != nil {
			return s3response.PutObjectOutput{}, fmt.Errorf("set versionId attr: %w", err)
		}
	}

	// "null" identifies the current object internally while versioning is
	// suspended, but S3 omits the version ID from the PutObject response.
	if versionID == nullVersionId {
		versionID = ""
	}

	// Tags and Object Lock settings go on the staged file, so that the object
	// is published with them: stored by path after the link, a GET could see
	// the new object without them, or a competing PUT's object could get
	// them. A failure here publishes nothing, and link flushes the file, and
	// with it these attributes.
	err = p.storeStagedPutAttrs(f.File(), po, object, tags)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	etagfi, err := p.reserveEtagStat(f, *po.Bucket, object)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}
	err = p.linkNewVersion(f, *po.Bucket, object, vStatus, acct, absent, &archived)
	if err != nil {
		return s3response.PutObjectOutput{}, publishErr(name, err)
	}
	err = p.recordEtagStat(etagfi, name, *po.Bucket, object)
	if err != nil {
		return s3response.PutObjectOutput{}, err
	}

	return s3response.PutObjectOutput{
		ETag:              etag,
		VersionID:         versionID,
		ChecksumCRC32:     checksum.CRC32,
		ChecksumCRC32C:    checksum.CRC32C,
		ChecksumSHA1:      checksum.SHA1,
		ChecksumSHA256:    checksum.SHA256,
		ChecksumCRC64NVME: checksum.CRC64NVME,
		ChecksumSHA512:    checksum.SHA512,
		ChecksumMD5:       checksum.MD5,
		ChecksumXXHASH64:  checksum.XXHASH64,
		ChecksumXXHASH3:   checksum.XXHASH3,
		ChecksumXXHASH128: checksum.XXHASH128,
		Size:              &objsize,
		ChecksumType:      checksum.Type,

		ServerSideEncryption:    dataKey.Envelope().ServerSideEncryption(),
		SSEKMSKeyId:             dataKey.Envelope().ReportedKMSKeyID(),
		SSEKMSEncryptionContext: dataKey.Envelope().ReportedKMSContext(),
		BucketKeyEnabled:        dataKey.Envelope().ReportedBucketKey(),
		SSECustomerAlgorithm:    po.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       po.SSECustomerKeyMD5,
	}, nil
}

// publishErr returns the error for a request that failed to publish the
// object at path name in the namespace
func publishErr(name string, err error) error {
	switch {
	case errors.Is(err, syscall.EDQUOT):
		return s3err.GetAPIError(s3err.ErrQuotaExceeded)
	case errors.Is(err, syscall.ENOSPC):
		return s3err.GetAPIError(s3err.ErrNoSpaceLeftOnDevice)
	}
	var apiErr s3err.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	// The key was a directory when the object was published there, even
	// if the directory is gone by now.
	if errors.Is(err, syscall.EISDIR) {
		return s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
	}
	if !backend.IsPermissionErr(err) {
		if fi, serr := os.Stat(name); serr == nil && fi.IsDir() {
			return s3err.GetAPIError(s3err.ErrExistingObjectIsDirectory)
		}
	}
	return fmt.Errorf("link object in namespace: %w", err)
}

// objectLockSettings resolves the legal hold and retention a put asks for. A
// put without Object Lock parameters of its own gets the retention of the
// bucket's default rule. The retention is nil if there is none.
func (p *Posix) objectLockSettings(po s3response.PutObjectInput) (legalHold bool, retention []byte, err error) {
	legalHold = po.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn
	switch {
	case po.ObjectLockMode != "":
		retention, err = json.Marshal(types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionMode(po.ObjectLockMode),
			RetainUntilDate: po.ObjectLockRetainUntilDate,
		})
		if err != nil {
			return false, nil, fmt.Errorf("parse object lock retention: %w", err)
		}
	case po.ObjectLockLegalHoldStatus == "":
		retention, err = p.bucketDefaultRetention(*po.Bucket)
		if err != nil {
			return false, nil, err
		}
	}
	return legalHold, retention, nil
}

// storeStagedPutAttrs stores the tags, legal hold and retention of a put on
// the staged file, before it is published. It resolves the Object Lock
// settings as putObjectLockSettings does for an object already in place, and
// checks them before anything is stored, so a rejected put stores nothing.
func (p *Posix) storeStagedPutAttrs(f *os.File, po s3response.PutObjectInput, object string, tags map[string]string) error {
	legalHold, retention, err := p.objectLockSettings(po)
	if err != nil {
		return err
	}
	if legalHold || retention != nil {
		err = p.isBucketObjectLockEnabled(*po.Bucket)
		if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
			return s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
		}
		if err != nil {
			return err
		}
	}

	if tags != nil {
		err = p.storeObjectTags(f, *po.Bucket, object, tags)
		if err != nil {
			return fmt.Errorf("set tags: %w", err)
		}
	}
	if legalHold {
		err = p.meta.StoreAttribute(f, *po.Bucket, object, objectLegalHoldKey, []byte{1})
		if err != nil {
			return fmt.Errorf("set object legal hold: %w", err)
		}
	}
	if retention != nil {
		err = p.meta.StoreAttribute(f, *po.Bucket, object, objectRetentionKey, retention)
		if err != nil {
			return fmt.Errorf("set object lock config: %w", err)
		}
	}
	return nil
}

// putObjectLockSettings sets the legal hold and retention requested with
// the put on the object that was just published.
func (p *Posix) putObjectLockSettings(ctx context.Context, po s3response.PutObjectInput) error {
	legalHold, retention, err := p.objectLockSettings(po)
	if err != nil {
		return err
	}

	if legalHold {
		err := p.PutObjectLegalHold(withCtxNoSlot(ctx), *po.Bucket, *po.Key, "", true)
		if err != nil {
			if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
				err = s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
			}
			return err
		}
	}

	if retention == nil {
		return nil
	}

	err = p.PutObjectRetention(withCtxNoSlot(ctx), *po.Bucket, *po.Key, "", retention)
	if errors.Is(err, s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)) {
		return s3err.GetAPIError(s3err.ErrMissingObjectLockConfigurationNoSpaces)
	}
	return err
}

func (p *Posix) DeleteObject(ctx context.Context, input *s3.DeleteObjectInput) (_ *s3.DeleteObjectOutput, err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}

	bucket := *input.Bucket
	object := p.encodeKey(*input.Key)
	isDir := strings.HasSuffix(object, "/")

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	if err := p.validateVersionId(backend.GetStringFromPtr(input.VersionId)); err != nil {
		return nil, err
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	err = p.validateObjectName(bucket, object)
	if err != nil {
		return nil, err
	}

	objpath := p.ObjectPath(bucket, object)

	vStatus, err := p.getBucketVersioningStatus(ctx, bucket)
	if err != nil {
		return nil, err
	}

	conds := backend.ObjectDeletePreconditions{
		IfMatch:            input.IfMatch,
		IfMatchLastModTime: input.IfMatchLastModifiedTime,
		IfMatchSize:        input.IfMatchSize,
	}

	// evalVersionPreconditions evaluates the conditions against the
	// version at bucket/object
	evalVersionPreconditions := func(bucket, object string) error {
		path := p.ObjectPath(bucket, object)
		f, err := os.Stat(path)
		if err != nil {
			return nil
		}

		of, f := p.openForEtag(path, f)
		if of != nil {
			defer of.Close()
		}
		etag, _, _ := p.objectEtag(of, bucket, object, f)
		size, err := p.objectSize(bucket, object, f)
		if err != nil {
			return nil
		}

		return backend.EvaluateObjectDeletePreconditions(etag, f.ModTime(), size, conds)
	}

	if p.versioningEnabled() && vStatus != "" {
		if getString(input.VersionId) == "" {
			// the delete marker replaces the current version at the object
			// path: serialize with competing writers to the same key
			unlock, err := p.lockObjectPublish(ctx, bucket, object)
			if err != nil {
				return nil, err
			}
			defer unlock()

			err = p.checkDeletePreconditions(bucket, object, conds)
			if err != nil {
				return nil, err
			}

			// if the versionId is not specified, make the current version a delete marker
			fi, err := os.Stat(objpath)
			if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
				// AWS returns success if the object does not exist
				return &s3.DeleteObjectOutput{}, nil
			}
			if isErrNameTooLong(err) {
				return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
			}
			if err != nil {
				return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
			}
			// the entry at the object path may be the object of the key
			// with or without the trailing slash
			isObj, err := p.isLiveObject(fi, bucket, object)
			if err != nil {
				return nil, err
			}
			if !isObj {
				// AWS returns success if the object does not exist
				return &s3.DeleteObjectOutput{}, nil
			}

			acct, ok := ctx.Value("account").(auth.Account)
			if !ok {
				acct = auth.Account{}
			}

			err = p.checkObjectDirsForSync(bucket, object)
			if err != nil {
				return nil, err
			}

			// Get object versionId
			vId, err := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) && !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("get obj versionId: %w", err)
			}
			if errors.Is(err, meta.ErrNoSuchKey) {
				vId = []byte(nullVersionId)
			}

			// Creates a new object version in the versioning directory. The
			// version keeps its object lock settings until it's replaced by
			// the delete marker, which has none.
			var archived *archivedVersion
			if p.isBucketVersioningEnabled(vStatus) || string(vId) != nullVersionId {
				archived, err = p.createObjVersion(bucket, object, fi.Size(), acct)
				if errors.Is(err, errObjectGone) {
					// A delete of the current version by version id
					// removed it, and may restore another version in its
					// place, or a write the publish lock doesn't exclude
					// replaced it: the client tries again once that's
					// done.
					return nil, s3err.GetAPIError(s3err.ErrSlowDown)
				}
				if err != nil {
					return nil, err
				}
			}

			versionId := nullVersionId
			if p.isBucketVersioningEnabled(vStatus) {
				// Generate a unique versionId for the delete marker
				versionId = ulid.Make().String()
			}

			if isDir {
				err = p.markDeleteMarker(bucket, object, versionId)
			} else {
				err = p.publishDeleteMarker(bucket, object, versionId, acct)
				if isErrNameTooLong(err) || isErrFileInUse(err) {
					// The version's file can't be replaced on Linux when its
					// name leaves no room for the temporary name an
					// overwrite takes, or on Windows while it's open for
					// reading. The file is made the delete marker then,
					// which keeps the version's data.
					log.Printf("WARNING: delete marker of %v/%v keeps the version's data, it can't replace the version's file: %v",
						bucket, object, err)
					err = p.markDeleteMarker(bucket, object, versionId)
				} else if err != nil {
					// the version is left as it was
					p.discardArchivedVersion(bucket, object, archived)
				}
			}
			if err != nil {
				return nil, err
			}

			return &s3.DeleteObjectOutput{
				DeleteMarker: getBoolPtr(true),
				VersionId:    &versionId,
			}, nil
		} else {
			versionPath := p.genObjVersionPath(bucket, object)

			// The current version is deleted at the object path, any other
			// version in the versioning directory. A version that stops
			// being the current one before it's deleted at the object path,
			// as another request removes or replaces it, is deleted in the
			// versioning directory, where a replace moves it. A version that
			// a restore makes the current one before it's deleted in the
			// versioning directory, which the restore moves it out of, is
			// deleted at the object path.
			for attempt := 0; ; attempt++ {
				isCurrent, err := p.isCurrentObjVersion(bucket, object, *input.VersionId)
				if isErrNameTooLong(err) {
					return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
				}
				if err != nil {
					return nil, err
				}

				if isCurrent {
					// evaluate preconditions
					err := evalVersionPreconditions(bucket, object)
					if err != nil {
						return nil, err
					}
					out, err := p.deleteCurrentObjVersion(ctx, bucket, object, *input.VersionId)
					if errors.Is(err, errDeletedVersionRestored) {
						if attempt == maxVersionRestoreRetries {
							return nil, s3err.GetAPIError(s3err.ErrSlowDown)
						}
						continue
					}
					if !errors.Is(err, errObjectGone) {
						return out, err
					}
				}

				err = evalVersionPreconditions(versionPath, *input.VersionId)
				if err != nil {
					return nil, err
				}

				isDelMarker, _ := p.isObjDeleteMarker(versionPath, *input.VersionId)

				err = p.checkVersionDirsForSync(bucket, object)
				if err != nil {
					return nil, err
				}

				gone, err := removeVersionFile(filepath.Join(versionPath, *input.VersionId))
				if isErrNameTooLong(err) {
					return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
				}
				if gone {
					isCurrent, err := p.isCurrentObjVersion(bucket, object, *input.VersionId)
					if err != nil {
						return nil, err
					}
					if isCurrent {
						if attempt == maxVersionRestoreRetries {
							return nil, s3err.GetAPIError(s3err.ErrSlowDown)
						}
						continue
					}
					// the versionId is well formed (validated above), but no
					// such version exists: AWS returns success and deletes nothing.
					return &s3.DeleteObjectOutput{
						VersionId: input.VersionId,
					}, nil
				}
				if err != nil {
					return nil, fmt.Errorf("delete object: %w", err)
				}

				_ = p.meta.DeleteAttributes(versionPath, *input.VersionId)
				p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(object), *input.VersionId))
				err = p.syncRemovedVersion(bucket, object, *input.VersionId)
				if err != nil {
					return nil, err
				}

				return &s3.DeleteObjectOutput{
					DeleteMarker: &isDelMarker,
					VersionId:    input.VersionId,
				}, nil
			}
		}
	}

	// a bucket that has never been versioned only holds null versions, so
	// any other versionId names a version that doesn't exist: AWS returns
	// success and deletes nothing
	if versionId := getString(input.VersionId); versionId != "" && versionId != nullVersionId {
		return &s3.DeleteObjectOutput{VersionId: input.VersionId}, nil
	}

	err = p.checkDeletePreconditions(bucket, object, conds)
	if err != nil {
		return nil, err
	}

	fi, err := os.Stat(objpath)
	if isErrNameTooLong(err) {
		return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
	}
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		// AWS returns success if the object does not exist
		return &s3.DeleteObjectOutput{}, nil
	}
	if err != nil {
		return &s3.DeleteObjectOutput{}, fmt.Errorf("stat object: %w", err)
	}
	if strings.HasSuffix(object, "/") && !fi.IsDir() {
		// requested object is expecting a directory with a trailing
		// slash, but the object is not a directory. treat this as
		// a non-existent object.
		// AWS returns success if the object does not exist
		return &s3.DeleteObjectOutput{}, nil
	}
	if !strings.HasSuffix(object, "/") && fi.IsDir() {
		// requested object is expecting a file, but the object is a
		// directory. treat this as a non-existent object.
		// AWS returns success if the object does not exist
		return &s3.DeleteObjectOutput{}, nil
	}

	err = p.checkObjectDirsForSync(bucket, object)
	if err != nil {
		return nil, err
	}

	err = os.Remove(objpath)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		// another delete removed the object after the stat.
		// AWS returns success if the object does not exist
		return &s3.DeleteObjectOutput{}, nil
	}
	if isErrDirNotEmpty(err) {
		// If the directory object has been uploaded explicitly
		// remove the directory object (remove the ETag)
		_, err = p.meta.RetrieveAttribute(nil, bucket, object, etagkey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get object etag: %w", err)
		}
		if errors.Is(err, meta.ErrNoSuchKey) {
			return nil, s3err.GetAPIError(s3err.ErrDirectoryNotEmpty)
		}

		err = p.meta.DeleteAttribute(bucket, object, etagkey)
		if err != nil {
			return nil, fmt.Errorf("delete object etag: %w", err)
		}
		err = p.syncDeletedMeta(bucket, object)
		if err != nil {
			return nil, err
		}

		return &s3.DeleteObjectOutput{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("delete object: %w", err)
	}

	err = p.meta.DeleteAttributes(bucket, object)
	if err != nil {
		return nil, fmt.Errorf("delete object attributes: %w", err)
	}

	p.removeParents(bucket, object)
	err = p.syncRemoveParent(objpath, p.BucketPath(bucket))
	if err != nil {
		return nil, err
	}

	return &s3.DeleteObjectOutput{}, nil
}

// publishDeleteMarker publishes the delete marker versionId of the file key
// object in place of its current version, which the caller has archived if
// it is kept. A delete marker holds no data: it is a new empty file, so the
// space of the version it replaces is released, and reads of that version
// already in progress finish with it, as they do when an object is
// overwritten.
func (p *Posix) publishDeleteMarker(bucket, object, versionId string, acct auth.Account) error {
	f, err := p.openObjectTmpFile(bucket, object, 0, acct, skipFalloc, odirectNotAllowed)
	if err != nil {
		return fmt.Errorf("open tmp file: %w", err)
	}
	defer f.cleanup()

	keep := []string{deleteMarkerKey}
	if versionId != nullVersionId {
		keep = append(keep, versionIdKey)
	}

	// path-based metadata still holds the attributes of the replaced
	// version, which the delete marker doesn't have
	err = p.meta.ReplaceObject(bucket, object, keep)
	if err != nil {
		return fmt.Errorf("remove replaced version attributes: %w", err)
	}

	// Path-based metadata is stored at the object path right away, while the
	// file waits for its publish: the delete marker's attributes are stored
	// right before it, so that they're out of step with the file at the
	// path for as short a time as possible.
	err = p.meta.StoreAttribute(f.File(), bucket, object, deleteMarkerKey, []byte{})
	if err != nil {
		return fmt.Errorf("set delete marker: %w", err)
	}
	if versionId != nullVersionId {
		err = p.meta.StoreAttribute(f.File(), bucket, object, versionIdKey, []byte(versionId))
		if err != nil {
			return fmt.Errorf("set versionId: %w", err)
		}
	}

	err = linkDeleteMarker(f)
	if err != nil {
		return fmt.Errorf("link delete marker: %w", err)
	}

	// A publish that the publish lock doesn't exclude, such as one of
	// another gateway sharing the filesystem, can leave the delete
	// marker's file at the object path with another object's attributes.
	_, dmErr := p.meta.RetrieveAttribute(nil, bucket, object, deleteMarkerKey)
	vId, vErr := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
	if errors.Is(vErr, meta.ErrNoSuchKey) {
		vId, vErr = []byte(nullVersionId), nil
	}
	if dmErr != nil || vErr != nil || string(vId) != versionId {
		return fmt.Errorf("delete marker %v of %v/%v lost its attributes to a concurrent publish: delete marker: %v, versionId %q: %v",
			versionId, bucket, object, dmErr, vId, vErr)
	}
	return nil
}

// linkDeleteMarker publishes the file of a delete marker, a variable so that
// tests can make it fail
var linkDeleteMarker = (*tmpfile).link

// markDeleteMarker makes the entry at the path of object the delete marker
// versionId in place, keeping what the entry holds: the directory of a
// directory object, which is kept across versions and holds no data, or the
// file of a version that couldn't be replaced with an empty one.
func (p *Posix) markDeleteMarker(bucket, object, versionId string) error {
	err := p.meta.StoreAttribute(nil, bucket, object, deleteMarkerKey, []byte{})
	if err != nil {
		return fmt.Errorf("set delete marker: %w", err)
	}

	if versionId != nullVersionId {
		err = p.meta.StoreAttribute(nil, bucket, object, versionIdKey, []byte(versionId))
		if err != nil {
			return fmt.Errorf("set versionId: %w", err)
		}
	} else {
		err = p.meta.DeleteAttribute(bucket, object, versionIdKey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("delete versionId: %w", err)
		}
	}

	// a delete marker has no object lock settings
	for _, attr := range []string{objectLegalHoldKey, objectRetentionKey} {
		err = p.meta.DeleteAttribute(bucket, object, attr)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("remove %v attribute: %w", attr, err)
		}
	}

	// The delete marker is last modified when it's created, not when the
	// version it hides was. Setting the time needs the entry to be owned
	// by the gateway, otherwise it's left as is.
	now := time.Now()
	_ = os.Chtimes(p.ObjectPath(bucket, object), now, now)
	return p.syncDeletedMeta(bucket, object)
}

// maxVersionDirReadRetries bounds how many times readVersionDir retries
// ENOTDIR/ESTALE while another node removes the versioning directory.
const maxVersionDirReadRetries = 10

// readVersionDir returns the entries of the object versioning directory at
// versionPath, or none if the directory was removed. A shared filesystem can
// return ENOTDIR or ESTALE while another node removes the directory, possibly
// also for an rmdir that fails because versions remain, so those errors are
// retried a few times. The directory only counts as removed once it's not
// found: the callers change the version history, and must never take a
// directory that still holds versions for an empty one.
func readVersionDir(versionPath string) ([]fs.DirEntry, error) {
	backoffMs := initialBackoffMs
	for attempt := 0; ; attempt++ {
		ents, err := os.ReadDir(versionPath)
		if err == nil {
			return ents, nil
		}
		if versionPathGone(versionPath, err) {
			// os.ReadDir can return the entries it read before the error
			return nil, nil
		}
		if !IsEntryGone(err) || attempt == maxVersionDirReadRetries {
			return nil, err
		}
		if attempt > 0 {
			sleepWithJitter(backoffMs)
			backoffMs = min(backoffMs*2, maxBackoffMs)
		}
	}
}

// removeVersionFile removes the version file at path. It reports gone when
// the file does not exist, in which case there is nothing to delete. A shared
// filesystem can return ENOTDIR or ESTALE while another node changes the
// versioning directory, even for a version that is still there, so those
// errors are retried like readVersionDir does, and only count as gone once an
// Lstat no longer finds the file. Any other error, or one that persists after
// the retries, is returned.
func removeVersionFile(path string) (gone bool, err error) {
	backoffMs := initialBackoffMs
	for attempt := 0; ; attempt++ {
		err = os.Remove(path)
		if err == nil {
			return false, nil
		}
		if versionPathGone(path, err) {
			return true, nil
		}
		if !IsEntryGone(err) || attempt == maxVersionDirReadRetries {
			return false, err
		}
		if attempt > 0 {
			sleepWithJitter(backoffMs)
			backoffMs = min(backoffMs*2, maxBackoffMs)
		}
	}
}

// versionPathGone reports whether err from reading or removing the version
// directory, version file or object at path means that it does not exist
// anymore. ENOTDIR and ESTALE only count once an Lstat no longer finds the
// path.
func versionPathGone(versionPath string, err error) bool {
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if !IsEntryGone(err) {
		return false
	}
	_, err = os.Lstat(versionPath)
	return errors.Is(err, fs.ErrNotExist)
}

// newestObjVersionId returns the id of the newest version, other than the
// null version, in the object versioning directory at versionPath, or an
// empty string if it has none. The entries are named after the version id
// and os.ReadDir sorts them by name, which puts the ulid version ids in
// creation order.
func newestObjVersionId(versionPath string) (string, error) {
	ents, err := readVersionDir(versionPath)
	if err != nil {
		return "", err
	}
	for _, ent := range slices.Backward(ents) {
		if ent.Name() != nullVersionId {
			return ent.Name(), nil
		}
	}
	return "", nil
}

// nullVersionPos is the place of the null version in the version history of
// an object, among the versions ordered by their ulid version ids
type nullVersionPos struct {
	// prev is the id of the newest version older than the null version,
	// empty if the null version is the oldest one
	prev string
	// modTime places a null version that was moved to the versioning
	// directory before its place was recorded
	modTime *time.Time
}

// isNewerThan reports whether the null version is newer than the version
// fi, an entry of the object versioning directory named after its version id
func (n nullVersionPos) isNewerThan(fi fs.FileInfo) bool {
	if n.modTime != nil {
		return n.modTime.After(fi.ModTime())
	}
	return fi.Name() <= n.prev
}

// getNullVersionPos returns the place of the null version, nullInfo, in the
// object versioning directory at versionPath
func (p *Posix) getNullVersionPos(versionPath string, nullInfo fs.FileInfo) (nullVersionPos, error) {
	prev, err := p.meta.RetrieveAttribute(nil, versionPath, nullVersionId, nullVersionPrevKey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		modTime := nullInfo.ModTime()
		return nullVersionPos{modTime: &modTime}, nil
	}
	if err != nil {
		return nullVersionPos{}, fmt.Errorf("get %v attribute: %w", nullVersionPrevKey, err)
	}
	return nullVersionPos{prev: string(prev)}, nil
}

// latestObjVersion returns the version, among the entries of the object
// versioning directory at versionPath, that becomes the latest one when the
// latest version of the object is deleted
func (p *Posix) latestObjVersion(versionPath string, ents []fs.DirEntry) (fs.FileInfo, error) {
	var latest, nullEnt fs.DirEntry
	for _, ent := range ents {
		if ent.Name() == nullVersionId {
			nullEnt = ent
			continue
		}
		latest = ent
	}

	switch {
	case latest == nil && nullEnt == nil:
		return nil, fs.ErrNotExist
	case latest == nil:
		return nullEnt.Info()
	case nullEnt == nil:
		return latest.Info()
	}

	latestInfo, err := latest.Info()
	if err != nil {
		return nil, err
	}
	nullInfo, err := nullEnt.Info()
	if err != nil {
		return nil, err
	}

	pos, err := p.getNullVersionPos(versionPath, nullInfo)
	if err != nil {
		return nil, err
	}
	if pos.isNewerThan(latestInfo) {
		return nullInfo, nil
	}

	return latestInfo, nil
}

// maxVersionRestoreRetries bounds how many times a request that deletes the
// current version of an object, or archives it, starts over after another
// request removed the version it was copying
const maxVersionRestoreRetries = 10

var (
	// errObjectGone reports that another request removed an object while
	// it was read
	errObjectGone = errors.New("object removed by another request")
	// errVersionGone reports that another request removed the version
	// picked to become the current version of its object before it did
	errVersionGone = errors.New("object version removed by another request")
	// errObjectExists reports that a version wasn't made the current
	// version of its object, as another request made a version current
	// meanwhile
	errObjectExists = errors.New("object published by another request")
	// errVersionDeleted reports that another request deleted the version
	// that was restored onto a directory object while it was restored
	errVersionDeleted = errors.New("object version deleted by another request while it was restored")
	// errDeletedVersionRestored reports that another request restored a
	// copy of a deleted version as the current version of its object
	errDeletedVersionRestored = errors.New("deleted object version restored by another request")
)

// isCurrentObjVersion reports whether versionId is the version id of the
// current version of the object at bucket/object. The attributes at the
// object path may belong to the key with or without the trailing slash, or
// to a directory that isn't an object: the key has no current version then,
// as it has none when its object is removed while it's read.
func (p *Posix) isCurrentObjVersion(bucket, object, versionId string) (bool, error) {
	_, err := p.statLiveObject(bucket, object)
	if IsEntryGone(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat object: %w", err)
	}

	vId, err := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
	if IsEntryGone(err) {
		return false, nil
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return versionId == nullVersionId, nil
	}
	if err != nil {
		return false, fmt.Errorf("get obj versionId: %w", err)
	}
	return string(vId) == versionId, nil
}

// deleteCurrentObjVersion deletes versionId, the current version of the
// object at bucket/object, and makes the newest version left in the
// versioning directory the current one. errObjectGone is returned, with
// nothing deleted, when another request removes the current version first.
//
// The restore publishes a version at the key, so the delete holds the publish
// lock, as the other writers of the key do, and checks again under it that
// the version is the current one. Where the lock excludes across gateways
// (flock or fcntl on a filesystem whose locks are coherent across nodes), or
// within one gateway, the delete doesn't interleave with puts, with deletes
// of the current version and their restores, or with delete markers of the
// key. Without such a lock (local or none with more than one gateway), the
// checks of the restore keep the requests from failing and from leaving
// versions unlisted, but a version can still be lost or brought back when
// they interleave.
func (p *Posix) deleteCurrentObjVersion(ctx context.Context, bucket, object, versionId string) (*s3.DeleteObjectOutput, error) {
	unlock, err := p.lockObjectPublish(ctx, bucket, object)
	if err != nil {
		return nil, err
	}
	defer unlock()

	isCurrent, err := p.isCurrentObjVersion(bucket, object, versionId)
	if err != nil {
		return nil, err
	}
	if !isCurrent {
		return nil, errObjectGone
	}

	isDelMarker, err := p.isObjDeleteMarker(bucket, object)
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
		return nil, errObjectGone
	}
	if err != nil {
		return nil, err
	}

	// the version restored after the delete is flushed in the object's
	// directories and removed from the versioning ones
	err = p.checkObjectDirsForSync(bucket, object)
	if err != nil {
		return nil, err
	}
	err = p.checkVersionDirsForSync(bucket, object)
	if err != nil {
		return nil, err
	}

	if strings.HasSuffix(object, "/") {
		err = p.deleteDirObjectLatestVersion(ctx, bucket, object, versionId)
	} else {
		// a versioning directory that can't be read fails the delete
		// before the object is removed: the versions are read again to be
		// restored after
		_, err = readVersionDir(p.genObjVersionPath(bucket, object))
		if err != nil {
			return nil, fmt.Errorf("read version dir: %w", err)
		}

		// Only the request that removes the object restores a version in
		// its place: one that finds it removed already goes on as for a
		// version that isn't the current one.
		var gone bool
		gone, err = removeVersionFile(p.ObjectPath(bucket, object))
		if gone {
			return nil, errObjectGone
		}
		if err != nil {
			return nil, fmt.Errorf("remove obj version: %w", err)
		}
		err = p.restoreNewestObjVersion(ctx, bucket, object, versionId)
	}
	if err != nil {
		return nil, err
	}

	return &s3.DeleteObjectOutput{
		DeleteMarker: &isDelMarker,
		VersionId:    &versionId,
	}, nil
}

// restoreNewestObjVersion makes the newest version in the versioning
// directory of the object at bucket/object its current version, after the
// caller removed deletedVersionId, the version that was. The versions are
// read after that: a put that replaced the removed version moved it to the
// versioning directory before. The object is gone when no versions are left.
// A version that another request removes before it's restored is passed over
// for the next newest one. When another request makes a version current
// meanwhile, the restore ends and the newest version stays in the versioning
// directory, unless it's a copy of the deleted version.
func (p *Posix) restoreNewestObjVersion(ctx context.Context, bucket, object, deletedVersionId string) error {
	objpath := p.ObjectPath(bucket, object)
	versionPath := p.genObjVersionPath(bucket, object)
	for attempt := 0; ; attempt++ {
		ents, err := readVersionDir(versionPath)
		if err != nil {
			return fmt.Errorf("read version dir: %w", err)
		}
		if len(ents) == 0 {
			// the attributes of an object published meanwhile are kept
			if _, err := os.Lstat(objpath); versionPathGone(objpath, err) {
				err := p.meta.DeleteAttributes(bucket, object)
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) && !errors.Is(err, fs.ErrNotExist) {
					return fmt.Errorf("delete object attributes: %w", err)
				}
			}
			p.removeParents(bucket, object)
			return p.syncRemoveParent(objpath, p.BucketPath(bucket))
		}

		srcInfo, err := p.latestObjVersion(versionPath, ents)
		if IsEntryGone(err) {
			err = errVersionGone
		} else if err != nil {
			return fmt.Errorf("get latest obj version: %w", err)
		} else {
			err = p.restoreObjVersion(ctx, bucket, object, versionPath, srcInfo)
		}
		if errors.Is(err, errObjectExists) {
			// A put that archived the deleted version before it was
			// removed has published its own version, which is kept. The
			// copy it archived goes with the deleted version. A delete of
			// the put's version may have restored the copy before it's
			// removed here: the deleted version is deleted again then.
			err := p.removeDeletedVersionCopy(bucket, object, deletedVersionId)
			if err != nil {
				return err
			}
			err = p.syncRemovedVersion(bucket, object, deletedVersionId)
			if err != nil {
				return err
			}
			isCurrent, err := p.isCurrentObjVersion(bucket, object, deletedVersionId)
			if err != nil {
				return err
			}
			if isCurrent {
				return errDeletedVersionRestored
			}
			return nil
		}
		if !errors.Is(err, errVersionGone) {
			return err
		}

		if attempt == maxVersionRestoreRetries {
			return s3err.GetAPIError(s3err.ErrSlowDown)
		}
	}
}

// removeDeletedVersionCopy removes the copy of versionId, the current version
// of bucket/object that the caller deleted, from the versioning directory. A
// put that replaced the version archived the copy before the delete removed
// the version, which is gone with it.
func (p *Posix) removeDeletedVersionCopy(bucket, object, versionId string) error {
	versionPath := p.genObjVersionPath(bucket, object)
	gone, err := removeVersionFile(filepath.Join(versionPath, versionId))
	if gone {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove obj version: %w", err)
	}
	_ = p.meta.DeleteAttributes(versionPath, versionId)
	p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(object), versionId))
	return nil
}

// restoreObjVersion makes srcInfo, an entry of the versioning directory at
// versionPath, the current version of the object at bucket/object, whose
// path the caller emptied. The data and attributes of the version are read
// from one open file, and published together when the attributes are kept on
// the object files. errVersionGone is returned when another request removes
// the version before it's published, with nothing published, or while it's
// published, which is then taken down again: a deleted version isn't brought
// back. errObjectExists is returned when another request published an object
// at the path meanwhile, which isn't replaced, nor are its attributes.
func (p *Posix) restoreObjVersion(ctx context.Context, bucket, object, versionPath string, srcInfo fs.FileInfo) error {
	srcVersionId := srcInfo.Name()
	srcPath := filepath.Join(versionPath, srcVersionId)
	sf, err := os.Open(srcPath)
	if versionPathGone(srcPath, err) {
		return errVersionGone
	}
	if err != nil {
		return fmt.Errorf("open obj version: %w", err)
	}
	defer sf.Close()

	// the restored object gets its own recorded size and modification
	// time, unless the version was changed outside of the gateway: it then
	// keeps the ones recorded for the version, so that it is stale too
	versionStale := false
	sfi, serr := sf.Stat()
	if serr == nil {
		versionStale = p.etagStale(sf, versionPath, srcVersionId, sfi)
	}

	attrs, err := p.meta.ListAttributes(versionPath, srcVersionId)
	if versionPathGone(srcPath, err) {
		return errVersionGone
	}
	if err != nil {
		return fmt.Errorf("list object attributes: %w", err)
	}

	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	f, err := p.openObjectTmpFile(bucket, object,
		srcInfo.Size(), acct, doFalloc, odirectNotAllowed)
	if err != nil {
		return fmt.Errorf("open tmp file: %w", err)
	}
	defer f.cleanup()
	f.setNoReplace()

	// Prioritize copy_file_range for internal file-to-file version restores.
	_, err = io.Copy(f.File(), sf)
	if err != nil {
		return fmt.Errorf("copy object %w", err)
	}

	// the restored version keeps its last modified time
	mtime := srcInfo.ModTime()
	// a change made outside of the gateway during the copy is in the
	// restored object: it keeps the version's record, so that it is stale
	if after, err := sf.Stat(); p.detectStaleEtag && serr == nil && err == nil && !sameObjectData(sfi, after) {
		versionStale = true
		mtime = after.ModTime()
	}
	f.setModTime(mtime)

	// the attributes of the version, read from the open file
	type attribute struct {
		name string
		data []byte
	}
	var values []attribute
	for _, attr := range attrs {
		// the place of the null version only applies in the versioning
		// directory
		if attr == nullVersionPrevKey {
			continue
		}
		// the restored version gets its own etag-stat, unless it was
		// changed outside of the gateway and keeps the one recorded for it
		if attr == etagStatKey && p.detectStaleEtag && !versionStale {
			continue
		}
		data, err := p.meta.RetrieveAttribute(sf, versionPath, srcVersionId, attr)
		if errors.Is(err, meta.ErrNoSuchKey) {
			// removed since it was listed
			continue
		}
		if versionPathGone(srcPath, err) {
			return errVersionGone
		}
		if err != nil {
			return fmt.Errorf("load %v attribute: %w", attr, err)
		}
		values = append(values, attribute{name: attr, data: data})
	}

	// the open file outlives a removal of the version
	if _, err := os.Lstat(srcPath); versionPathGone(srcPath, err) {
		return errVersionGone
	}

	// Attributes kept on the object files are stored on the new file, and
	// published with it. Attributes kept by path, as sidecar ones are, are
	// stored once the version is published: an object that another request
	// publishes first keeps its own.
	onFile := p.metaOnFiles()
	storeAttrs := func(file *os.File) error {
		for _, attr := range values {
			err := p.meta.StoreAttribute(file, bucket, object, attr.name, attr.data)
			if err != nil {
				return fmt.Errorf("store %v attribute: %w", attr.name, err)
			}
		}
		return nil
	}

	// the new file, which is closed once it's published
	newfi, err := f.File().Stat()
	if err != nil {
		return fmt.Errorf("stat tmp file: %w", err)
	}

	// The deleted version is removed by now, so the restore is completed
	// even when etag-stat can't be stored, and that error is returned after.
	recordStat := p.detectStaleEtag && !versionStale && slices.Contains(attrs, etagStatKey)
	var etagfi fs.FileInfo
	var recordErr error
	if onFile {
		err = storeAttrs(f.File())
		if err != nil {
			return err
		}
		if recordStat {
			etagfi, recordErr = p.reserveEtagStat(f, bucket, object)
		}
	} else if recordStat {
		etagfi = newfi
	}
	err = f.link()
	if errors.Is(err, fs.ErrExist) {
		return errObjectExists
	}
	if err != nil {
		return fmt.Errorf("link tmp file: %w", err)
	}

	// The version is moved: it's removed from the versioning directory
	// once it's published. A delete of the version that removes it from
	// there first, after the check above, answers success, so the version
	// is taken down again and the next newest one is restored. It's taken
	// down only if it's still the object published here: another request
	// that replaced or removed it goes on from there. A delete that comes
	// later finds the version current. Windows doesn't remove a file that
	// is open.
	_ = sf.Close()
	gone, err := removeVersionFile(srcPath)
	if err != nil {
		return fmt.Errorf("remove obj version: %w", err)
	}
	if gone {
		objPath := p.ObjectPath(bucket, object)
		fi, err := os.Lstat(objPath)
		if err != nil || !os.SameFile(fi, newfi) {
			return errObjectExists
		}
		_, err = removeVersionFile(objPath)
		if err != nil {
			return fmt.Errorf("remove deleted obj version: %w", err)
		}
		return errVersionGone
	}
	_ = p.meta.DeleteAttributes(versionPath, srcVersionId)
	p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(object), srcVersionId))
	// Attributes kept by path are stored below and never flushed: flushing
	// the removal could leave neither the version nor its attributes after a
	// crash. The restore is completed even when the flush fails, and that
	// error is returned after.
	var syncErr error
	if onFile {
		syncErr = p.syncRemovedVersion(bucket, object, srcVersionId)
	}

	// the restored version has only its own attributes: the ones of the
	// deleted version it doesn't have are removed
	err = p.meta.ReplaceObject(bucket, object, attrs)
	if err != nil {
		return fmt.Errorf("remove deleted version attributes: %w", err)
	}
	if !onFile {
		if recordStat {
			// the etag-stat of the deleted version isn't the restored
			// version's: it reads as nothing recorded until it's recorded
			err = p.meta.StoreAttribute(nil, bucket, object, etagStatKey, []byte(etagStatReserved))
			if err != nil {
				recordErr = etagStatErr("reserve etag-stat", err)
			}
		}
		err = storeAttrs(nil)
		if err != nil {
			return err
		}
	}
	if recordStat && recordErr == nil {
		recordErr = p.recordEtagStat(etagfi, p.ObjectPath(bucket, object), bucket, object)
	}
	if recordErr != nil {
		return recordErr
	}

	return syncErr
}

// metaOnFiles reports whether the metadata storer keeps the attributes of an
// object on its file, so that a new file is published with the attributes
// stored on it. Other storers keep them by the path of the object.
func (p *Posix) metaOnFiles() bool {
	_, ok := p.meta.Unwrap().(meta.TmpFileTester)
	return ok
}

// deleteDirObjectLatestVersion removes versionId, the latest version of the
// directory object at bucket/key. The newest version in its versioning
// directory is restored onto the directory. With no versions left the
// directory stops being an object and is removed, unless other objects are
// under it, and a copy of the deleted version that a put archived meanwhile
// goes with it. A version that another request removes before it's restored is
// passed over for the next newest one, and the delete ends with
// errObjectGone when another request makes a version current meanwhile, or
// removes the directory.
func (p *Posix) deleteDirObjectLatestVersion(ctx context.Context, bucket, key, versionId string) (err error) {
	objpath := p.ObjectPath(bucket, key)
	versionPath := p.genObjVersionPath(bucket, key)

	// a failed flush of the removed copy doesn't keep the newest version
	// left from being restored: it's returned once that's done
	var syncErr error
	defer func() {
		if syncErr != nil {
			err = syncErr
		}
	}()

	// made reports that the directory was removed and made again, or
	// cleared, by this request, or carries a version that another request
	// deleted while this one restored it: this request then has it to
	// itself as long as no put makes it current
	made := false
	for attempt := 0; ; attempt++ {
		ents, err := readVersionDir(versionPath)
		if err != nil {
			return fmt.Errorf("read version dir: %w", err)
		}
		if len(ents) == 0 {
			err := os.Remove(objpath)
			removed := err == nil
			switch {
			case isErrDirNotEmpty(err):
				// the directory stays as the parent of the objects under it
				err = p.clearDirObjectAttrs(bucket, key)
				if err != nil {
					return err
				}
				err = p.meta.DeleteAttribute(bucket, key, etagkey)
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) && !IsEntryGone(err) {
					return fmt.Errorf("remove etag attribute: %w", err)
				}
			case err != nil && !errors.Is(err, fs.ErrNotExist):
				return fmt.Errorf("remove dir object: %w", err)
			default:
				err = p.meta.DeleteAttributes(bucket, key)
				if err != nil && !errors.Is(err, meta.ErrNoSuchKey) && !errors.Is(err, fs.ErrNotExist) {
					return fmt.Errorf("delete object attributes: %w", err)
				}
				if !removed {
					// another request removed the directory
					p.removeParents(bucket, key)
					return nil
				}
			}

			// A put that replaced the deleted version archived a copy of
			// it, and stored its own version on the directory, which is
			// removed or cleared by now. The versions are read again: the
			// copy goes with the deleted version, and the newest version
			// left, archived by a later put, is restored rather than left
			// without a current version.
			ents, err = readVersionDir(versionPath)
			if err != nil {
				return fmt.Errorf("read version dir: %w", err)
			}
			isCopy := func(ent fs.DirEntry) bool { return ent.Name() == versionId }
			if slices.ContainsFunc(ents, isCopy) {
				err = p.removeDeletedVersionCopy(bucket, key, versionId)
				if err != nil {
					return err
				}
				syncErr = p.syncRemovedVersion(bucket, key, versionId)
				ents = slices.DeleteFunc(ents, isCopy)
			}
			if len(ents) == 0 {
				if removed {
					p.removeParents(bucket, key)
					return p.syncRemoveParent(objpath, p.BucketPath(bucket))
				}
				return p.syncDeletedMeta(bucket, key)
			}
			if removed {
				err = p.makeObjectDir(ctx, objpath)
				if errors.Is(err, fs.ErrExist) {
					// a put made the directory again for its own version
					return nil
				}
				if err != nil {
					return fmt.Errorf("make dir object: %w", err)
				}
			}
			made = true
		}

		srcInfo, err := p.latestObjVersion(versionPath, ents)
		if IsEntryGone(err) {
			err = errVersionGone
		} else if err != nil {
			return fmt.Errorf("get latest obj version: %w", err)
		} else if srcInfo.Name() == versionId {
			// A write that replaces the deleted version archived a copy
			// of it, and stores its own version on the directory, which
			// is kept across versions: the copy goes with the deleted
			// version, and the directory is left to the write. A restore
			// that made the version current moves it out of the
			// versioning directory: it's deleted as the current version.
			var gone bool
			gone, err = removeVersionFile(filepath.Join(versionPath, versionId))
			if err != nil {
				return fmt.Errorf("remove obj version: %w", err)
			}
			if !gone {
				_ = p.meta.DeleteAttributes(versionPath, versionId)
				p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(key), versionId))
				return p.syncRemovedVersion(bucket, key, versionId)
			}
			err = errVersionGone
		} else {
			err = p.restoreDirObjVersion(bucket, key, versionPath, srcInfo)
		}
		if errors.Is(err, errVersionDeleted) {
			// the next newest version is restored in its place
			made = true
			err = errVersionGone
		}
		if !errors.Is(err, errVersionGone) {
			return err
		}

		if attempt == maxVersionRestoreRetries {
			return s3err.GetAPIError(s3err.ErrSlowDown)
		}
		if made {
			continue
		}
		// The directory is restored in place, so nothing keeps two
		// requests from restoring it. One that finds another version
		// current goes on as for a version that isn't the current one: a
		// put that replaced it moved it to the versioning directory.
		isCurrent, err := p.isCurrentObjVersion(bucket, key, versionId)
		if err != nil {
			return err
		}
		if !isCurrent {
			return errObjectGone
		}
	}
}

// makeObjectDir makes the directory at objpath of a directory object, with
// its parents, owned as a put of the account of the request makes it. An
// error matching fs.ErrExist is returned when the directory is there.
func (p *Posix) makeObjectDir(ctx context.Context, objpath string) error {
	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}
	uid, gid, doChown := p.getChownIDs(acct)

	err := p.mkdirAll(filepath.Dir(objpath), uid, gid, doChown)
	if err != nil {
		return err
	}
	err = os.Mkdir(objpath, p.newDirPerm)
	if err != nil {
		return err
	}
	if doChown {
		err = os.Chown(objpath, uid, gid)
		if err != nil {
			return p.chownErr(objpath, uid, gid, err)
		}
	}
	return nil
}

// restoreDirObjVersion makes srcInfo, an entry of the versioning directory
// at versionPath, the current version of the directory object at
// bucket/key. The attributes are replaced in place, so that the directory
// keeps its etag. They're read from one open file of the version first:
// errVersionGone is returned, with nothing changed, when another request
// removes the version before they're applied, and errVersionDeleted when it
// removes the version while they're applied. errObjectGone is returned when
// another request removes the directory.
func (p *Posix) restoreDirObjVersion(bucket, key, versionPath string, srcInfo fs.FileInfo) error {
	srcVersionId := srcInfo.Name()
	srcPath := filepath.Join(versionPath, srcVersionId)
	sf, err := os.Open(srcPath)
	if versionPathGone(srcPath, err) {
		return errVersionGone
	}
	if err != nil {
		return fmt.Errorf("open obj version: %w", err)
	}
	defer sf.Close()

	attrs := make(map[string][]byte, len(dirObjectAttrs))
	for _, attr := range dirObjectAttrs {
		data, err := p.meta.RetrieveAttribute(sf, versionPath, srcVersionId, attr)
		if errors.Is(err, meta.ErrNoSuchKey) {
			continue
		}
		if versionPathGone(srcPath, err) {
			return errVersionGone
		}
		if err != nil {
			return fmt.Errorf("load %v attribute: %w", attr, err)
		}
		attrs[attr] = data
	}

	// the open file outlives a removal of the version
	if _, err := os.Lstat(srcPath); versionPathGone(srcPath, err) {
		return errVersionGone
	}
	// Windows doesn't remove a file that is open
	_ = sf.Close()

	for _, attr := range dirObjectAttrs {
		data, ok := attrs[attr]
		if ok {
			err = p.meta.StoreAttribute(nil, bucket, key, attr, data)
		} else {
			err = p.meta.DeleteAttribute(bucket, key, attr)
			if errors.Is(err, meta.ErrNoSuchKey) {
				err = nil
			}
		}
		if IsEntryGone(err) {
			return errObjectGone
		}
		if err != nil {
			return fmt.Errorf("restore %v attribute: %w", attr, err)
		}
	}

	// The restored version keeps its last modified time. Setting it needs
	// the directory to be owned by the gateway, otherwise it's left as is.
	_ = os.Chtimes(p.ObjectPath(bucket, key), time.Now(), srcInfo.ModTime())

	err = p.syncObjectMeta(bucket, key)
	if IsEntryGone(err) {
		return errObjectGone
	}
	if err != nil {
		return err
	}

	// A delete of the version that removes it from the versioning
	// directory first, after the check above, answers success, so the
	// version isn't left current. A delete that comes later finds the
	// version current.
	gone, err := removeVersionFile(srcPath)
	if err != nil {
		return fmt.Errorf("remove obj version: %w", err)
	}
	if gone {
		return errVersionDeleted
	}
	_ = p.meta.DeleteAttributes(versionPath, srcVersionId)
	p.removeParents(filepath.Join(p.versioningDir, bucket), filepath.Join(genObjVersionKey(key), srcVersionId))
	if !p.metaOnFiles() {
		// the restored attributes aren't flushed, see restoreObjVersion
		return nil
	}
	return p.syncRemovedVersion(bucket, key, srcVersionId)
}

func (p *Posix) removeParents(bucket, object string) {
	// this will remove all parent directories that were not
	// specifically uploaded with a put object. we detect
	// this with a special attribute to indicate these. stop
	// at either the bucket or the first parent we encounter
	// with the attribute, whichever comes first.

	// Remove the last path separator for the directory objects
	// to correctly detect the parent in the loop
	objPath := strings.TrimSuffix(object, "/")
	for {
		parent := filepath.Dir(objPath)
		if parent == string(filepath.Separator) || parent == "." {
			// stop removing parents if we hit the bucket directory.
			break
		}

		_, err := p.meta.RetrieveAttribute(nil, bucket, parent, etagkey)
		if err == nil {
			// a directory with a valid etag means this was specifically
			// uploaded with a put object, so stop here and leave this
			// directory in place.
			break
		}

		if p.inheritDefaultACL {
			// a directory with a default ACL other than its parent's
			// was given that ACL by an administrator for the files in
			// it: keep it for the next object, which would otherwise
			// be made in a new directory with the parent's ACL. A
			// directory with its parent's ACL, which mkdir copies to
			// every new directory, is removed. Keep it too when an ACL
			// can't be read.
			keep, err := ownDefaultACL(p.ObjectPath(bucket, parent))
			if keep || err != nil {
				break
			}
		}

		// The parent may have been replaced by an object since its
		// attribute was checked: remove it only if it is a directory.
		err = removeDir(p.ObjectPath(bucket, parent))
		if err != nil {
			break
		}

		objPath = parent
	}
}

func (p *Posix) DeleteObjects(ctx context.Context, input *s3.DeleteObjectsInput) (s3response.DeleteResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.DeleteResult{}, err
	}
	defer release()

	bucket := *input.Bucket
	if !p.isBucketValid(bucket) {
		return s3response.DeleteResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	// a missing bucket fails the whole request rather than each key
	err = p.doesBucketExist(bucket)
	if err != nil {
		return s3response.DeleteResult{}, err
	}

	delResult, errs := []types.DeletedObject{}, []types.Error{}
	for _, obj := range input.Delete.Objects {
		//TODO: Make the delete operation concurrent
		// once concurrency is implemented, the posix rate limiter should
		// be taken into account.
		res, err := p.DeleteObject(withCtxNoSlot(ctx), &s3.DeleteObjectInput{
			Bucket:                  input.Bucket,
			Key:                     obj.Key,
			VersionId:               obj.VersionId,
			IfMatch:                 obj.ETag,
			IfMatchLastModifiedTime: obj.LastModifiedTime,
			IfMatchSize:             obj.Size,
		})
		if err == nil {
			delEntity := types.DeletedObject{
				Key:          obj.Key,
				DeleteMarker: res.DeleteMarker,
				VersionId:    obj.VersionId,
			}
			if delEntity.DeleteMarker != nil && *delEntity.DeleteMarker {
				delEntity.DeleteMarkerVersionId = res.VersionId
			}

			delResult = append(delResult, delEntity)
		} else {
			errs = append(errs, s3err.ObjectDeleteError(obj.Key, obj.VersionId, err))
		}
	}

	return s3response.DeleteResult{
		Deleted: delResult,
		Error:   errs,
	}, nil
}

// notModifiedCounts returns what a 304 repeats from the 200 but GetObject and
// HeadObject have not read when they evaluate the preconditions: the tag
// count, and with partNumber the parts count of a multipart object. An object
// changed outside of the gateway (stale) is served as a single part, so it
// has no parts count.
func (p *Posix) notModifiedCounts(f *os.File, bucket, object, versionId string, partNumber *int32, stale bool) (tagCount, partsCount *int32, err error) {
	tags, err := p.getAttrTags(f, bucket, object, versionId)
	if err != nil {
		return nil, nil, err
	}
	if len(tags) != 0 {
		tc := int32(len(tags))
		tagCount = &tc
	}
	if partNumber == nil || stale {
		return tagCount, nil, nil
	}

	mpMetaBytes, err := p.meta.RetrieveAttribute(f, bucket, object, mpMetaKey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return tagCount, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("retrieve mp metadata: %w", err)
	}
	mpMeta, err := backend.UnmarshalMpUploadMetadata(mpMetaBytes, false)
	if err != nil {
		return nil, nil, fmt.Errorf("parse object multipart metadata: %w", err)
	}
	pc := int32(len(mpMeta.Parts))
	return tagCount, &pc, nil
}

func (p *Posix) GetObject(ctx context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	return p.GetObjectWithPreReadFunc(ctx, input, nil)
}

// GetObjectWithPreReadFunc is GetObject with a hook that can reject the
// read. preRead gets the opened object file after the preconditions, the
// range and the part number pass, so their errors come first. With
// encryption keys it is also called before them, only to tell whether the
// file can be read for where its data is. A nil preRead is skipped.
// Directory objects have no data and skip it too.
func (p *Posix) GetObjectWithPreReadFunc(ctx context.Context, input *s3.GetObjectInput, preRead func(f *os.File) error) (*s3.GetObjectOutput, error) {
	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	var versionId string
	if input.VersionId != nil {
		versionId = *input.VersionId
	}

	if err := p.validateVersionId(versionId); err != nil {
		return nil, err
	}

	if !p.versioningEnabled() && versionId != "" {
		//TODO: Maybe we need to return our custom error here?
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
	}

	bucket := *input.Bucket
	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	requestedVersionId := versionId
	origBucket := bucket
	object := p.encodeKey(*input.Key)
	err = p.validateObjectName(bucket, object)
	if err != nil {
		return nil, err
	}

	if versionId != "" {
		vId, err := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get obj versionId: %w", err)
		}
		if errors.Is(err, meta.ErrNoSuchKey) {
			vId = []byte(nullVersionId)
		}

		if string(vId) != versionId {
			bucket = filepath.Join(p.versioningDir, bucket)
			object = filepath.Join(genObjVersionKey(object), versionId)
		}
	}

	objPath := p.ObjectPath(bucket, object)

	fid, err := os.Stat(objPath)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return nil, s3err.GetNoSuchVersionErr(*input.Key, versionId)
		}
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if isErrNameTooLong(err) {
		return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
	}
	if err != nil {
		return nil, fmt.Errorf("stat object: %w", err)
	}

	if strings.HasSuffix(object, "/") && !fid.IsDir() {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if !strings.HasSuffix(object, "/") && fid.IsDir() {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if fid.IsDir() {
		// Only directories explicitly created via S3 (put-object with key ending
		// in '/') have an etag attribute. Directories created incidentally on the
		// filesystem or as parent directories during object upload should not be
		// accessible via get-object.
		isObj, err := p.isDirObject(bucket, object)
		if err != nil {
			return nil, err
		}
		if !isObj {
			return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}

	if p.versioningEnabled() {
		isDelMarker, err := p.isObjDeleteMarker(bucket, object)
		if err != nil {
			return nil, err
		}

		// if the current version, or the requested version, is a delete marker,
		// return NoSuchKey (no versionId) or MethodNotAllowed (versionId)
		if isDelMarker {
			if versionId != "" {
				return &s3.GetObjectOutput{
					DeleteMarker: getBoolPtr(true),
					VersionId:    &versionId,
					LastModified: backend.GetTimePtr(fid.ModTime()),
				}, s3err.GetMethodNotAllowedErr(http.MethodGet, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete})
			}

			// S3 names the delete marker by its version id, without a
			// Last-Modified, when it is the current version
			dmVersionId, err := p.currentDeleteMarkerVersionId(ctx, bucket, object)
			if err != nil {
				return nil, err
			}
			return &s3.GetObjectOutput{
				DeleteMarker: getBoolPtr(true),
				VersionId:    &dmVersionId,
			}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}

	// Open before reading attributes so the ETag, preconditions and body come
	// from one inode. Directory objects have no data file and stay path-based.
	var f *os.File
	fi := fid
	bodyOwned := false
	defer func() {
		if f != nil && !bodyOwned {
			f.Close()
		}
	}()
	// goneErr is what a read answers when the object was removed after the
	// stat above. It names a version only when the request named one, not
	// when the version id was looked up for the live object.
	goneErr := func() error {
		if requestedVersionId != "" {
			return s3err.GetNoSuchVersionErr(*input.Key, requestedVersionId)
		}
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	reopened := false
	if !fid.IsDir() {
		// openForRead opens with FILE_SHARE_DELETE on Windows so that a concurrent
		// DeleteObject can call os.Remove on this file while the GET response body
		// is still being streamed. On POSIX, os.Open is sufficient.
		f, err = openForRead(objPath, p.enableODirect)
		if IsEntryGone(err) {
			// the object was removed after the stat above, or its directory
			// was, which a shared filesystem can report as ENOTDIR or ESTALE.
			return nil, goneErr()
		}
		if err != nil {
			return nil, fmt.Errorf("open object: %w", err)
		}

		if requestedVersionId != "" && bucket == origBucket {
			// the name resolved to the live object from the versionId it had
			// when it was read by path; a PUT can have linked a new inode
			// since, so check the id of the inode just opened
			vId, err := p.meta.RetrieveAttribute(f, bucket, object, versionIdKey)
			if errors.Is(err, meta.ErrNoSuchKey) {
				vId, err = []byte(nullVersionId), nil
			}
			if err != nil {
				return nil, fmt.Errorf("get obj versionId: %w", err)
			}
			if string(vId) != requestedVersionId {
				// the requested version was moved to the versioning
				// directory, read it from there
				f.Close()
				f = nil
				reopened = true
				bucket = filepath.Join(p.versioningDir, bucket)
				object = filepath.Join(genObjVersionKey(object), requestedVersionId)
				objPath = p.ObjectPath(bucket, object)
				f, err = openForRead(objPath, p.enableODirect)
				if IsEntryGone(err) {
					return nil, goneErr()
				}
				if err != nil {
					return nil, fmt.Errorf("open object: %w", err)
				}
			}
		}

		fi, err = f.Stat()
		if err != nil {
			return nil, fmt.Errorf("stat object: %w", err)
		}

		if reopened {
			// the version was moved after the lookup, so the delete-marker
			// check made then no longer covers the file just opened
			_, err := p.meta.RetrieveAttribute(f, bucket, object, deleteMarkerKey)
			if err == nil {
				return &s3.GetObjectOutput{
					DeleteMarker: getBoolPtr(true),
					VersionId:    &requestedVersionId,
					LastModified: backend.GetTimePtr(fi.ModTime()),
				}, s3err.GetMethodNotAllowedErr(http.MethodGet, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete})
			}
			if IsEntryGone(err) {
				return nil, goneErr()
			}
			if !errors.Is(err, meta.ErrNoSuchKey) {
				return nil, fmt.Errorf("get object delete-marker: %w", err)
			}
		}
	}

	etag, stale, err := p.objectEtag(f, bucket, object, fi)
	if IsEntryGone(err) {
		// a directory object has no open file, so its attribute is read by
		// path and the delete can come between the stat and this read
		return nil, goneErr()
	}
	if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
		return nil, fmt.Errorf("get object etag: %w", err)
	}

	data, err := p.openObjectData(f, bucket, object, fi, preRead)
	if err != nil {
		return nil, err
	}
	err = requireCustomerKey(data.envelope, input.SSECustomerKey)
	if err != nil {
		return nil, err
	}

	// evaluate preconditions
	err = backend.EvaluatePreconditions(etag, fi.ModTime(), backend.PreConditions{
		IfMatch:       input.IfMatch,
		IfNoneMatch:   input.IfNoneMatch,
		IfModSince:    input.IfModifiedSince,
		IfUnmodeSince: input.IfUnmodifiedSince,
	})
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNotModified)) {
		// the 304 carries the object's metadata from the 200, but no content
		if p.versioningEnabled() && versionId == "" {
			versionId, err = p.liveObjVersionId(ctx, f, bucket, object)
			if err != nil {
				return nil, err
			}
		}
		tagCount, partsCount, err := p.notModifiedCounts(f, bucket, object, requestedVersionId, input.PartNumber, stale)
		if err != nil {
			return nil, err
		}
		objMeta := p.loadObjectMetaProperties(f, bucket, object, &fi)
		legalHold, lockMode, retainUntil := p.objectLockAttrs(f, bucket, object)
		return &s3.GetObjectOutput{
			ObjectLockLegalHoldStatus: legalHold,
			ObjectLockMode:            lockMode,
			ObjectLockRetainUntilDate: retainUntil,
			CacheControl:              objMeta.CacheControl,
			ExpiresString:             objMeta.Expires,
			WebsiteRedirectLocation:   objMeta.WebsiteRedirectLocation,
			ETag:                      &etag,
			LastModified:              backend.GetTimePtr(fi.ModTime()),
			Metadata:                  objMeta.Metadata,
			TagCount:                  tagCount,
			StorageClass:              types.StorageClassStandard,
			VersionId:                 &versionId,
			PartsCount:                partsCount,
		}, s3err.GetAPIError(s3err.ErrNotModified)
	}
	if err != nil {
		return nil, err
	}

	// If versioning is configured get the object versionId
	if p.versioningEnabled() && versionId == "" {
		versionId, err = p.liveObjVersionId(ctx, f, bucket, object)
		if err != nil {
			return nil, err
		}
	}

	if fid.IsDir() {
		_, _, _, err := backend.ParseObjectRange(0, *input.Range)
		if err != nil {
			return nil, err
		}

		err = p.unlock(data, input.SSECustomerKey, s3err.ErrSSECIncorrectKey)
		if err != nil {
			return nil, err
		}

		objMeta := p.loadObjectMetaProperties(nil, bucket, object, &fid)

		var tagCount *int32
		tags, err := p.getAttrTags(f, bucket, object, requestedVersionId)
		if err != nil {
			return nil, err
		}
		if len(tags) != 0 {
			tgCount := int32(len(tags))
			tagCount = &tgCount
		}

		var checksums s3response.Checksum
		if input.ChecksumMode == types.ChecksumModeEnabled {
			checksums, err = p.retrieveChecksums(nil, bucket, object)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return nil, fmt.Errorf("get object checksums: %w", err)
			}
		}

		legalHold, lockMode, retainUntil := p.objectLockAttrs(nil, bucket, object)

		var length int64 = 0
		return &s3.GetObjectOutput{
			ObjectLockLegalHoldStatus: legalHold,
			ObjectLockMode:            lockMode,
			ObjectLockRetainUntilDate: retainUntil,
			ChecksumCRC32:             checksums.CRC32,
			ChecksumCRC32C:            checksums.CRC32C,
			ChecksumSHA1:              checksums.SHA1,
			ChecksumSHA256:            checksums.SHA256,
			ChecksumCRC64NVME:         checksums.CRC64NVME,
			ChecksumSHA512:            checksums.SHA512,
			ChecksumMD5:               checksums.MD5,
			ChecksumXXHASH64:          checksums.XXHASH64,
			ChecksumXXHASH3:           checksums.XXHASH3,
			ChecksumXXHASH128:         checksums.XXHASH128,
			ChecksumType:              checksums.Type,
			AcceptRanges:              backend.GetPtrFromString("bytes"),
			ContentLength:             &length,
			ContentEncoding:           objMeta.ContentEncoding,
			ContentType:               objMeta.ContentType,
			ContentLanguage:           objMeta.ContentLanguage,
			ContentDisposition:        objMeta.ContentDisposition,
			CacheControl:              objMeta.CacheControl,
			ExpiresString:             objMeta.Expires,
			WebsiteRedirectLocation:   objMeta.WebsiteRedirectLocation,
			ETag:                      &etag,
			LastModified:              backend.GetTimePtr(fid.ModTime()),
			Metadata:                  objMeta.Metadata,
			TagCount:                  tagCount,
			ContentRange:              nil,
			StorageClass:              types.StorageClassStandard,
			VersionId:                 &versionId,
			ServerSideEncryption:      data.envelope.ServerSideEncryption(),
			SSEKMSKeyId:               data.envelope.ReportedKMSKeyID(),
			BucketKeyEnabled:          data.envelope.ReportedBucketKey(),
			SSECustomerAlgorithm:      input.SSECustomerAlgorithm,
			SSECustomerKeyMD5:         input.SSECustomerKeyMD5,
		}, nil
	}

	objSize := data.size

	var contentRange *string
	var startOffset, length int64
	var partsCount *int32

	// If partNumber is requested and mp-metadata exists, serve that specific part.
	// For non-multipart objects (no mp-metadata), partNumber=1 returns the full
	// object with no Content-Range; any other partNumber is out of range.
	// Both range read and partNumber can't be used together.
	if input.PartNumber != nil {
		// the multipart metadata of an object changed outside of the
		// gateway doesn't apply to its content: it is a single part
		var mpMetaBytes []byte
		metaErr := meta.ErrNoSuchKey
		if !stale {
			mpMetaBytes, metaErr = p.meta.RetrieveAttribute(f, bucket, object, mpMetaKey)
		}
		if metaErr == nil {
			mpMeta, err := backend.UnmarshalMpUploadMetadata(mpMetaBytes, false)
			if err != nil {
				return nil, fmt.Errorf("parse object multipart metadata: %w", err)
			}

			partNum := *input.PartNumber
			totalParts := int32(len(mpMeta.Parts))
			partsCount = &totalParts
			if partNum > totalParts {
				return nil, s3err.GetInvalidPartNumberRangeErr(totalParts, partNum)
			}

			// Parts holds cumulative sizes: Parts[i] = sum of sizes 1..i+1
			if partNum > 1 {
				startOffset = mpMeta.Parts[partNum-2]
			}
			length = mpMeta.Parts[partNum-1] - startOffset
			contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %d-%d/%d", startOffset, startOffset+length-1, objSize))
		} else if errors.Is(metaErr, meta.ErrNoSuchKey) {
			// Non-multipart object: partNumber=1 means the whole object; anything
			// higher is out of range
			if *input.PartNumber > 1 {
				return nil, s3err.GetInvalidPartNumberRangeErr(1, *input.PartNumber)
			}
			length = objSize
			if objSize != 0 {
				// if object size is 0, the whole object is served, no content range should be set
				contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes 0-%d/%d", objSize-1, objSize))
			}
		} else {
			return nil, fmt.Errorf("retrieve mp metadata: %w", metaErr)
		}
	} else {
		start, lgth, isValid, err := backend.ParseObjectRange(objSize, getString(input.Range))
		if err != nil {
			return nil, err
		}
		startOffset, length = start, lgth

		if isValid {
			contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %v-%v/%v", start, start+lgth-1, objSize))
		}
	}

	err = p.unlock(data, input.SSECustomerKey, s3err.ErrSSECIncorrectKey)
	if err != nil {
		return nil, err
	}

	if preRead != nil {
		err = preRead(f)
		if err != nil {
			return nil, err
		}
	}

	objMeta := p.loadObjectMetaProperties(f, bucket, object, &fi)

	var tagCount *int32
	tags, err := p.getAttrTags(f, bucket, object, requestedVersionId)
	if err != nil {
		return nil, err
	}
	if len(tags) != 0 {
		tgCount := int32(len(tags))
		tagCount = &tgCount
	}

	var checksums s3response.Checksum
	// Return checksums only when the full object is requested
	if input.ChecksumMode == types.ChecksumModeEnabled && length-startOffset == objSize && !stale {
		checksums, err = p.retrieveChecksums(f, bucket, object)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get object checksums: %w", err)
		}
	}

	legalHold, lockMode, retainUntil := p.objectLockAttrs(f, bucket, object)

	// Buffered full-object responses keep the underlying *os.File for sendfile.
	body, err := data.reader(startOffset, length, func(off, length int64) (io.ReadCloser, error) {
		return buildGetObjectBody(f, objPath, off, length, fi.Size(), p.enableODirect, p.ioBufferSize)
	})
	if err != nil {
		return nil, fmt.Errorf("build get object body: %w", err)
	}
	// The body owns the file and closes it when the response is consumed.
	bodyOwned = true

	return &s3.GetObjectOutput{
		ObjectLockLegalHoldStatus: legalHold,
		ObjectLockMode:            lockMode,
		ObjectLockRetainUntilDate: retainUntil,
		AcceptRanges:              backend.GetPtrFromString("bytes"),
		ContentLength:             &length,
		ContentEncoding:           objMeta.ContentEncoding,
		ContentType:               objMeta.ContentType,
		ContentDisposition:        objMeta.ContentDisposition,
		ContentLanguage:           objMeta.ContentLanguage,
		CacheControl:              objMeta.CacheControl,
		ExpiresString:             objMeta.Expires,
		WebsiteRedirectLocation:   objMeta.WebsiteRedirectLocation,
		ETag:                      &etag,
		LastModified:              backend.GetTimePtr(fi.ModTime()),
		Metadata:                  objMeta.Metadata,
		TagCount:                  tagCount,
		ContentRange:              contentRange,
		StorageClass:              types.StorageClassStandard,
		VersionId:                 &versionId,
		Body:                      body,
		ServerSideEncryption:      data.envelope.ServerSideEncryption(),
		SSEKMSKeyId:               data.envelope.ReportedKMSKeyID(),
		BucketKeyEnabled:          data.envelope.ReportedBucketKey(),
		SSECustomerAlgorithm:      input.SSECustomerAlgorithm,
		SSECustomerKeyMD5:         input.SSECustomerKeyMD5,
		ChecksumCRC32:             checksums.CRC32,
		ChecksumCRC32C:            checksums.CRC32C,
		ChecksumSHA1:              checksums.SHA1,
		ChecksumSHA256:            checksums.SHA256,
		ChecksumCRC64NVME:         checksums.CRC64NVME,
		ChecksumSHA512:            checksums.SHA512,
		ChecksumMD5:               checksums.MD5,
		ChecksumXXHASH64:          checksums.XXHASH64,
		ChecksumXXHASH3:           checksums.XXHASH3,
		ChecksumXXHASH128:         checksums.XXHASH128,
		ChecksumType:              checksums.Type,
		PartsCount:                partsCount,
	}, nil
}

func (p *Posix) HeadObject(ctx context.Context, input *s3.HeadObjectInput) (*s3.HeadObjectOutput, error) {
	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if input.Key == nil {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	versionId := backend.GetStringFromPtr(input.VersionId)

	if err := p.validateVersionId(versionId); err != nil {
		return nil, err
	}

	if !p.versioningEnabled() && versionId != "" {
		//TODO: Maybe we need to return our custom error here?
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
	}

	bucket := *input.Bucket
	object := p.encodeKey(*input.Key)

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	err = p.validateObjectName(bucket, object)
	if err != nil {
		return nil, err
	}

	if versionId != "" {
		vId, err := p.meta.RetrieveAttribute(nil, bucket, object, versionIdKey)
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get obj versionId: %w", err)
		}
		if errors.Is(err, meta.ErrNoSuchKey) {
			// an object without a versionId attribute is the null version
			vId = []byte(nullVersionId)
		}

		if string(vId) != versionId {
			bucket = filepath.Join(p.versioningDir, bucket)
			object = filepath.Join(genObjVersionKey(object), versionId)
		}
	}

	objPath := p.ObjectPath(bucket, object)

	fi, err := os.Stat(objPath)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return nil, s3err.GetNoSuchVersionErr(*input.Key, versionId)
		}
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if isErrNameTooLong(err) {
		return nil, s3err.GetKeyTooLongErr(int64(len(*input.Key)), 1024)
	}
	if err != nil {
		return nil, fmt.Errorf("stat object: %w", err)
	}
	if strings.HasSuffix(object, "/") && !fi.IsDir() {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if !strings.HasSuffix(object, "/") && fi.IsDir() {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if fi.IsDir() {
		// Only directories explicitly created via S3 (put-object with key ending
		// in '/') have an etag attribute. Directories created incidentally on the
		// filesystem or as parent directories during object upload should not be
		// accessible via head-object.
		isObj, err := p.isDirObject(bucket, object)
		if err != nil {
			return nil, err
		}
		if !isObj {
			return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}

	if p.versioningEnabled() {
		isDelMarker, err := p.isObjDeleteMarker(bucket, object)
		if err != nil {
			return nil, err
		}

		// if the current version, or the requested version, is a delete marker,
		// return NoSuchKey (no versionId) or MethodNotAllowed (versionId)
		if isDelMarker {
			if versionId != "" {
				return &s3.HeadObjectOutput{
					DeleteMarker: getBoolPtr(true),
					VersionId:    &versionId,
					LastModified: backend.GetTimePtr(fi.ModTime()),
				}, s3err.GetMethodNotAllowedErr(http.MethodHead, s3err.ResourceTypeDeleteMarker, []string{http.MethodDelete})
			}

			dmVersionId, err := p.currentDeleteMarkerVersionId(ctx, bucket, object)
			if err != nil {
				return nil, err
			}
			return &s3.HeadObjectOutput{
				DeleteMarker: getBoolPtr(true),
				VersionId:    &dmVersionId,
			}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}

	if p.versioningEnabled() && versionId == "" {
		versionId, err = p.liveObjVersionId(ctx, nil, bucket, object)
		if err != nil {
			return nil, err
		}
	}

	objMeta := p.loadObjectMetaProperties(nil, bucket, object, &fi)

	// With detectStaleEtag the etag, the size and the checksums are taken
	// from the same open file.
	f, fi := p.openForEtag(objPath, fi)
	if f != nil {
		defer f.Close()
	}
	etag, stale, _ := p.objectEtag(f, bucket, object, fi)

	data, err := p.statObjectData(f, bucket, object, fi)
	if IsEntryGone(err) {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return nil, err
	}
	err = requireCustomerKey(data.envelope, input.SSECustomerKey)
	if err != nil {
		return nil, err
	}

	// evaluate preconditions
	err = backend.EvaluatePreconditions(etag, fi.ModTime(), backend.PreConditions{
		IfMatch:       input.IfMatch,
		IfNoneMatch:   input.IfNoneMatch,
		IfModSince:    input.IfModifiedSince,
		IfUnmodeSince: input.IfUnmodifiedSince,
	})
	if errors.Is(err, s3err.GetAPIError(s3err.ErrNotModified)) {
		// the 304 carries the object's metadata from the 200
		tagCount, partsCount, err := p.notModifiedCounts(f, bucket, object, versionId, input.PartNumber, stale)
		if err != nil {
			return nil, err
		}
		legalHold, lockMode, retainUntil := p.objectLockAttrs(nil, bucket, object)
		return &s3.HeadObjectOutput{
			ObjectLockLegalHoldStatus: legalHold,
			ObjectLockMode:            lockMode,
			ObjectLockRetainUntilDate: retainUntil,
			CacheControl:              objMeta.CacheControl,
			ExpiresString:             objMeta.Expires,
			WebsiteRedirectLocation:   objMeta.WebsiteRedirectLocation,
			ETag:                      &etag,
			LastModified:              backend.GetTimePtr(fi.ModTime()),
			Metadata:                  objMeta.Metadata,
			TagCount:                  tagCount,
			StorageClass:              types.StorageClassStandard,
			VersionId:                 &versionId,
			PartsCount:                partsCount,
		}, s3err.GetAPIError(s3err.ErrNotModified)
	}
	if err != nil {
		return nil, err
	}

	size := data.size

	var contentRange *string
	var startOffset, length int64
	var partsCount *int32

	// If partNumber is requested and mp-metadata exists, serve that specific part.
	// For non-multipart objects (no mp-metadata), partNumber=1 returns the full
	// object with no Content-Range; any other partNumber is out of range.
	// Both range read and partNumber can't be used together.
	if input.PartNumber != nil {
		// the multipart metadata of an object changed outside of the
		// gateway doesn't apply to its content: it is a single part
		var mpMetaBytes []byte
		metaErr := meta.ErrNoSuchKey
		if !stale {
			mpMetaBytes, metaErr = p.meta.RetrieveAttribute(f, bucket, object, mpMetaKey)
		}
		if metaErr == nil {
			mpMeta, err := backend.UnmarshalMpUploadMetadata(mpMetaBytes, false)
			if err != nil {
				return nil, fmt.Errorf("parse object multipart metadata: %w", err)
			}

			partNum := *input.PartNumber
			totalParts := int32(len(mpMeta.Parts))
			partsCount = &totalParts
			if partNum > totalParts {
				return nil, s3err.GetInvalidPartNumberRangeErr(totalParts, partNum)
			}

			// Parts holds cumulative sizes: Parts[i] = sum of sizes 1..i+1
			if partNum > 1 {
				startOffset = mpMeta.Parts[partNum-2]
			}
			length = mpMeta.Parts[partNum-1] - startOffset
			contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %d-%d/%d", startOffset, startOffset+length-1, size))
		} else if errors.Is(metaErr, meta.ErrNoSuchKey) {
			// Non-multipart object: partNumber=1 means the whole object; anything
			// higher is out of range
			if *input.PartNumber > 1 {
				return nil, s3err.GetInvalidPartNumberRangeErr(1, *input.PartNumber)
			}
			length = size
			if length != 0 {
				// if object size is 0, the whole object is served, no content range should be set
				contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes 0-%d/%d", length-1, length))
			}
		} else {
			return nil, fmt.Errorf("retrieve mp metadata: %w", metaErr)
		}
	} else {
		start, lgth, isValid, err := backend.ParseObjectRange(size, getString(input.Range))
		if err != nil {
			return nil, err
		}
		startOffset, length = start, lgth
		if isValid {
			contentRange = backend.GetPtrFromString(fmt.Sprintf("bytes %v-%v/%v", start, start+lgth-1, size))
		}
	}

	err = p.unlock(data, input.SSECustomerKey, s3err.ErrSSECIncorrectKey)
	if err != nil {
		return nil, err
	}

	objectLockLegalHoldStatus, objectLockMode, objectLockRetainUntilDate := p.objectLockAttrs(nil, bucket, object)

	var checksums s3response.Checksum
	// Return checksums only when the full object is requested
	if input.ChecksumMode == types.ChecksumModeEnabled && length-startOffset == size && !stale {
		checksums, err = p.retrieveChecksums(f, bucket, object)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return nil, fmt.Errorf("get object checksums: %w", err)
		}
	}

	var tagCount *int32
	tags, err := p.getAttrTags(nil, bucket, object, versionId)
	if err != nil {
		return nil, err
	}
	if len(tags) != 0 {
		tc := int32(len(tags))
		tagCount = &tc
	}

	return &s3.HeadObjectOutput{
		ContentLength:             &length,
		AcceptRanges:              backend.GetPtrFromString("bytes"),
		ContentRange:              contentRange,
		ContentType:               objMeta.ContentType,
		ContentEncoding:           objMeta.ContentEncoding,
		ContentDisposition:        objMeta.ContentDisposition,
		ContentLanguage:           objMeta.ContentLanguage,
		CacheControl:              objMeta.CacheControl,
		ExpiresString:             objMeta.Expires,
		WebsiteRedirectLocation:   objMeta.WebsiteRedirectLocation,
		ETag:                      &etag,
		LastModified:              backend.GetTimePtr(fi.ModTime()),
		Metadata:                  objMeta.Metadata,
		ObjectLockLegalHoldStatus: objectLockLegalHoldStatus,
		ObjectLockMode:            objectLockMode,
		ObjectLockRetainUntilDate: objectLockRetainUntilDate,
		StorageClass:              types.StorageClassStandard,
		VersionId:                 &versionId,
		ChecksumCRC32:             checksums.CRC32,
		ChecksumCRC32C:            checksums.CRC32C,
		ChecksumSHA1:              checksums.SHA1,
		ChecksumSHA256:            checksums.SHA256,
		ChecksumCRC64NVME:         checksums.CRC64NVME,
		ChecksumSHA512:            checksums.SHA512,
		ChecksumMD5:               checksums.MD5,
		ChecksumXXHASH64:          checksums.XXHASH64,
		ChecksumXXHASH3:           checksums.XXHASH3,
		ChecksumXXHASH128:         checksums.XXHASH128,
		ChecksumType:              checksums.Type,
		TagCount:                  tagCount,
		PartsCount:                partsCount,
		ServerSideEncryption:      data.envelope.ServerSideEncryption(),
		SSEKMSKeyId:               data.envelope.ReportedKMSKeyID(),
		BucketKeyEnabled:          data.envelope.ReportedBucketKey(),
		SSECustomerAlgorithm:      input.SSECustomerAlgorithm,
		SSECustomerKeyMD5:         input.SSECustomerKeyMD5,
	}, nil
}

func (p *Posix) GetObjectAttributes(ctx context.Context, input *s3.GetObjectAttributesInput) (s3response.GetObjectAttributesResponse, error) {
	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5) {
		return s3response.GetObjectAttributesResponse{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.GetObjectAttributesResponse{}, err
	}
	defer release()

	data, err := p.HeadObject(withCtxNoSlot(ctx), &s3.HeadObjectInput{
		Bucket:               input.Bucket,
		Key:                  input.Key,
		VersionId:            input.VersionId,
		ChecksumMode:         types.ChecksumModeEnabled,
		SSECustomerAlgorithm: input.SSECustomerAlgorithm,
		SSECustomerKey:       input.SSECustomerKey,
		SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, s3err.GetAPIError(s3err.ErrMethodNotAllowed)) && data != nil {
			return s3response.GetObjectAttributesResponse{
				DeleteMarker: data.DeleteMarker,
				VersionId:    data.VersionId,
			}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}

		// a requested version of a missing key, null included, is
		// NoSuchVersion
		versionId := backend.GetStringFromPtr(input.VersionId)
		if errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) && versionId != "" {
			return s3response.GetObjectAttributesResponse{}, s3err.GetNoSuchVersionErr(*input.Key, versionId)
		}

		return s3response.GetObjectAttributesResponse{}, err
	}

	var objParts *s3response.ObjectParts
	if slices.Contains(input.ObjectAttributes, types.ObjectAttributesObjectParts) {
		// HeadObject reports the parts count only when a part is requested,
		// and only for objects completed from a multipart upload
		partNumber := int32(1)
		part, err := p.HeadObject(withCtxNoSlot(ctx), &s3.HeadObjectInput{
			Bucket:               input.Bucket,
			Key:                  input.Key,
			VersionId:            input.VersionId,
			PartNumber:           &partNumber,
			SSECustomerAlgorithm: input.SSECustomerAlgorithm,
			SSECustomerKey:       input.SSECustomerKey,
			SSECustomerKeyMD5:    input.SSECustomerKeyMD5,
		})
		if err != nil {
			return s3response.GetObjectAttributesResponse{}, err
		}
		if part.PartsCount != nil {
			objParts = &s3response.ObjectParts{
				PartsCount: part.PartsCount,
			}
		}
	}

	return s3response.GetObjectAttributesResponse{
		ETag:         backend.TrimEtag(data.ETag),
		ObjectSize:   data.ContentLength,
		StorageClass: data.StorageClass,
		ObjectParts:  objParts,
		LastModified: data.LastModified,
		VersionId:    data.VersionId,
		DeleteMarker: data.DeleteMarker,
		Checksum: &types.Checksum{
			ChecksumCRC32:     data.ChecksumCRC32,
			ChecksumCRC32C:    data.ChecksumCRC32C,
			ChecksumSHA1:      data.ChecksumSHA1,
			ChecksumSHA256:    data.ChecksumSHA256,
			ChecksumCRC64NVME: data.ChecksumCRC64NVME,
			ChecksumSHA512:    data.ChecksumSHA512,
			ChecksumMD5:       data.ChecksumMD5,
			ChecksumXXHASH64:  data.ChecksumXXHASH64,
			ChecksumXXHASH3:   data.ChecksumXXHASH3,
			ChecksumXXHASH128: data.ChecksumXXHASH128,
			ChecksumType:      data.ChecksumType,
		},
	}, nil
}

func (p *Posix) CopyObject(ctx context.Context, input s3response.CopyObjectInput) (s3response.CopyObjectOutput, error) {
	return p.CopyObjectWithPreReadFunc(ctx, input, nil)
}

// CopyObjectWithPreReadFunc is CopyObject with a hook that can reject the
// copy. preRead gets the opened source object file after the copy source
// preconditions pass, before any of its data is read. With encryption keys
// it is also called before them, only to tell whether the file can be read
// for where its data is. A nil preRead is skipped. Directory objects have no
// data and skip it too.
func (p *Posix) CopyObjectWithPreReadFunc(ctx context.Context, input s3response.CopyObjectInput, preRead func(f *os.File) error) (_ s3response.CopyObjectOutput, err error) {
	defer backend.MapPermissionErr(&err)

	if p.sseKeys == nil && backend.HasSSEC(input.SSECustomerAlgorithm, input.SSECustomerKey, input.SSECustomerKeyMD5,
		input.CopySourceSSECustomerAlgorithm, input.CopySourceSSECustomerKey, input.CopySourceSSECustomerKeyMD5) {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNotImplemented)
	}

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	defer release()

	if input.Key == nil {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrInvalidCopyDest)
	}
	if input.ExpectedBucketOwner == nil {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}

	srcBucket, srcObject, srcVersionId, err := backend.ParseCopySource(*input.CopySource)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	if err := p.validateVersionId(srcVersionId); err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	if !p.isBucketValid(srcBucket) {
		return s3response.CopyObjectOutput{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, srcBucket)
	}
	dstBucket := *input.Bucket
	dstKey := *input.Key
	dstObject := p.encodeKey(dstKey)

	if !p.isBucketValid(dstBucket) {
		return s3response.CopyObjectOutput{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, dstBucket)
	}

	err = p.doesBucketExist(dstBucket)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	err = p.validateObjectName(dstBucket, dstObject)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	// The destination's conditional write headers are evaluated before the
	// source is looked up. Like PutObject's own fast-fail check, this one is
	// only advisory: the authoritative check is repeated under the object
	// publish lock when the destination is written.
	err = p.checkPutPreconditions(dstBucket, dstObject, input.IfMatch, input.IfNoneMatch)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	err = p.checkSSECBlocked(dstBucket, input.SSECustomerKey)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	err = p.doesBucketExist(srcBucket)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	err = p.ValidateObjectKey(srcBucket, srcObject)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	if input.ExpectedSourceBucketOwner != nil && *input.ExpectedSourceBucketOwner != "" {
		aclData, err := p.meta.RetrieveAttribute(nil, srcBucket, "", aclkey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyObjectOutput{}, fmt.Errorf("get src bucket acl: %w", err)
		}
		srcAcl, err := auth.ParseACL(aclData)
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}
		if srcAcl.Owner != *input.ExpectedSourceBucketOwner {
			return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrAccessDenied)
		}
	}

	vStatus, err := p.getBucketVersioningStatus(ctx, srcBucket)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	vEnabled := p.isBucketVersioningEnabled(vStatus)

	origSrcObject := srcObject
	srcObject = p.encodeKey(srcObject)
	if srcVersionId != "" {
		if !p.versioningEnabled() || !vEnabled {
			return s3response.CopyObjectOutput{}, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, srcVersionId)
		}
		vId, err := p.meta.RetrieveAttribute(nil, srcBucket, srcObject, versionIdKey)
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyObjectOutput{}, fmt.Errorf("get src object version id: %w", err)
		}

		if string(vId) != srcVersionId {
			srcBucket = joinPathWithTrailer(p.versioningDir, srcBucket)
			srcObject = joinPathWithTrailer(genObjVersionKey(srcObject), srcVersionId)
		}
	}

	objPath := joinPathWithTrailer(p.BucketPath(srcBucket), srcObject)
	f, err := os.Open(objPath)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if p.versioningEnabled() && vEnabled {
			return s3response.CopyObjectOutput{}, s3err.GetNoSuchVersionErr(origSrcObject, srcVersionId)
		}
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if isErrNameTooLong(err) {
		return s3response.CopyObjectOutput{}, s3err.GetKeyTooLongErr(int64(len(origSrcObject)), 1024)
	}
	if err != nil {
		return s3response.CopyObjectOutput{}, fmt.Errorf("open object: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return s3response.CopyObjectOutput{}, fmt.Errorf("stat object: %w", err)
	}
	if strings.HasSuffix(srcObject, "/") && !fi.IsDir() {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if !strings.HasSuffix(srcObject, "/") && fi.IsDir() {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err := p.checkCopySourceDeleteMarker(srcBucket, srcObject, srcVersionId); err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	if fi.IsDir() {
		isObj, err := p.isDirObject(srcBucket, srcObject)
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}
		if !isObj {
			return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
	}
	srcData, err := p.openObjectData(f, srcBucket, srcObject, fi, preRead)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	if srcData.size > p.copyObjectThreshold {
		return s3response.CopyObjectOutput{}, s3err.GetCopySourceObjectTooLargeErr(p.copyObjectThreshold)
	}

	srcEtag, srcStale, _ := p.objectEtag(f, srcBucket, srcObject, fi)

	err = backend.EvaluateCopySourcePreconditions(srcEtag, fi.ModTime(), backend.PreConditions{
		IfMatch:       input.CopySourceIfMatch,
		IfNoneMatch:   input.CopySourceIfNoneMatch,
		IfModSince:    input.CopySourceIfModifiedSince,
		IfUnmodeSince: input.CopySourceIfUnmodifiedSince,
	})
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}
	err = p.unlock(srcData, input.CopySourceSSECustomerKey, s3err.ErrSSECKeyMismatch)
	if err != nil {
		return s3response.CopyObjectOutput{}, err
	}

	var etag string
	var version *string
	var crc32 *string
	var crc32c *string
	var sha1 *string
	var sha256 *string
	var crc64nvme *string
	var sha512 *string
	var md5sum *string
	var xxhash64 *string
	var xxhash3 *string
	var xxhash128 *string
	var chType types.ChecksumType
	// putRes is set if the copy is written through PutObject
	var putRes s3response.PutObjectOutput

	// The algorithm is accepted in any case, and stored and returned the
	// way S3 names it.
	input.ChecksumAlgorithm = types.ChecksumAlgorithm(strings.ToUpper(string(input.ChecksumAlgorithm)))

	dstObjdPath := joinPathWithTrailer(p.BucketPath(dstBucket), dstObject)
	// A copy of an object onto itself is rejected unless it replaces the
	// object metadata or encrypts the object again. Naming a source version
	// makes it a regular copy.
	selfCopy := dstObjdPath == objPath
	encrypts := p.sseKeys != nil
	if selfCopy && !encrypts && srcVersionId == "" &&
		input.MetadataDirective == types.MetadataDirectiveCopy {
		return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrInvalidCopyDest)
	}

	// A self copy that changes nothing is rejected above whatever the
	// state of the source, as S3 does, so preRead rejects only after it.
	if preRead != nil && !fi.IsDir() {
		err = preRead(f)
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}
	}

	// In a versioned bucket a self copy creates a new version like any other
	// write, so only unversioned buckets are rewritten in place.
	versioned := p.versioningEnabled() && vStatus != ""
	// An object changed outside of the gateway is copied through PutObject
	// like a versioned self copy, which records its etag, checksums and size
	// and modification time again: rewriting only its metadata in place
	// would keep it stale. So is an encrypted object that is left from a
	// time the gateway had encryption keys, and fails there: its data can't
	// be read.
	if selfCopy && !versioned && !srcStale && !encrypts && srcData.envelope == nil {
		// A checksum in a new algorithm is computed from the source
		// file opened above before the publish lock is taken, as
		// PutObject stages its data before it, so that reading the
		// object doesn't hold up writes to other keys. It is used under
		// the lock only if the object is still the file that was read.
		var readSum string
		var readInfo fs.FileInfo
		if input.ChecksumAlgorithm != "" {
			stored, err := p.retrieveChecksums(nil, dstBucket, dstObject)
			if err != nil || stored.Algorithm != input.ChecksumAlgorithm {
				readSum, err = hashObjectFile(f, fi, input.ChecksumAlgorithm)
				if err != nil {
					return s3response.CopyObjectOutput{}, err
				}
				readInfo = fi
			}
		}

		// The object is rewritten in place rather than through PutObject,
		// so the authoritative precondition check is made here, under the
		// publish lock that competing writers to the key take.
		unlock, lockErr := p.lockObjectPublish(ctx, dstBucket, dstObject)
		if lockErr != nil {
			return s3response.CopyObjectOutput{}, lockErr
		}
		defer unlock()

		// A delete doesn't take the publish lock, so the object can be
		// removed at any step of the rewrite. A step that fails because
		// of it gets an error of the filesystem or metadata store, so a
		// failure with the object gone is reported as NoSuchKey.
		defer func() {
			var apiErr s3err.APIError
			if err == nil || errors.As(err, &apiErr) {
				return
			}
			_, serr := os.Stat(dstObjdPath)
			if !errors.Is(serr, fs.ErrNotExist) && !isErrNotDir(serr) {
				return
			}
			debuglogger.Logf("self copy of deleted object %v/%v: %v",
				dstBucket, dstObject, err)
			err = s3err.GetAPIError(s3err.ErrNoSuchKey)
		}()

		err = p.checkPutPreconditions(dstBucket, dstObject, input.IfMatch, input.IfNoneMatch)
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}

		// Delete the object metadata
		err = p.meta.DeleteAttribute(dstBucket, dstObject, metadataHdr)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyObjectOutput{}, fmt.Errorf("delete object metadata: %w", err)
		}

		checksums, err := p.retrieveChecksums(nil, dstBucket, dstObject)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyObjectOutput{}, fmt.Errorf("get obj checksums: %w", err)
		}

		chType = checksums.Type

		if input.ChecksumAlgorithm != "" {
			// If a different checksum algorith is specified
			// first caclculate and store the checksum
			if checksums.Algorithm != input.ChecksumAlgorithm {
				f, err := os.Open(dstObjdPath)
				if err != nil {
					return s3response.CopyObjectOutput{}, fmt.Errorf("open obj file: %w", err)
				}
				defer f.Close()
				fi, err := f.Stat()
				if err != nil {
					return s3response.CopyObjectOutput{}, fmt.Errorf("stat obj file: %w", err)
				}

				sum := readSum
				if readInfo == nil || !sameObjectData(readInfo, fi) {
					// the object was replaced or changed after it
					// was read, so the checksum read is not its own
					sum, err = hashObjectFile(f, fi, input.ChecksumAlgorithm)
					if err != nil {
						return s3response.CopyObjectOutput{}, err
					}
				}

				// The new checksum replaces the stored one, so it is
				// a FULL_OBJECT checksum of the given algorithm
				checksums = s3response.Checksum{
					Algorithm: input.ChecksumAlgorithm,
					Type:      types.ChecksumTypeFullObject,
				}

				switch utils.HashType(strings.ToLower(string(input.ChecksumAlgorithm))) {
				case utils.HashTypeCRC32:
					checksums.CRC32 = &sum
					crc32 = &sum
				case utils.HashTypeCRC32C:
					checksums.CRC32C = &sum
					crc32c = &sum
				case utils.HashTypeSha1:
					checksums.SHA1 = &sum
					sha1 = &sum
				case utils.HashTypeSha256:
					checksums.SHA256 = &sum
					sha256 = &sum
				case utils.HashTypeCRC64NVME:
					checksums.CRC64NVME = &sum
					crc64nvme = &sum
				case utils.HashTypeSha512:
					checksums.SHA512 = &sum
					sha512 = &sum
				case utils.HashTypeMd5:
					checksums.MD5 = &sum
					md5sum = &sum
				case utils.HashTypeXXHASH64:
					checksums.XXHASH64 = &sum
					xxhash64 = &sum
				case utils.HashTypeXXHASH3:
					checksums.XXHASH3 = &sum
					xxhash3 = &sum
				case utils.HashTypeXXHASH128:
					checksums.XXHASH128 = &sum
					xxhash128 = &sum
				}

				chType = checksums.Type

				err = p.storeChecksums(f, dstBucket, dstObject, checksums)
				if err != nil {
					return s3response.CopyObjectOutput{}, fmt.Errorf("store checksum: %w", err)
				}
			}
		}

		b, _ := p.meta.RetrieveAttribute(nil, dstBucket, dstObject, etagkey)
		etag = string(b)
		vId, _ := p.meta.RetrieveAttribute(nil, dstBucket, dstObject, versionIdKey)
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			return s3response.CopyObjectOutput{}, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		version = backend.GetPtrFromString(string(vId))

		// Store the provided object meta properties
		err = p.storeObjectMetaProperties(nil, dstBucket, dstObject,
			metaProperties{
				ContentType:             input.ContentType,
				ContentEncoding:         input.ContentEncoding,
				ContentLanguage:         input.ContentLanguage,
				ContentDisposition:      input.ContentDisposition,
				CacheControl:            input.CacheControl,
				Expires:                 input.Expires,
				WebsiteRedirectLocation: input.WebsiteRedirectLocation,
				Metadata:                input.Metadata,
			})
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}
		// explicitly delete the website redirect location, as if it's not
		// provided as CopyObject input, it should not be copied
		if getString(input.WebsiteRedirectLocation) == "" {
			err := p.meta.DeleteAttribute(dstBucket, dstObject, websiteRedirectHdr)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return s3response.CopyObjectOutput{}, fmt.Errorf("delete website-redirect-location: %w", err)
			}
		}

		if input.TaggingDirective == types.TaggingDirectiveReplace {
			tags, err := backend.ParseObjectTags(getString(input.Tagging))
			if err != nil {
				return s3response.CopyObjectOutput{}, err
			}

			err = p.PutObjectTagging(withCtxNoSlot(ctx), dstBucket, dstKey, "", tags)
			if err != nil {
				return s3response.CopyObjectOutput{}, err
			}
		}

		// the copy replaces the object, so it gets the Object Lock
		// settings of a newly written one
		err = p.putObjectLockSettings(ctx, s3response.PutObjectInput{
			Bucket:                    &dstBucket,
			Key:                       &dstKey,
			ObjectLockRetainUntilDate: input.ObjectLockRetainUntilDate,
			ObjectLockMode:            input.ObjectLockMode,
			ObjectLockLegalHoldStatus: input.ObjectLockLegalHoldStatus,
		})
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}

		// The object is rewritten in place, so nothing flushes these
		// attributes before it is acknowledged.
		if err := p.syncObjectMeta(dstBucket, dstObject); err != nil {
			return s3response.CopyObjectOutput{}, err
		}
	} else {
		contentLength := srcData.size
		srcBody, err := srcData.sectionReader(f, 0, contentLength)
		if err != nil {
			return s3response.CopyObjectOutput{}, fmt.Errorf("read object: %w", err)
		}

		checksums, err := p.retrieveChecksums(f, srcBucket, srcObject)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.CopyObjectOutput{}, fmt.Errorf("get obj checksum: %w", err)
		}

		// If any checksum algorithm is provided, replace, otherwise
		// use the existing one
		if input.ChecksumAlgorithm != "" {
			checksums.Algorithm = input.ChecksumAlgorithm
		}

		// A self copy publishes the new version over the source path, which
		// on Windows can't be renamed over while the source is still open.
		// PutObject reads the body before publishing, so the handle is
		// released as soon as the data has been staged.
		if selfCopy {
			srcBody = &closeOnEOFReader{r: srcBody, c: f}
		}

		putObjectInput := s3response.PutObjectInput{
			Bucket:                    &dstBucket,
			Key:                       &dstKey,
			Body:                      srcBody,
			ContentLength:             &contentLength,
			ChecksumAlgorithm:         checksums.Algorithm,
			ContentType:               input.ContentType,
			ContentEncoding:           input.ContentEncoding,
			ContentDisposition:        input.ContentDisposition,
			ContentLanguage:           input.ContentLanguage,
			CacheControl:              input.CacheControl,
			Expires:                   input.Expires,
			WebsiteRedirectLocation:   input.WebsiteRedirectLocation,
			Metadata:                  input.Metadata,
			ObjectLockRetainUntilDate: input.ObjectLockRetainUntilDate,
			ObjectLockMode:            input.ObjectLockMode,
			ObjectLockLegalHoldStatus: input.ObjectLockLegalHoldStatus,
			IfMatch:                   input.IfMatch,
			IfNoneMatch:               input.IfNoneMatch,
			ServerSideEncryption:      input.ServerSideEncryption,
			SSEKMSKeyId:               input.SSEKMSKeyId,
			SSEKMSEncryptionContext:   input.SSEKMSEncryptionContext,
			BucketKeyEnabled:          input.BucketKeyEnabled,
			SSECustomerAlgorithm:      input.SSECustomerAlgorithm,
			SSECustomerKey:            input.SSECustomerKey,
			SSECustomerKeyMD5:         input.SSECustomerKeyMD5,
		}

		// load and pass the source object meta properties, if metadata directive is "COPY"
		if input.MetadataDirective != types.MetadataDirectiveReplace {
			metaProps := p.loadObjectMetaProperties(f, srcBucket, srcObject, &fi)
			putObjectInput.ContentEncoding = metaProps.ContentEncoding
			putObjectInput.ContentDisposition = metaProps.ContentDisposition
			putObjectInput.ContentLanguage = metaProps.ContentLanguage
			putObjectInput.ContentType = metaProps.ContentType
			putObjectInput.CacheControl = metaProps.CacheControl
			putObjectInput.Expires = metaProps.Expires
			putObjectInput.Metadata = metaProps.Metadata
		}

		// pass the input tagging to PutObject, if tagging directive is "REPLACE"
		if input.TaggingDirective == types.TaggingDirectiveReplace {
			putObjectInput.Tagging = input.Tagging
		}

		// read the tags of the opened source before the destination is
		// written, as a self copy replaces the source object's metadata, and
		// pass them to PutObject so the destination is published with them
		var srcTags map[string]string
		if input.TaggingDirective == types.TaggingDirectiveCopy {
			tagging, err := p.meta.RetrieveAttribute(f, srcBucket, srcObject, tagHdr)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return s3response.CopyObjectOutput{}, fmt.Errorf("get source object tagging: %w", err)
			}
			if err == nil {
				if err := json.Unmarshal(tagging, &srcTags); err != nil {
					return s3response.CopyObjectOutput{}, fmt.Errorf("unmarshal source object tagging: %w", err)
				}
			}
		}

		res, err := p.putObject(ctx, putObjectInput, srcTags, func(*os.File) error { return nil })
		if err != nil {
			return s3response.CopyObjectOutput{}, err
		}

		etag = res.ETag
		version = &res.VersionID
		crc32 = res.ChecksumCRC32
		crc32c = res.ChecksumCRC32C
		sha1 = res.ChecksumSHA1
		sha256 = res.ChecksumSHA256
		crc64nvme = res.ChecksumCRC64NVME
		sha512 = res.ChecksumSHA512
		md5sum = res.ChecksumMD5
		xxhash64 = res.ChecksumXXHASH64
		xxhash3 = res.ChecksumXXHASH3
		xxhash128 = res.ChecksumXXHASH128
		chType = res.ChecksumType
		putRes = res
	}

	fi, err = os.Stat(dstObjdPath)
	if err != nil {
		return s3response.CopyObjectOutput{}, fmt.Errorf("stat dst object: %w", err)
	}

	return s3response.CopyObjectOutput{
		CopyObjectResult: &s3response.CopyObjectResult{
			ETag:              &etag,
			LastModified:      backend.GetTimePtr(fi.ModTime()),
			ChecksumCRC32:     crc32,
			ChecksumCRC32C:    crc32c,
			ChecksumSHA1:      sha1,
			ChecksumSHA256:    sha256,
			ChecksumCRC64NVME: crc64nvme,
			ChecksumSHA512:    sha512,
			ChecksumMD5:       md5sum,
			ChecksumXXHASH64:  xxhash64,
			ChecksumXXHASH3:   xxhash3,
			ChecksumXXHASH128: xxhash128,
			ChecksumType:      chType,
		},
		VersionId:               version,
		CopySourceVersionId:     &srcVersionId,
		ServerSideEncryption:    putRes.ServerSideEncryption,
		SSEKMSKeyId:             putRes.SSEKMSKeyId,
		SSEKMSEncryptionContext: putRes.SSEKMSEncryptionContext,
		BucketKeyEnabled:        putRes.BucketKeyEnabled,
		SSECustomerAlgorithm:    input.SSECustomerAlgorithm,
		SSECustomerKeyMD5:       input.SSECustomerKeyMD5,
	}, nil
}

func (p *Posix) ListObjects(ctx context.Context, input *s3.ListObjectsInput) (s3response.ListObjectsResult, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListObjectsResult{}, err
	}
	defer release()

	return p.ListObjectsParametrized(ctx, input, p.FileToObj)
}

func (p *Posix) ListObjectsParametrized(ctx context.Context, input *s3.ListObjectsInput, customFileToObj func(string, bool) backend.GetObjFunc) (s3response.ListObjectsResult, error) {
	bucket := *input.Bucket
	prefix := ""
	if input.Prefix != nil {
		prefix = *input.Prefix
	}
	marker := ""
	if input.Marker != nil {
		marker = *input.Marker
	}
	delim := ""
	if input.Delimiter != nil {
		delim = *input.Delimiter
	}
	maxkeys := int32(0)
	if input.MaxKeys != nil {
		maxkeys = *input.MaxKeys
	}

	if !p.isBucketValid(bucket) {
		return s3response.ListObjectsResult{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err := p.doesBucketExist(bucket)
	if err != nil {
		return s3response.ListObjectsResult{}, err
	}

	results, err := backend.Walk(ctx, p.bucketFS(bucket), prefix, delim, marker, maxkeys,
		customFileToObj(bucket, true), p.skipDirs)
	if err != nil {
		return s3response.ListObjectsResult{}, fmt.Errorf("walk %v: %w", bucket, err)
	}

	return s3response.ListObjectsResult{
		CommonPrefixes: results.CommonPrefixes,
		Contents:       results.Objects,
		Delimiter:      backend.GetPtrFromString(delim),
		Marker:         backend.GetPtrFromString(marker),
		NextMarker:     backend.GetPtrFromString(results.NextMarker),
		Prefix:         backend.GetPtrFromString(prefix),
		IsTruncated:    &results.Truncated,
		MaxKeys:        &maxkeys,
		Name:           &bucket,
	}, nil
}

// IsEntryGone reports whether err from reading a listed entry means the
// entry was removed after the directory was read: the entry itself is gone
// (ENOENT), or its directory is being removed, which a shared filesystem can
// report as ENOTDIR or ESTALE.
func IsEntryGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) || isErrStale(err)
}

func (p *Posix) FileToObj(bucket string, fetchOwner bool) backend.GetObjFunc {
	if !p.isBucketValid(bucket) {
		return func(string, fs.DirEntry) (s3response.Object, error) {
			return s3response.Object{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
		}
	}

	return func(key string, d fs.DirEntry) (s3response.Object, error) {
		// the walk is over the keys, the object is stored at the encoded key
		path := p.encodeKey(key)

		var owner *types.Owner
		// Retrieve the object owner data from bucket ACL, if fetchOwner is true
		// All the objects in the bucket are owned by the bucket owner
		if fetchOwner {
			aclJSON, err := p.meta.RetrieveAttribute(nil, bucket, "", aclkey)
			if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
				return s3response.Object{}, fmt.Errorf("get bucket acl: %w", err)
			}

			acl, err := auth.ParseACL(aclJSON)
			if err != nil {
				return s3response.Object{}, err
			}

			owner = &types.Owner{
				ID: &acl.Owner,
			}
		}
		if d.IsDir() {
			// a directory is listed only if it's a directory object
			// check to see if this is a directory object by checking etag
			etagBytes, err := p.meta.RetrieveAttribute(nil, bucket, path, etagkey)
			if errors.Is(err, meta.ErrNoSuchKey) || IsEntryGone(err) {
				return s3response.Object{}, backend.ErrSkipObj
			}
			if err != nil {
				return s3response.Object{}, fmt.Errorf("get etag: %w", err)
			}
			etag := string(etagBytes)

			// If the directory object is a delete marker, skip
			isDel, _ := p.isObjDeleteMarker(bucket, path)
			if isDel {
				return s3response.Object{}, backend.ErrSkipObj
			}

			fi, err := d.Info()
			if IsEntryGone(err) {
				return s3response.Object{}, backend.ErrSkipObj
			}
			if err != nil {
				return s3response.Object{}, fmt.Errorf("get fileinfo: %w", err)
			}

			size := int64(0)
			mtime := fi.ModTime()

			return s3response.Object{
				ETag:         &etag,
				Key:          &key,
				LastModified: &mtime,
				Size:         &size,
				StorageClass: types.ObjectStorageClassStandard,
				Owner:        owner,
			}, nil
		}

		// If the object is a delete marker, skip
		isDel, _ := p.isObjDeleteMarker(bucket, path)
		if isDel {
			return s3response.Object{}, backend.ErrSkipObj
		}

		// Retrieve the object checksum algorithm
		checksums, err := p.retrieveChecksums(nil, bucket, path)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.Object{}, backend.ErrSkipObj
		}

		// file object, get object info and fill out object data
		etagBytes, err := p.meta.RetrieveAttribute(nil, bucket, path, etagkey)
		if IsEntryGone(err) {
			return s3response.Object{}, backend.ErrSkipObj
		}
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return s3response.Object{}, fmt.Errorf("get etag: %w", err)
		}
		// note: meta.ErrNoSuchKey will return etagBytes = []byte{}
		// so this will just set etag to "" if its not already set

		etag := string(etagBytes)
		if etag == "" {
			etag = p.defaultEtag
		}

		fi, err := d.Info()
		if IsEntryGone(err) {
			return s3response.Object{}, backend.ErrSkipObj
		}
		if err != nil {
			return s3response.Object{}, fmt.Errorf("get fileinfo: %w", err)
		}

		if e, sfi, stale := p.staleEntry(p.ObjectPath(bucket, path), bucket, path, fi); stale {
			etag, fi = e, sfi
			checksums = s3response.Checksum{}
		}
		size, err := p.objectSize(bucket, path, fi)
		if err != nil {
			return s3response.Object{}, backend.ErrSkipObj
		}
		mtime := fi.ModTime()

		return s3response.Object{
			ETag:              &etag,
			Key:               &key,
			LastModified:      &mtime,
			Size:              &size,
			StorageClass:      types.ObjectStorageClassStandard,
			ChecksumAlgorithm: []types.ChecksumAlgorithm{checksums.Algorithm},
			ChecksumType:      checksums.Type,
			Owner:             owner,
		}, nil
	}
}

func (p *Posix) ListObjectsV2(ctx context.Context, input *s3.ListObjectsV2Input) (s3response.ListObjectsV2Result, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return s3response.ListObjectsV2Result{}, err
	}
	defer release()

	return p.ListObjectsV2Parametrized(ctx, input, p.FileToObj)
}

func (p *Posix) ListObjectsV2Parametrized(ctx context.Context, input *s3.ListObjectsV2Input, customFileToObj func(string, bool) backend.GetObjFunc) (s3response.ListObjectsV2Result, error) {
	bucket := *input.Bucket
	prefix := ""
	if input.Prefix != nil {
		prefix = *input.Prefix
	}
	marker := ""
	if input.ContinuationToken != nil {
		if input.StartAfter != nil {
			marker = max(*input.StartAfter, *input.ContinuationToken)
		} else {
			marker = *input.ContinuationToken
		}
	}
	delim := ""
	if input.Delimiter != nil {
		delim = *input.Delimiter
	}
	maxkeys := int32(0)
	if input.MaxKeys != nil {
		maxkeys = *input.MaxKeys
	}
	var fetchOwner bool
	if input.FetchOwner != nil {
		fetchOwner = *input.FetchOwner
	}

	if !p.isBucketValid(bucket) {
		return s3response.ListObjectsV2Result{}, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err := p.doesBucketExist(bucket)
	if err != nil {
		return s3response.ListObjectsV2Result{}, err
	}

	results, err := backend.Walk(ctx, p.bucketFS(bucket), prefix, delim, marker, maxkeys,
		customFileToObj(bucket, fetchOwner), p.skipDirs)
	if err != nil {
		return s3response.ListObjectsV2Result{}, fmt.Errorf("walk %v: %w", bucket, err)
	}

	count := int32(len(results.Objects) + len(results.CommonPrefixes))

	return s3response.ListObjectsV2Result{
		CommonPrefixes:        results.CommonPrefixes,
		Contents:              results.Objects,
		IsTruncated:           &results.Truncated,
		MaxKeys:               &maxkeys,
		Name:                  &bucket,
		KeyCount:              &count,
		Delimiter:             backend.GetPtrFromString(delim),
		ContinuationToken:     backend.GetPtrFromString(backend.GetStringFromPtr(input.ContinuationToken)),
		NextContinuationToken: backend.GetPtrFromString(results.NextMarker),
		Prefix:                backend.GetPtrFromString(prefix),
		StartAfter:            backend.GetPtrFromString(*input.StartAfter),
	}, nil
}

func (p *Posix) PutBucketAcl(ctx context.Context, bucket string, data []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	err = p.meta.StoreAttribute(nil, bucket, "", aclkey, data)
	if err != nil {
		return fmt.Errorf("set acl: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketAcl(ctx context.Context, input *s3.GetBucketAclInput) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(*input.Bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, *input.Bucket)
	}
	err = p.doesBucketExist(*input.Bucket)
	if err != nil {
		return nil, err
	}

	b, err := p.meta.RetrieveAttribute(nil, *input.Bucket, "", aclkey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return []byte{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get acl: %w", err)
	}
	return b, nil
}

func (p *Posix) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if tags == nil {
		err = p.meta.DeleteAttribute(bucket, "", tagHdr)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("remove tags: %w", err)
		}

		return nil
	}

	b, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("marshal tags: %w", err)
	}

	err = p.meta.StoreAttribute(nil, bucket, "", tagHdr, b)
	if err != nil {
		return fmt.Errorf("set tags: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	tags, err := p.getAttrTags(nil, bucket, "", "")
	if err != nil {
		return nil, err
	}

	return tags, nil
}

func (p *Posix) DeleteBucketTagging(ctx context.Context, bucket string) error {
	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	return p.PutBucketTagging(ctx, bucket, nil)
}

func (p *Posix) GetObjectTagging(ctx context.Context, bucket, object, versionId string) (map[string]string, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return nil, err
	}

	if versionId != "" && !p.versioningEnabled() {
		//TODO: Maybe we need to return our custom error here?
		return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
	}

	object = p.encodeKey(object)
	err = p.validateObjectName(bucket, object)
	if err != nil {
		return nil, err
	}
	bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
	if err != nil {
		return nil, err
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return nil, err
	}

	return p.getAttrTags(nil, bucket, object, versionId)
}

func (p *Posix) getAttrTags(f *os.File, bucket, object, versionId string) (map[string]string, error) {
	tags := make(map[string]string)
	b, err := p.meta.RetrieveAttribute(f, bucket, object, tagHdr)
	if IsEntryGone(err) {
		if versionId != "" {
			return nil, s3err.GetNoSuchVersionErr(object, versionId)
		}
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		if object != "" {
			// return empty tag set for object tagging
			return tags, nil
		}
		return nil, s3err.GetBucketErr(s3err.ErrBucketTaggingNotFound, bucket)
	}
	if err != nil {
		return nil, fmt.Errorf("get tags: %w", err)
	}

	err = json.Unmarshal(b, &tags)
	if err != nil {
		return nil, fmt.Errorf("unmarshal tags: %w", err)
	}

	return tags, nil
}

func (p *Posix) PutObjectTagging(ctx context.Context, bucket, object, versionId string, tags map[string]string) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return err
	}

	if versionId != "" && !p.versioningEnabled() {
		//TODO: Maybe we need to return our custom error here?
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
	}

	object = p.encodeKey(object)
	err = p.validateObjectName(bucket, object)
	if err != nil {
		return err
	}
	bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
	if err != nil {
		return err
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return err
	}

	if tags == nil {
		err = p.meta.DeleteAttribute(bucket, object, tagHdr)
		if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
			if versionId != "" {
				return s3err.GetNoSuchVersionErr(object, versionId)
			}
			return s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if errors.Is(err, meta.ErrNoSuchKey) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove tags: %w", err)
		}
		return nil
	}

	err = p.storeObjectTags(nil, bucket, object, tags)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return s3err.GetNoSuchVersionErr(object, versionId)
		}
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return fmt.Errorf("set tags: %w", err)
	}

	return nil
}

// storeObjectTags stores tags as the tagging attribute of bucket/object, on
// f when it is not nil
func (p *Posix) storeObjectTags(f *os.File, bucket, object string, tags map[string]string) error {
	b, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("marshal tags: %w", err)
	}

	return p.meta.StoreAttribute(f, bucket, object, tagHdr, b)
}

func (p *Posix) DeleteObjectTagging(ctx context.Context, bucket, object, versionId string) error {
	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	return p.PutObjectTagging(ctx, bucket, object, versionId, nil)
}

func (p *Posix) PutBucketPolicy(ctx context.Context, bucket string, policy []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if policy == nil {
		err := p.meta.DeleteAttribute(bucket, "", policykey)
		if err != nil {
			if errors.Is(err, meta.ErrNoSuchKey) {
				return nil
			}

			return fmt.Errorf("remove policy: %w", err)
		}

		return nil
	}

	err = p.meta.StoreAttribute(nil, bucket, "", policykey, policy)
	if err != nil {
		return fmt.Errorf("set policy: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketPolicy(ctx context.Context, bucket string) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	policy, err := p.meta.RetrieveAttribute(nil, bucket, "", policykey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetBucketErr(s3err.ErrNoSuchBucketPolicy, bucket)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if err != nil {
		return nil, fmt.Errorf("get bucket policy: %w", err)
	}

	return policy, nil
}

func (p *Posix) DeleteBucketPolicy(ctx context.Context, bucket string) error {
	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	return p.PutBucketPolicy(ctx, bucket, nil)
}

func (p *Posix) PutBucketCors(ctx context.Context, bucket string, cors []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if cors == nil {
		err = p.meta.DeleteAttribute(bucket, "", corskey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("remove cors: %w", err)
		}

		return nil
	}

	err = p.meta.StoreAttribute(nil, bucket, "", corskey, cors)
	if err != nil {
		return fmt.Errorf("set cors: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketCors(ctx context.Context, bucket string) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	cors, err := p.meta.RetrieveAttribute(nil, bucket, "", corskey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetBucketErr(s3err.ErrNoSuchCORSConfiguration, bucket)
	}
	if err != nil {
		return nil, err
	}

	return cors, nil
}

func (p *Posix) DeleteBucketCors(ctx context.Context, bucket string) error {
	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	return p.PutBucketCors(ctx, bucket, nil)
}

func (p *Posix) PutBucketWebsite(ctx context.Context, bucket string, website []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetAPIError(s3err.ErrInvalidBucketName)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if website == nil {
		err = p.meta.DeleteAttribute(bucket, "", websitekey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return fmt.Errorf("remove website: %w", err)
		}

		return nil
	}

	// The website configuration can be up to 128KB
	// compress the data to fit in 64KB xattr limits
	encoded, err := backend.MarshalWebsiteConfig(website, false)
	if err != nil {
		return err
	}

	err = p.meta.StoreAttribute(nil, bucket, "", websitekey, encoded)
	if err != nil {
		return fmt.Errorf("set website: %w", err)
	}

	return nil
}

func (p *Posix) GetBucketWebsite(ctx context.Context, bucket string) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetAPIError(s3err.ErrInvalidBucketName)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	website, err := p.meta.RetrieveAttribute(nil, bucket, "", websitekey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetBucketErr(s3err.ErrNoSuchWebsiteConfiguration, bucket)
	}
	if err != nil {
		return nil, err
	}

	decoded, err := backend.UnmarshalWebsiteConfig(website, false)
	if err != nil {
		return nil, err
	}

	return decoded, nil
}

func (p *Posix) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	if !p.isBucketValid(bucket) {
		return s3err.GetAPIError(s3err.ErrInvalidBucketName)
	}
	return p.PutBucketWebsite(ctx, bucket, nil)
}

// objectLockAttrs returns the legal hold and retention stored on the object
// at bucket/object, as GetObject and HeadObject report them. One that can't
// be read is left out.
func (p *Posix) objectLockAttrs(f *os.File, bucket, object string) (types.ObjectLockLegalHoldStatus, types.ObjectLockMode, *time.Time) {
	var legalHold types.ObjectLockLegalHoldStatus
	data, err := p.meta.RetrieveAttribute(f, bucket, object, objectLegalHoldKey)
	if err == nil && len(data) != 0 {
		legalHold = types.ObjectLockLegalHoldStatusOff
		if data[0] == 1 {
			legalHold = types.ObjectLockLegalHoldStatusOn
		}
	}

	var retention types.ObjectLockRetention
	data, err = p.meta.RetrieveAttribute(f, bucket, object, objectRetentionKey)
	if err != nil || json.Unmarshal(data, &retention) != nil {
		return legalHold, "", nil
	}

	return legalHold, types.ObjectLockMode(retention.Mode), retention.RetainUntilDate
}

// bucketDefaultRetention returns the retention, as stored on an object, that
// the bucket's default rule gives an object written now, or nil when the
// bucket has no default rule.
func (p *Posix) bucketDefaultRetention(bucket string) ([]byte, error) {
	cfg, err := p.meta.RetrieveAttribute(nil, bucket, "", bucketLockKey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get object lock config: %w", err)
	}

	var bucketLockConfig auth.BucketLockConfig
	if err := json.Unmarshal(cfg, &bucketLockConfig); err != nil {
		return nil, fmt.Errorf("parse bucket lock config: %w", err)
	}

	retention := bucketLockConfig.DefaultObjectRetention(time.Now())
	if retention == nil {
		return nil, nil
	}

	retParsed, err := json.Marshal(retention)
	if err != nil {
		return nil, fmt.Errorf("parse object lock retention: %w", err)
	}

	return retParsed, nil
}

func (p *Posix) isBucketObjectLockEnabled(bucket string) error {
	cfg, err := p.meta.RetrieveAttribute(nil, bucket, "", bucketLockKey)
	if errors.Is(err, fs.ErrNotExist) {
		return s3err.GetBucketErr(s3err.ErrNoSuchBucket, bucket)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)
	}
	if err != nil {
		return fmt.Errorf("get object lock config: %w", err)
	}

	var bucketLockConfig auth.BucketLockConfig
	if err := json.Unmarshal(cfg, &bucketLockConfig); err != nil {
		return fmt.Errorf("parse bucket lock config: %w", err)
	}

	if !bucketLockConfig.Enabled {
		return s3err.GetAPIError(s3err.ErrMissingObjectLockConfiguration)
	}

	return nil
}

func (p *Posix) PutObjectLockConfiguration(ctx context.Context, bucket string, config []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return err
	}

	if p.versioningEnabled() {
		// if versioning is enabled on gateway level and bucket versioning
		// status is not `Enabled`, object lock can't be enabled.
		// if object lock has been enabled on bucket creation
		// it means the versioning has been enabled alongside with object lock
		// and it can't be suspended ever again
		status, err := p.getBucketVersioningStatus(ctx, bucket)
		if err != nil {
			return err
		}

		if status != types.BucketVersioningStatusEnabled {
			// if versioning is enabled on gateway level
			return s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotAllowed)
		}
	}

	err = p.meta.StoreAttribute(nil, bucket, "", bucketLockKey, config)
	if err != nil {
		return fmt.Errorf("set object lock config: %w", err)
	}

	return nil
}

func (p *Posix) GetObjectLockConfiguration(ctx context.Context, bucket string) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	err = p.doesBucketExist(bucket)
	if err != nil {
		return nil, err
	}

	cfg, err := p.meta.RetrieveAttribute(nil, bucket, "", bucketLockKey)
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetBucketErr(s3err.ErrObjectLockConfigurationNotFound, bucket)
	}
	if err != nil {
		return nil, fmt.Errorf("get object lock config: %w", err)
	}

	return cfg, nil
}

func (p *Posix) PutObjectLegalHold(ctx context.Context, bucket, object, versionId string, status bool) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	object = p.encodeKey(object)
	err = p.doesBucketAndObjectExist(bucket, object, versionId)
	if err != nil {
		return err
	}
	err = p.isBucketObjectLockEnabled(bucket)
	if err != nil {
		return err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return err
	}

	var statusData []byte
	if status {
		statusData = []byte{1}
	} else {
		statusData = []byte{0}
	}

	if versionId != "" {
		if !p.versioningEnabled() {
			//TODO: Maybe we need to return our custom error here?
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
		}
		bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
		if err != nil {
			return err
		}
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return err
	}

	err = p.meta.StoreAttribute(nil, bucket, object, objectLegalHoldKey, statusData)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return s3err.GetNoSuchVersionErr(object, versionId)
		}
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return fmt.Errorf("set object lock config: %w", err)
	}

	return nil
}

func (p *Posix) GetObjectLegalHold(ctx context.Context, bucket, object, versionId string) (*bool, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	object = p.encodeKey(object)
	err = p.doesBucketAndObjectExist(bucket, object, versionId)
	if err != nil {
		return nil, err
	}
	err = p.isBucketObjectLockEnabled(bucket)
	if err != nil {
		return nil, err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return nil, err
	}

	if versionId != "" {
		if !p.versioningEnabled() {
			//TODO: Maybe we need to return our custom error here?
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
		}
		bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
		if err != nil {
			return nil, err
		}
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return nil, err
	}

	data, err := p.meta.RetrieveAttribute(nil, bucket, object, objectLegalHoldKey)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return nil, s3err.GetNoSuchVersionErr(object, versionId)
		}
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchObjectLockConfiguration)
	}
	if err != nil {
		return nil, fmt.Errorf("get object lock config: %w", err)
	}

	result := data[0] == 1

	return &result, nil
}

func (p *Posix) PutObjectRetention(ctx context.Context, bucket, object, versionId string, retention []byte) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	object = p.encodeKey(object)
	err = p.doesBucketAndObjectExist(bucket, object, versionId)
	if err != nil {
		return err
	}
	err = p.isBucketObjectLockEnabled(bucket)
	if err != nil {
		return err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return err
	}

	if versionId != "" {
		if !p.versioningEnabled() {
			//TODO: Maybe we need to return our custom error here?
			return s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
		}
		bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
		if err != nil {
			return err
		}
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return err
	}

	err = p.meta.StoreAttribute(nil, bucket, object, objectRetentionKey, retention)
	if err != nil {
		return fmt.Errorf("set object lock config: %w", err)
	}

	return nil
}

func (p *Posix) GetObjectRetention(ctx context.Context, bucket, object, versionId string) ([]byte, error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return nil, s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	object = p.encodeKey(object)
	err = p.doesBucketAndObjectExist(bucket, object, versionId)
	if err != nil {
		return nil, err
	}
	err = p.isBucketObjectLockEnabled(bucket)
	if err != nil {
		return nil, err
	}

	if err := p.validateVersionId(versionId); err != nil {
		return nil, err
	}

	if versionId != "" {
		if !p.versioningEnabled() {
			//TODO: Maybe we need to return our custom error here?
			return nil, s3err.GetInvalidArgumentErr(s3err.InvalidArgVersionId, versionId)
		}
		bucket, object, err = p.objVersionAttrPath(bucket, object, versionId)
		if err != nil {
			return nil, err
		}
	}

	err = p.ensureNotDeleteMarker(bucket, object, versionId)
	if err != nil {
		return nil, err
	}

	data, err := p.meta.RetrieveAttribute(nil, bucket, object, objectRetentionKey)
	if errors.Is(err, fs.ErrNotExist) || isErrNotDir(err) {
		if versionId != "" {
			return nil, s3err.GetNoSuchVersionErr(object, versionId)
		}
		return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if errors.Is(err, meta.ErrNoSuchKey) {
		return nil, s3err.GetAPIError(s3err.ErrNoSuchObjectLockConfiguration)
	}
	if err != nil {
		return nil, fmt.Errorf("get object lock config: %w", err)
	}

	return data, nil
}

func (p *Posix) ChangeBucketOwner(ctx context.Context, bucket, owner string) (err error) {
	defer backend.MapPermissionErr(&err)

	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return err
	}
	defer release()

	if !p.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}
	return auth.UpdateBucketACLOwner(ctx, p, bucket, owner)
}

// listBucketFileInfos returns the file info of every bucket directory under
// rootdir. With bucketlinks, a symlink to a directory counts as a bucket too.
func listBucketFileInfos(rootdir string, bucketlinks bool) ([]fs.FileInfo, error) {
	entries, err := os.ReadDir(rootdir)
	if err != nil {
		return nil, fmt.Errorf("readdir buckets: %w", err)
	}

	var fis []fs.FileInfo
	for _, entry := range entries {
		if entry.Name() == objLockDir {
			continue
		}

		fi, err := entry.Info()
		if err != nil {
			continue
		}

		if bucketlinks && entry.Type() == fs.ModeSymlink {
			fi, err = os.Stat(filepath.Join(rootdir, entry.Name()))
			if err != nil {
				// skip entries returning errors
				continue
			}
		}

		if !fi.IsDir() {
			// buckets must be a directory
			continue
		}

		fis = append(fis, fi)
	}

	return fis, nil
}

func (p *Posix) ListBucketsAndOwners(ctx context.Context) (buckets []s3response.Bucket, err error) {
	release, err := p.acquireActionSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	fis, err := listBucketFileInfos(p.rootPath(), p.bucketlinks)
	if err != nil {
		return buckets, fmt.Errorf("listBucketFileInfos: %w", err)
	}

	for _, fi := range fis {
		if p.isExcludedName(fi.Name()) {
			continue
		}

		aclJSON, err := p.meta.RetrieveAttribute(nil, fi.Name(), "", aclkey)
		if err != nil && !errors.Is(err, meta.ErrNoSuchKey) {
			return buckets, fmt.Errorf("get acl tag: %w", err)
		}

		acl, err := auth.ParseACL(aclJSON)
		if err != nil {
			return buckets, fmt.Errorf("parse acl tag: %w", err)
		}

		buckets = append(buckets, s3response.Bucket{
			Name:  fi.Name(),
			Owner: acl.Owner,
		})
	}

	sort.SliceStable(buckets, func(i, j int) bool {
		return buckets[i].Name < buckets[j].Name
	})

	return buckets, nil
}

// NormalizeObjectKey resolves object relative to bucket the same way the
// filesystem will (collapsing ".."/"." segments, catching a traversal
// attempt that escapes bucket), but the result names an S3 key, not a host
// path: on Windows filepath.Join/Rel would return it with "\" separators,
// which callers building a policy-resource ARN or match string must never
// see, so it's converted back to "/" before returning. The key is resolved
// as the path it's stored at, in which a "\" of the key is no separator.
func (p *Posix) NormalizeObjectKey(bucket, object string) string {
	fullPath := filepath.Join(bucket, p.encodeKey(object))
	key, err := filepath.Rel(filepath.Clean(bucket), fullPath)
	if err != nil {
		return p.decodeKey(filepath.ToSlash(fullPath))
	}
	if key == "." {
		return ""
	}

	return p.decodeKey(filepath.ToSlash(key))
}

func (p *Posix) storeChecksums(f *os.File, bucket, object string, chs s3response.Checksum) error {
	checksums, err := json.Marshal(chs)
	if err != nil {
		return fmt.Errorf("parse checksum: %w", err)
	}

	return p.meta.StoreAttribute(f, bucket, object, checksumsKey, checksums)
}

func (p *Posix) retrieveChecksums(f *os.File, bucket, object string) (checksums s3response.Checksum, err error) {
	checksumsAtr, err := p.meta.RetrieveAttribute(f, bucket, object, checksumsKey)
	if err != nil {
		return checksums, err
	}

	err = json.Unmarshal(checksumsAtr, &checksums)
	return checksums, err
}

// hashObjectFile returns the checksum in algorithm algo of the content of
// the open object file f, whose file info is fi. A directory object has no
// content, so its checksum is the one of empty data.
func hashObjectFile(f *os.File, fi fs.FileInfo, algo types.ChecksumAlgorithm) (string, error) {
	var rdr io.Reader = f
	if fi.IsDir() {
		rdr = strings.NewReader("")
	}
	hashReader, err := utils.NewHashReader(rdr, "", utils.HashType(strings.ToLower(string(algo))))
	if err != nil {
		return "", fmt.Errorf("initialize hash reader: %w", err)
	}
	_, err = io.Copy(io.Discard, hashReader)
	if err != nil {
		return "", fmt.Errorf("read obj file: %w", err)
	}
	return hashReader.Sum(), nil
}

// sameObjectData reports whether the object file, or directory, with the
// file info fi has the content of the one that had the file info read: it
// is the same inode, and a file has the same size and modification time.
func sameObjectData(read, fi fs.FileInfo) bool {
	if !os.SameFile(read, fi) {
		return false
	}
	return fi.IsDir() || (fi.Size() == read.Size() && fi.ModTime().Equal(read.ModTime()))
}

// etagStat is the value of etagStatKey for an object of the given size and
// modification time.
func etagStat(size int64, mtime time.Time) string {
	return fmt.Sprintf("%d:%d", size, mtime.UnixNano())
}

// etagStatReserved is stored as the etag-stat of an object before it is
// published, and replaced by the recorded one after. It is as long as the
// longest recorded value, so that the space for the record is taken while a
// failure can still fail the write before the object is replaced. It reads
// as nothing recorded, so that the object is not seen as stale between its
// publish and its record.
var etagStatReserved = strings.Repeat("-", len(etagStat(math.MaxInt64, time.Unix(0, math.MinInt64))))

// reserveEtagStat stores etagStatReserved as the etag-stat of the temporary
// file f, published later as bucket/object, when detectStaleEtag is set. It
// returns the file info of f, which recordEtagStat needs once f is
// published, or nil when detectStaleEtag is not set.
func (p *Posix) reserveEtagStat(f *tmpfile, bucket, object string) (fs.FileInfo, error) {
	if !p.detectStaleEtag {
		return nil, nil
	}
	fi, err := f.File().Stat()
	if err != nil {
		return nil, fmt.Errorf("stat tmpfile for etag-stat: %w", err)
	}
	err = p.meta.StoreAttribute(f.File(), bucket, object, etagStatKey, []byte(etagStatReserved))
	if err != nil {
		return nil, etagStatErr("reserve etag-stat", err)
	}
	return fi, nil
}

// recordEtagStat records the size and modification time of the object just
// published at path as its etagStatKey attribute, in place of the value
// reserveEtagStat stored, so that a change made to the object outside of the
// gateway can be told apart. tmpfi is the file info reserveEtagStat returned
// for its temporary file, nil when detectStaleEtag is not set. The values are
// taken from the published file once it is closed and in place, so they are
// the ones the filesystem keeps, at the resolution it has. When the file at
// path is no longer the one that was published, because it was removed or
// replaced meanwhile, or copied from another filesystem, nothing is
// recorded: a write that replaced it records its own. Any other failure is
// returned: the object is published by then, and keeps the reserved value.
func (p *Posix) recordEtagStat(tmpfi fs.FileInfo, path, bucket, object string) error {
	if tmpfi == nil {
		return nil
	}
	f, fi, err := openRegular(path)
	if IsEntryGone(err) || errors.Is(err, errNotRegular) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %v for etag-stat: %w", path, err)
	}
	defer f.Close()
	if !os.SameFile(tmpfi, fi) {
		return nil
	}
	err = p.meta.StoreAttribute(f, bucket, object, etagStatKey,
		[]byte(etagStat(fi.Size(), fi.ModTime())))
	if err != nil {
		return etagStatErr(fmt.Sprintf("store etag-stat of %v", path), err)
	}
	// the data sync before the publish covered only the reserved value
	if p.fsync {
		err = syncFile(f)
		if err != nil {
			return fmt.Errorf("fsync etag-stat of %v: %w", path, err)
		}
	}
	return nil
}

// etagStatErr returns err as is when it is an s3err.APIError, such as the
// InsufficientStorage of a metadata store out of space, so that the client
// gets it, and wraps it with msg otherwise.
func etagStatErr(msg string, err error) error {
	var apiErr s3err.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return fmt.Errorf("%s: %w", msg, err)
}

// openForEtag opens the object at path so that its etag, and whether it is
// stale, is decided from the inode that is served. fi is the file info of
// path, which may be a symlink. It returns the open file and its file info,
// which the caller uses in place of fi. It returns nil and fi when
// detectStaleEtag is not set, when path is not a regular file or a symlink
// to one, or when it can't be opened: whether its etag is stale is then
// decided by path, from fi.
func (p *Posix) openForEtag(path string, fi fs.FileInfo) (*os.File, fs.FileInfo) {
	if !p.detectStaleEtag || fi == nil || !(fi.Mode().IsRegular() || fi.Mode()&fs.ModeSymlink != 0) {
		return nil, fi
	}
	f, ffi, err := openRegular(path)
	if err != nil {
		return nil, fi
	}
	return f, ffi
}

// openRegular opens path for reading when it is a regular file, and returns
// it with its file info. The open doesn't block, so that a FIFO or a device
// put at path outside of the gateway, or in place of the file it was
// checked to be, is rejected instead of hanging the request.
func openRegular(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%v: %w", path, errNotRegular)
	}
	return f, fi, nil
}

// errNotRegular is the error of openRegular for a path that is not a regular
// file.
var errNotRegular = errors.New("not a regular file")

// objectEtag returns the etag served for the object bucket/object, its stored
// etag or defaultEtag when it has none. With detectStaleEtag, when f is the
// open object, or nil when it can't be opened, and fi its file info, an
// object whose size or modification time no longer match the ones recorded
// when the gateway wrote it was changed outside of the gateway: its etag is
// then made from its size and modification time and stale is true, and its
// stored checksums and multipart metadata don't apply to its content. err is
// the error of reading the stored etag.
func (p *Posix) objectEtag(f *os.File, bucket, object string, fi fs.FileInfo) (etag string, stale bool, err error) {
	b, err := p.meta.RetrieveAttribute(f, bucket, object, etagkey)
	etag = string(b)
	if err != nil || etag == "" {
		etag = p.defaultEtag
	}
	if err == nil && p.etagStale(f, bucket, object, fi) {
		return staleEtag(fi), true, nil
	}
	return etag, false, err
}

// etagStale reports whether the object open in f, with the file info fi taken
// from f, no longer has the size and modification time recorded with its
// etag. When f is nil, the record is read by path and compared with fi.
// Objects without a recorded size and modification time, such as those
// written before detectStaleEtag was set, and directories are never stale.
func (p *Posix) etagStale(f *os.File, bucket, object string, fi fs.FileInfo) bool {
	if !p.detectStaleEtag || fi == nil || !fi.Mode().IsRegular() {
		return false
	}
	// without an open file, as for one under a lease (an NFS write
	// delegation or an SMB oplock) that can't be opened without waiting
	// for it, the record is read by path
	b, err := p.meta.RetrieveAttribute(f, bucket, object, etagStatKey)
	return err == nil && string(b) != etagStatReserved &&
		string(b) != etagStat(fi.Size(), fi.ModTime())
}

// staleEntry reports whether the listing entry bucket/object, a file at path
// with the file info fi, was changed outside of the gateway, deciding it from
// the file the entry resolves to, as GetObject and HeadObject do. When it
// was, it returns the etag to list it with and that file's info, whose size
// and modification time the entry lists, and its stored checksums don't
// apply.
//
// The size and modification time recorded for the entry are first read by
// path and compared with fi, so that an unchanged file is not opened. A
// mismatch, or a symlink, is confirmed on the file opened, from its own
// attributes and fstat, so that no entry is reported stale from two
// different files. The exception is a file that can't be opened, such as
// one under a lease: it is decided by path, from fi. An entry reported fresh
// from two different files would need the new one to have the recorded size
// and modification time to the nanosecond.
func (p *Posix) staleEntry(path, bucket, object string, fi fs.FileInfo) (string, fs.FileInfo, bool) {
	if !p.detectStaleEtag {
		return "", fi, false
	}
	b, err := p.meta.RetrieveAttribute(nil, bucket, object, etagStatKey)
	if err != nil || string(b) == etagStatReserved {
		// nothing recorded: never stale
		return "", fi, false
	}
	if fi.Mode().IsRegular() && string(b) == etagStat(fi.Size(), fi.ModTime()) {
		return "", fi, false
	}
	f, ffi := p.openForEtag(path, fi)
	if f == nil {
		// the mismatch seen by path can't be confirmed: keep it
		if p.etagStale(nil, bucket, object, fi) {
			return staleEtag(fi), fi, true
		}
		return "", fi, false
	}
	defer f.Close()
	if !p.etagStale(f, bucket, object, ffi) {
		return "", fi, false
	}
	return staleEtag(ffi), ffi, true
}

// staleEtag is the etag of an object changed outside of the gateway, made
// from its modification time and size. The "s" before the size keeps clients
// from reading the part after the "-" as the part count of a multipart
// upload, while the "-" keeps them from taking it for the MD5 of the content.
func staleEtag(fi fs.FileInfo) string {
	return fmt.Sprintf("\"%x-s%x\"", fi.ModTime().UnixNano(), fi.Size())
}

func getString(str *string) string {
	if str == nil {
		return ""
	}
	return *str
}

// drainBody consumes and discards all remaining bytes from r.
// It is called after a server error is detected mid-stream so that
// the client can read the error response before the write-side of the
// connection is shut down.
func drainBody(r io.Reader) {
	if r == nil {
		return
	}
	_, _ = io.Copy(io.Discard, r)
}

func joinPathWithTrailer(paths ...string) string {
	joined := filepath.Join(paths...)
	if strings.HasSuffix(paths[len(paths)-1], "/") {
		joined += "/"
	}
	return joined
}
