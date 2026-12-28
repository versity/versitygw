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

//go:build linux && amd64

package scoutfs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/pkg/xattr"
	"github.com/versity/scoutfs-go"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/backend/posix"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type ScoutFS struct {
	*posix.Posix
	rootfd  *os.File
	rootdir string

	// glaciermode enables the following behavior:
	// GET object:  if file offline, return invalid object state
	// HEAD object: if file offline, set obj storage class to GLACIER
	//              if file offline and staging, x-amz-restore: ongoing-request="true"
	//              if file offline and not staging, x-amz-restore: ongoing-request="false"
	//              if file online, x-amz-restore: ongoing-request="false", expiry-date="Fri, 2 Dec 2050 00:00:00 GMT"
	//              note: this expiry-date is not used but provided for client glacier compatibility
	// ListObjects: if file offline, set obj storage class to GLACIER
	// RestoreObject: add batch stage request to file
	glaciermode bool

	// disableNoArchive is used to disable setting scoutam noarchive flag
	// on multipart parts. This is enabled by default to prevent archive
	// copies of temporary multipart parts.
	disableNoArchive bool

	// projectIDEnabled enables setting projectid of new buckets and objects
	// to the account project id when non-0
	projectIDEnabled bool
}

func New(rootdir string, opts ScoutfsOpts) (*ScoutFS, error) {
	metastore := meta.XattrMeta{}
	objectLockMode := opts.ObjectLockMode
	if objectLockMode == "" {
		objectLockMode = posix.ObjectLockModeNone
	}

	symlinks := opts.Symlinks
	if opts.AllowOutsideSymlinks {
		if symlinks != "" && symlinks != posix.SymlinkModeAll {
			return nil, fmt.Errorf("allow outside symlinks conflicts with symlink mode %q", symlinks)
		}
		symlinks = posix.SymlinkModeAll
	}

	posixOpts := posix.PosixOpts{
		ChownUID:            opts.ChownUID,
		ChownGID:            opts.ChownGID,
		BucketLinks:         opts.BucketLinks,
		Symlinks:            symlinks,
		VersioningDir:       opts.VersioningDir,
		ValidateBucketNames: opts.ValidateBucketNames,
		Concurrency:         opts.Concurrency,
		IOBufferSize:        opts.IOBufferSize,
		CopyObjectThreshold: opts.CopyObjectThreshold,
		DefaultEtag:         opts.DefaultEtag,
		DetectStaleEtag:     opts.DetectStaleEtag,
		DataIntegrityEtag:   opts.DataIntegrityEtag,
		EnableODirect:       opts.EnableODirect,
		ObjectLockMode:      objectLockMode,
	}
	if opts.newDirPermSet {
		posixOpts.SetNewDirPerm(opts.NewDirPerm)
	}
	if opts.newFilePermSet {
		posixOpts.SetNewFilePerm(opts.NewFilePerm)
	}

	// Resolve the root before posix.New, which by default changes the
	// working directory to it and would make a relative rootdir resolve to
	// rootdir/rootdir below.
	rootdirAbs, err := filepath.Abs(rootdir)
	if err != nil {
		return nil, fmt.Errorf("get absolute path of %v: %w", rootdir, err)
	}

	p, err := posix.New(rootdir, metastore, posixOpts)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(rootdirAbs)
	if err != nil {
		return nil, fmt.Errorf("open %v: %w", rootdir, err)
	}

	setProjectID := opts.SetProjectID
	if opts.SetProjectID {
		setProjectID = fGetFormatVersion(f).AtLeast(versionScoutFsV2)
		if !setProjectID {
			fmt.Println("WARNING:")
			fmt.Println("Disabling ProjectIDs for unsupported FS format version")
			fmt.Println("See documentation for format version upgrades")
		}
	}

	return &ScoutFS{
		Posix:            p,
		rootfd:           f,
		rootdir:          rootdir,
		glaciermode:      opts.GlacierMode,
		disableNoArchive: opts.DisableNoArchive,
		projectIDEnabled: setProjectID,
	}, nil
}

const (
	stageComplete   = "ongoing-request=\"false\", expiry-date=\"Fri, 2 Dec 2050 00:00:00 GMT\""
	stageInProgress = "ongoing-request=\"true\""
)

const (
	// ScoutFS special xattr types
	systemPrefix = "scoutfs.hide."
	flagskey     = systemPrefix + "sam_flags"
)

const (
	// ScoutAM Flags

	// Staging - file requested stage
	Staging uint64 = 1 << iota
	// StageFail - all copies failed to stage
	StageFail
	// NoArchive - no archive copies of file should be made
	NoArchive
	// ExtCacheRequested means file policy requests Ext Cache
	ExtCacheRequested
	// ExtCacheDone means this file ext cache copy has been
	// created already (and possibly pruned, so may not exist)
	ExtCacheDone
)

func (s *ScoutFS) Shutdown() {
	s.Posix.Shutdown()
	s.rootfd.Close()
}

func (*ScoutFS) String() string {
	return "ScoutFS Gateway"
}

func (s *ScoutFS) CreateBucket(ctx context.Context, input *s3.CreateBucketInput, acl []byte) error {
	err := s.Posix.CreateBucket(ctx, input, acl)
	if err != nil {
		return err
	}

	if s.projectIDEnabled {
		acct, ok := ctx.Value("account").(auth.Account)
		if !ok {
			acct = auth.Account{}
		}

		if !isValidProjectID(acct.ProjectID) {
			// early return to avoid the open if we dont have a valid
			// project id
			return nil
		}

		f, err := os.Open(s.BucketPath(*input.Bucket))
		if err != nil {
			debuglogger.InternalError(fmt.Errorf("create bucket %q set project id - open: %v",
				*input.Bucket, err))
			return nil
		}

		err = s.setProjectID(f, acct.ProjectID)
		f.Close()
		if err != nil {
			debuglogger.InternalError(fmt.Errorf("create bucket %q set project id: %v",
				*input.Bucket, err))
		}
	}

	return nil
}

func (s *ScoutFS) HeadObject(ctx context.Context, input *s3.HeadObjectInput) (*s3.HeadObjectOutput, error) {
	res, headErr := s.Posix.HeadObject(ctx, input)
	notModified := res != nil && errors.Is(headErr, s3err.GetAPIError(s3err.ErrNotModified))
	if headErr != nil && !notModified {
		// pass on the delete marker output that comes with the error
		return res, headErr
	}

	// a 304's output gets the glacier storage class too, as the 200 does
	if s.glaciermode {
		objPath := s.ObjectPath(*input.Bucket, *input.Key)

		stclass := types.StorageClassStandard
		requestOngoing := stageComplete

		// Check if there are any offline exents associated with this file.
		// If so, we will set storage class to glacier.
		st, err := scoutfs.StatMore(objPath)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
		}
		if err != nil {
			return nil, fmt.Errorf("stat more: %w", err)
		}
		if st.Offline_blocks != 0 {
			stclass = types.StorageClassGlacier
			requestOngoing = ""

			ok, err := isStaging(objPath)
			if errors.Is(err, fs.ErrNotExist) {
				return nil, s3err.GetAPIError(s3err.ErrNoSuchKey)
			}
			if err != nil {
				return nil, fmt.Errorf("check stage status: %w", err)
			}
			if ok {
				requestOngoing = stageInProgress
			}
		}

		res.Restore = &requestOngoing
		res.StorageClass = stclass
	}

	// nil, or NotModified with the output a 304 carries
	return res, headErr
}

func (s *ScoutFS) PutObject(ctx context.Context, po s3response.PutObjectInput) (s3response.PutObjectOutput, error) {
	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	return s.Posix.PutObjectWithPostFunc(ctx, po, func(f *os.File) error {
		err := s.setProjectID(f, acct.ProjectID)
		if err != nil {
			debuglogger.InternalError(fmt.Errorf("put object %v/%v set project id: %v",
				filepath.Join(*po.Bucket, *po.Key), acct.ProjectID, err))
		}

		return nil
	})
}

func (s *ScoutFS) UploadPart(ctx context.Context, input *s3.UploadPartInput) (*s3.UploadPartOutput, error) {
	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	return s.Posix.UploadPartWithPostFunc(ctx, input,
		func(f *os.File) error {
			if !s.disableNoArchive {
				err := setNoArchive(f)
				if err != nil {
					return fmt.Errorf("set noarchive: %w", err)
				}
			}

			err := s.setProjectID(f, acct.ProjectID)
			if err != nil {
				return fmt.Errorf("set project id %v: %w", acct.ProjectID, err)
			}

			return nil
		})
}

const scoutfsBlockSize = 4096

// CompleteMultipartUpload scoutfs complete upload uses scoutfs move blocks
// ioctl to not have to read and copy the part data to the final object. This
// saves a read and write cycle for all mutlipart uploads.
func (s *ScoutFS) CompleteMultipartUpload(ctx context.Context, input *s3.CompleteMultipartUploadInput) (s3response.CompleteMultipartUploadResult, string, error) {
	acct, ok := ctx.Value("account").(auth.Account)
	if !ok {
		acct = auth.Account{}
	}

	totalParts := len(input.MultipartUpload.Parts)
	callCount := 0

	return s.Posix.CompleteMultipartUploadWithCopy(ctx, input,
		func(from *os.File, to *os.File) (bool, error) {
			callCount++
			isLast := callCount == totalParts

			// May fail if the files are not 4K aligned; check for alignment.
			// The last part is allowed to have a size that is not a multiple of 4K.
			ffi, err := from.Stat()
			if err != nil {
				return true, fmt.Errorf("complete-mpu stat from: %w", err)
			}
			tfi, err := to.Stat()
			if err != nil {
				return true, fmt.Errorf("complete-mpu stat to: %w", err)
			}
			if !isLast && (ffi.Size()%scoutfsBlockSize != 0 || tfi.Size()%scoutfsBlockSize != 0) {
				return true, os.ErrInvalid
			}

			err = s.setProjectID(to, acct.ProjectID)
			if err != nil {
				debuglogger.InternalError(fmt.Errorf("complete-mpu %q/%q set project id %v: %v",
					*input.Bucket, *input.Key, acct.ProjectID, err))
			}

			err = scoutfs.MoveData(from, to)
			if err != nil {
				return true, fmt.Errorf("complete-mpu movedata: %w", err)
			}

			// once scoutfs.MoveData is successful, we are no longer
			// idempotent since we have moved the extents from the
			// source file
			return false, nil
		})
}

func (s *ScoutFS) isBucketValid(bucket string) bool {
	return s.Posix.IsBucketValid(bucket)
}

func (s *ScoutFS) GetObject(ctx context.Context, input *s3.GetObjectInput) (*s3.GetObjectOutput, error) {
	if !s.glaciermode {
		return s.Posix.GetObject(ctx, input)
	}

	// An object with offline extents is archived and can't be read until
	// it is restored. S3 checks this last, after the preconditions, the
	// range and the part number, so a matching If-None-Match still gets
	// 304 Not Modified. The opened file is the requested version.
	return s.Posix.GetObjectWithPreReadFunc(ctx, input, rejectOffline)
}

// GetPart reads a part as posix does, with two differences. In glacier mode
// an object with offline extents can't be read until it's restored, so
// neither can the parts of the upload it was completed from. And completing
// an upload moves the data of its parts to the object instead of copying it,
// after the upload is claimed by renaming its directory: a part is only read
// from an upload that isn't claimed, and the read fails if the upload is
// claimed before it ends.
func (s *ScoutFS) GetPart(ctx context.Context, input *s3.GetPartInput) (*s3.GetPartOutput, error) {
	var preRead func(f *os.File) error
	if s.glaciermode {
		preRead = rejectOffline
	}

	res, err := s.Posix.GetPartWithPreReadFunc(ctx, input, preRead)
	if err != nil || res.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
		return res, err
	}

	uploadDir := filepath.Join(s.BucketPath(*input.Bucket), posix.MetaTmpMultipartDir,
		fmt.Sprintf("%x", sha256.Sum256([]byte(*input.Key))), *input.UploadId)
	unclaimed := func() error {
		_, err := os.Stat(uploadDir)
		return err
	}

	if unclaimed() != nil {
		res.Body.Close()
		return nil, s3err.GetAPIError(s3err.ErrSlowDown)
	}
	res.Body = &uploadPartReader{
		rc:        res.Body,
		remaining: *res.ContentLength,
		check: func() error {
			if err := unclaimed(); err != nil {
				return fmt.Errorf("upload completed while its part was read: %w", err)
			}
			return nil
		},
	}

	return res, nil
}

// CopyObject in glacier mode rejects a source object with offline extents,
// as GetObject does, since reading it would wait for it to be staged.
func (s *ScoutFS) CopyObject(ctx context.Context, input s3response.CopyObjectInput) (s3response.CopyObjectOutput, error) {
	if !s.glaciermode {
		return s.Posix.CopyObject(ctx, input)
	}
	return s.Posix.CopyObjectWithPreReadFunc(ctx, input, rejectOffline)
}

// rejectOffline returns InvalidObjectState for an object file with offline
// extents: it is archived and can't be read until it is restored.
func rejectOffline(f *os.File) error {
	st, err := scoutfs.FStatMore(f)
	if err != nil {
		return fmt.Errorf("stat more: %w", err)
	}
	if st.Offline_blocks != 0 {
		return s3err.GetAPIError(s3err.ErrInvalidObjectState)
	}
	return nil
}

func (s *ScoutFS) ListObjects(ctx context.Context, input *s3.ListObjectsInput) (s3response.ListObjectsResult, error) {
	if s.glaciermode {
		return s.Posix.ListObjectsParametrized(ctx, input, s.glacierFileToObj)
	} else {
		return s.Posix.ListObjects(ctx, input)
	}
}

func (s *ScoutFS) ListObjectsV2(ctx context.Context, input *s3.ListObjectsV2Input) (s3response.ListObjectsV2Result, error) {
	if s.glaciermode {
		return s.Posix.ListObjectsV2Parametrized(ctx, input, s.glacierFileToObj)
	} else {
		return s.Posix.ListObjectsV2(ctx, input)
	}
}

// FileToObj function for ListObject calls that adds a Glacier storage class if the file is offline
func (s *ScoutFS) glacierFileToObj(bucket string, fetchOwner bool) backend.GetObjFunc {
	posixFileToObj := s.Posix.FileToObj(bucket, fetchOwner)

	return func(path string, d fs.DirEntry) (s3response.Object, error) {
		res, err := posixFileToObj(path, d)
		if err != nil || d.IsDir() {
			return res, err
		}
		objPath := s.ObjectPath(bucket, path)
		// Check if there are any offline exents associated with this file.
		// If so, we will return the Glacier storage class
		st, err := scoutfs.StatMore(objPath)
		if posix.IsEntryGone(err) {
			return s3response.Object{}, backend.ErrSkipObj
		}
		if err != nil {
			return s3response.Object{}, fmt.Errorf("stat more: %w", err)
		}
		if st.Offline_blocks != 0 {
			res.StorageClass = types.ObjectStorageClassGlacier
		}
		return res, nil
	}
}

// RestoreObject will set stage request on file if offline and do nothing if
// file is online
func (s *ScoutFS) RestoreObject(_ context.Context, input *s3.RestoreObjectInput) (err error) {
	defer backend.MapPermissionErr(&err)

	bucket := *input.Bucket
	object := *input.Key

	if !s.isBucketValid(bucket) {
		return s3err.GetBucketErr(s3err.ErrInvalidBucketName, bucket)
	}

	err = s.DoesBucketExist(bucket)
	if err != nil {
		return err
	}

	err = s.ValidateObjectKey(bucket, object)
	if err != nil {
		return err
	}

	err = setStaging(s.ObjectPath(bucket, object))
	if errors.Is(err, fs.ErrNotExist) {
		return s3err.GetAPIError(s3err.ErrNoSuchKey)
	}
	if err != nil {
		return fmt.Errorf("stage object: %w", err)
	}

	return nil
}

func isStaging(objname string) (bool, error) {
	b, err := xattr.Get(objname, flagskey)
	if err != nil && !isNoAttr(err) {
		return false, err
	}

	var flags uint64
	if !isNoAttr(err) {
		err = json.Unmarshal(b, &flags)
		if err != nil {
			return false, err
		}
	}

	return flags&Staging == Staging, nil
}

func setFlag(objname string, flag uint64) error {
	f, err := os.Open(objname)
	if err != nil {
		return err
	}
	defer f.Close()

	return fsetFlag(f, flag)
}

func fsetFlag(f *os.File, flag uint64) error {
	b, err := xattr.FGet(f, flagskey)
	if err != nil && !isNoAttr(err) {
		return err
	}

	var oldflags uint64
	if !isNoAttr(err) {
		err = json.Unmarshal(b, &oldflags)
		if err != nil {
			return err
		}
	}

	newflags := oldflags | flag

	if newflags == oldflags {
		// no flags change, just return
		return nil
	}

	b, err = json.Marshal(&newflags)
	if err != nil {
		return err
	}

	return xattr.FSet(f, flagskey, b)
}

func setStaging(objname string) error {
	return setFlag(objname, Staging)
}

func setNoArchive(f *os.File) error {
	return fsetFlag(f, NoArchive)
}

func isNoAttr(err error) bool {
	xerr, ok := err.(*xattr.Error)
	if ok && xerr.Err == xattr.ENOATTR {
		return true
	}
	return false
}

func (s *ScoutFS) setProjectID(f *os.File, proj int) error {
	if s.projectIDEnabled && isValidProjectID(proj) {
		err := scoutfs.SetProjectID(f, uint64(proj))
		if err != nil {
			return fmt.Errorf("set project id: %w", err)
		}
	}
	return nil
}

func isValidProjectID(proj int) bool {
	return proj > 0
}

const (
	sysscoutfs    = "/sys/fs/scoutfs/"
	formatversion = "format_version"
)

// GetFormatVersion returns ScoutFS version reported by sysfs
func fGetFormatVersion(f *os.File) scoutFsVersion {
	fsid, err := scoutfs.GetIDs(f)
	if err != nil {
		return versionScoutFsNotScoutFS
	}

	path := filepath.Join(sysscoutfs, fsid.ShortID, formatversion)
	buf, err := os.ReadFile(path)
	if err != nil {
		return versionScoutFsUnknown
	}

	str := strings.TrimSpace(string(buf))
	vers, err := strconv.Atoi(str)
	if err != nil {
		return versionScoutFsUnknown
	}

	return scoutFsVersion(vers)
}

const (
	// versionScoutFsUnknown is unknown version
	versionScoutFsUnknown scoutFsVersion = iota
	// versionScoutFsV1 is version 1
	versionScoutFsV1
	// versionScoutFsV2 is version 2
	versionScoutFsV2
	// versionScoutFsMin is minimum scoutfs version
	versionScoutFsMin = versionScoutFsV1
	// versionScoutFsMax is maximum scoutfs version
	versionScoutFsMax = versionScoutFsV2
	// versionScoutFsNotScoutFS means the target FS is not scoutfs
	versionScoutFsNotScoutFS = versionScoutFsMax + 1
)

// scoutFsVersion version
type scoutFsVersion int

// AtLeast returns true if version is valid and at least b
func (a scoutFsVersion) AtLeast(b scoutFsVersion) bool {
	return a.IsValid() && a >= b
}

func (a scoutFsVersion) IsValid() bool {
	return a >= versionScoutFsMin && a <= versionScoutFsMax
}
