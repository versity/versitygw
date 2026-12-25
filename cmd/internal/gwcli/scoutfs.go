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

package gwcli

import (
	"fmt"
	"io/fs"
	"math"

	"github.com/urfave/cli/v2"
	"github.com/versity/versitygw/backend/posix"
	"github.com/versity/versitygw/backend/scoutfs"
)

var (
	glacier          bool
	disableNoArchive bool
	setProjectID     bool
	scoutfsLockMode  string
)

// ScoutfsCommand returns the "scoutfs" subcommand, common to all versitygw
// binaries.
func ScoutfsCommand() *cli.Command {
	return &cli.Command{
		Name:  "scoutfs",
		Usage: "scoutfs filesystem storage backend",
		Description: `Support for ScoutFS.
The top level directory for the gateway must be provided. All sub directories
of the top level directory are treated as buckets, and all files/directories
below the "bucket directory" are treated as the objects. The object name is
split on "/" separator to translate to posix storage.
For example:
top level: /mnt/fs/gwroot
bucket: mybucket
object: a/b/c/myobject
will be translated into the file /mnt/fs/gwroot/mybucket/a/b/c/myobject

ScoutFS contains optimizations for multipart uploads using extent
move interfaces as well as support for tiered filesystems.`,
		Action: runScoutfs,
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:        "glacier",
				Usage:       "enable glacier emulation mode",
				Aliases:     []string{"g"},
				EnvVars:     []string{"VGW_SCOUTFS_GLACIER"},
				Destination: &glacier,
			},
			&cli.BoolFlag{
				Name:        "chuid",
				Usage:       "chown newly created files and directories to client account UID",
				EnvVars:     []string{"VGW_CHOWN_UID"},
				Destination: &chownuid,
			},
			&cli.BoolFlag{
				Name:        "chgid",
				Usage:       "chown newly created files and directories to client account GID",
				EnvVars:     []string{"VGW_CHOWN_GID"},
				Destination: &chowngid,
			},
			&cli.BoolFlag{
				Name:        "projectid",
				Usage:       "set project id on newly created buckets, files, and directories to client account ProjectID",
				EnvVars:     []string{"VGW_SET_PROJECT_ID"},
				Destination: &setProjectID,
			},
			&cli.BoolFlag{
				Name:        "bucketlinks",
				Usage:       "allow symlinked directories at bucket level to be treated as buckets",
				EnvVars:     []string{"VGW_BUCKET_LINKS"},
				Destination: &bucketlinks,
			},
			&cli.BoolFlag{
				Name:        "allow-outside-symlinks",
				Usage:       "follow symlinks in a bucket that lead outside of the bucket directory, instead of rejecting the object keys through them (anyone who can create a symlink in a bucket can then reach any file the gateway can)",
				EnvVars:     []string{"VGW_ALLOW_OUTSIDE_SYMLINKS"},
				Destination: &allowOutsideSymlinks,
			},
			&cli.StringFlag{
				Name:        "versioning-dir",
				Usage:       "the directory path to enable bucket versioning",
				EnvVars:     []string{"VGW_VERSIONING_DIR"},
				Destination: &versioningDir,
			},
			&cli.UintFlag{
				Name:        "dir-perms",
				Usage:       "default directory permissions for new directories",
				EnvVars:     []string{"VGW_DIR_PERMS"},
				Destination: &dirPerms,
				DefaultText: "0755",
				Value:       0755,
			},
			&cli.UintFlag{
				Name:        "file-perms",
				Usage:       "default file permissions for new objects",
				EnvVars:     []string{"VGW_FILE_PERMS"},
				Destination: &filePerms,
				DefaultText: "0644",
				Value:       0644,
			},
			&cli.BoolFlag{
				Name:        "disable-noarchive",
				Usage:       "disable setting noarchive for multipart part uploads",
				EnvVars:     []string{"VGW_DISABLE_NOARCHIVE"},
				Destination: &disableNoArchive,
			},
			&cli.StringFlag{
				Name:        "object-lock-mode",
				Usage:       "lock mode for conditional object publishes: local or none",
				EnvVars:     []string{"VGW_OBJECT_LOCK_MODE"},
				Value:       "none",
				DefaultText: "none",
				Destination: &scoutfsLockMode,
			},
			&cli.IntFlag{
				Name:        "concurrency",
				Usage:       "maximum concurrent actions allowed",
				EnvVars:     []string{"VGW_POSIX_CONCURRENCY"},
				Value:       5000,
				Destination: &actionsConcurrency,
			},
			&cli.IntFlag{
				Name:        "io-buffer-size",
				Usage:       "buffer size in bytes used by POSIX put/get/part read and write paths (<=0 uses backend default 1MiB)",
				EnvVars:     []string{"VGW_POSIX_IO_BUFFER_SIZE"},
				Value:       1024 * 1024,
				Destination: &ioBufferSize,
			},
			&cli.StringFlag{
				Name:        "default-etag",
				Usage:       "default ETag value returned for objects that do not have a stored etag attribute (e.g. files placed on the filesystem outside of versitygw)",
				EnvVars:     []string{"VGW_DEFAULT_ETAG"},
				Destination: &defaultEtag,
			},
			&cli.BoolFlag{
				Name:        "detect-stale-etag",
				Usage:       "record the size and modification time of objects with their ETag, and do not return the stored ETag, checksums and part sizes of objects changed outside of versitygw (e.g. over NFS or SMB)",
				EnvVars:     []string{"VGW_DETECT_STALE_ETAG"},
				Destination: &detectStaleEtag,
			},
			&cli.BoolFlag{
				Name:        "data-integrity-etag",
				Usage:       "use data-integrity checksum-derived ETags instead of MD5-based ETags (PUT object ETag, multipart part ETags, and completed multipart object ETag)",
				EnvVars:     []string{"VGW_DATA_INTEGRITY_ETAG"},
				Destination: &dataIntegrityEtag,
			},
			&cli.StringFlag{
				Name:        "sse-keys",
				Usage:       "enable S3 server side encryption of object data with the keys in this file: one key per line, 32 random bytes in base64 ('openssl rand -base64 32'), '#' starts a comment line. The first key encrypts and every key decrypts, so a key is replaced by putting the new one first and reloading with SIGHUP or restarting, but the old one has to stay in the file for as long as there are objects encrypted with it. Keep the file outside of the gateway directories, and keep a copy: the encrypted objects cannot be read without it. Object names, metadata and tags are not encrypted. This also enables SSE-C, where each request brings its own key, for requests over HTTPS",
				EnvVars:     []string{"VGW_SSE_KEYS"},
				Destination: &sseKeyFile,
			},
			&cli.StringFlag{
				Name:        "sse-kms-keys",
				Usage:       "file of keys for SSE-KMS (aws:kms and aws:kms:dsse), in addition to --sse-keys: one key per line, a key ID of your choice, a space, and 32 random bytes in base64. Requests and bucket encryption configurations name a key by its ID. A key is replaced as one of --sse-keys is, by putting a line with the same ID and the new key in front of the old one. Without a key ID, SSE-KMS uses the first key of --sse-keys, which is reported as alias/aws/s3 (requires --sse-keys)",
				EnvVars:     []string{"VGW_SSE_KMS_KEYS"},
				Destination: &sseKMSKeyFile,
			},
			&cli.BoolFlag{
				Name:        "enable-odirect",
				Usage:       "enable best-effort O_DIRECT for object data reads/writes",
				EnvVars:     []string{"VGW_ENABLE_O_DIRECT"},
				Destination: &enableODirect,
			},
		},
	}
}

func runScoutfs(ctx *cli.Context) error {
	if ctx.NArg() == 0 {
		return fmt.Errorf("no directory provided for operation")
	}

	if dirPerms > math.MaxUint32 {
		return fmt.Errorf("invalid directory permissions: %d", dirPerms)
	}

	if filePerms > maxFilePerms {
		return fmt.Errorf("invalid file permissions: %o, must be within 0000-0777", filePerms)
	}

	if actionsConcurrency <= 0 {
		return fmt.Errorf("concurrency must be positive, got %d", actionsConcurrency)
	}

	if scoutfsLockMode != string(posix.ObjectLockModeLocal) && scoutfsLockMode != string(posix.ObjectLockModeNone) {
		return fmt.Errorf("invalid scoutfs object lock mode %q (want local or none)", scoutfsLockMode)
	}

	var opts scoutfs.ScoutfsOpts
	opts.GlacierMode = glacier
	opts.ChownUID = chownuid
	opts.ChownGID = chowngid
	opts.BucketLinks = bucketlinks
	opts.AllowOutsideSymlinks = allowOutsideSymlinks
	opts.DisableNoArchive = disableNoArchive
	opts.VersioningDir = versioningDir
	opts.ValidateBucketNames = DisableStrictBucketNames
	opts.SetProjectID = setProjectID
	opts.Concurrency = actionsConcurrency
	opts.IOBufferSize = ioBufferSize
	opts.CopyObjectThreshold = CopyObjectThreshold
	opts.ObjectLockMode = posix.ObjectLockMode(scoutfsLockMode)
	opts.DefaultEtag = defaultEtag
	opts.DetectStaleEtag = detectStaleEtag
	opts.DataIntegrityEtag = dataIntegrityEtag
	opts.SSEKeyFile = sseKeyFile
	opts.SSEKMSKeyFile = sseKMSKeyFile
	opts.EnableODirect = enableODirect
	opts.SetNewDirPerm(fs.FileMode(dirPerms))
	opts.SetNewFilePerm(fs.FileMode(filePerms))

	be, err := scoutfs.New(ctx.Args().Get(0), opts)
	if err != nil {
		return fmt.Errorf("init scoutfs: %v", err)
	}

	return RunGateway(ctx.Context, be)
}
