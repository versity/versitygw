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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"

	"github.com/google/uuid"
)

// An operation that changes an object writes a record first, and removes it when
// it is done. After a restart, the records tell what did not finish. Nothing is
// restored.

// What an operation does.
const (
	recKindPut           = "put"
	recKindCopy          = "copy"
	recKindMPUPublish    = "mpu-publish"
	recKindDelete        = "delete"
	recKindUploadSession = "upload-session"
)

// opRecord is the JSON body of an op-<uuid> file. It is not changed after
// it was written.
type opRecord struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Bucket    string   `json:"bucket"`
	Key       string   `json:"key"`
	Staging   string   `json:"staging,omitempty"`
	Retire    string   `json:"retire,omitempty"`
	UploadID  string   `json:"upload_id,omitempty"`
	Artifacts []string `json:"artifacts,omitempty"`
}

// recordPath names the record of one operation. The length of the file
// name does not depend on the key.
func recordPath(bucket, id string) string {
	return objectPath(bucket, tmpDirName+"/op-"+id)
}

// retireName is a new name for a file that is moved aside: a hash that is
// the same for all files of a key, and a UUID that keeps them apart.
func retireName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "retire-" + hex.EncodeToString(sum[:8]) + "-" + uuid.NewString()
}

// retirePath places a retire name under the bucket's temporary root.
func retirePathFor(bucket, key string) string {
	return objectPath(bucket, tmpDirName+"/"+retireName(key))
}

// writeRecord stores one complete record. An operation must not go on
// without it.
func (d *Daos) writeRecord(r opRecord) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if err := d.mkdirParents(recordPath(r.Bucket, r.ID)); err != nil {
		return err
	}
	obj, err := d.fs.Open(recordPath(r.Bucket, r.ID), openWrite|openCreate|openExcl)
	if err != nil {
		return mapFS(err)
	}
	defer d.fs.Release(obj)
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := writeFull(d.fs, obj, raw, 0); err != nil {
		return mapFS(err)
	}
	return nil
}

// removeRecord removes a record. The restart scan finds one that stays
// after a failure or an interruption.
func (d *Daos) removeRecord(bucket, id string) {
	_ = d.fs.Remove(recordPath(bucket, id), false)
}

// recordForUpload is the record of an upload while it is open.
func recordForUpload(bucket, key, uploadID string) opRecord {
	return opRecord{
		ID:       uploadID,
		Kind:     recKindUploadSession,
		Bucket:   bucket,
		Key:      key,
		UploadID: uploadID,
	}
}

// amendRecord writes a record that replaces another one, and names it.
func (d *Daos) amendRecord(old opRecord, next opRecord) error {
	if next.ID == "" || next.ID == old.ID {
		next.ID = uuid.NewString()
	}
	next.Artifacts = append([]string{recordPath(old.Bucket, old.ID)}, next.Artifacts...)
	return d.writeRecord(next)
}

// claimUploadName is the name of an upload directory while it is completed.
func claimUploadName(uploadID, etag string) string {
	return uploadID + "." + trimETagQuotes(etag) + inProgressSuffix
}

func trimETagQuotes(etag string) string {
	if len(etag) >= 2 && etag[0] == '"' && etag[len(etag)-1] == '"' {
		return etag[1 : len(etag)-1]
	}
	return etag
}

// stagingName returns a new name for a staged file.
func stagingName(bucket string) string {
	return objectPath(bucket, tmpDirName+"/put-"+uuid.NewString())
}

// partTmpName returns a new name for a part that is not complete.
func partTmpName(uploadDir string) string {
	return path.Join(uploadDir, ".part-"+uuid.NewString())
}
