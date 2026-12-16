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

package scoutfs

import (
	"errors"
	"fmt"
	"io"
)

// uploadPartReader reads an upload part whose data CompleteMultipartUpload
// may move to the object while it's being read. check runs once the last
// byte is read, and before it is handed out: when it fails, the read fails
// instead of ending with data that may have been moved away. A part that
// ends before its length is read fails too, as moving its data away can
// shorten it: with the error of the check when that fails, and with
// io.ErrUnexpectedEOF otherwise.
type uploadPartReader struct {
	rc        io.ReadCloser
	remaining int64
	check     func() error
	checked   bool
}

func (r *uploadPartReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	r.remaining -= int64(n)
	if r.remaining > 0 && errors.Is(err, io.EOF) {
		if cerr := r.check(); cerr != nil {
			return 0, cerr
		}
		return 0, fmt.Errorf("part ended %v bytes short: %w", r.remaining, io.ErrUnexpectedEOF)
	}
	if r.remaining <= 0 && !r.checked {
		r.checked = true
		if cerr := r.check(); cerr != nil {
			return 0, cerr
		}
	}

	return n, err
}

func (r *uploadPartReader) Close() error {
	return r.rc.Close()
}
