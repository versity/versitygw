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
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestUploadPartReader(t *testing.T) {
	errMoved := errors.New("moved")

	t.Run("checks once after the last byte", func(t *testing.T) {
		data := strings.Repeat("a", 100)
		checks := 0
		r := &uploadPartReader{
			rc:        io.NopCloser(strings.NewReader(data)),
			remaining: int64(len(data)),
			check: func() error {
				checks++
				return nil
			},
		}

		buf := make([]byte, 30)
		var got bytes.Buffer
		for {
			n, err := r.Read(buf)
			got.Write(buf[:n])
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if got.Len() < len(data) && checks != 0 {
				t.Fatalf("checked after %v of %v bytes", got.Len(), len(data))
			}
		}

		if got.String() != data {
			t.Fatalf("read %v bytes, expected %v", got.Len(), len(data))
		}
		if checks != 1 {
			t.Fatalf("expected 1 check, got %v", checks)
		}
	})

	t.Run("holds back the last bytes of a failed check", func(t *testing.T) {
		data := strings.Repeat("a", 100)
		r := &uploadPartReader{
			rc:        io.NopCloser(strings.NewReader(data)),
			remaining: int64(len(data)),
			check:     func() error { return errMoved },
		}

		got, err := io.ReadAll(r)
		if !errors.Is(err, errMoved) {
			t.Fatalf("expected the check error, got %v", err)
		}
		if len(got) >= len(data) {
			t.Fatalf("the whole part was read despite the failed check")
		}
	})

	// a part shortened while it's read doesn't end like a whole one
	t.Run("part ending early fails the read", func(t *testing.T) {
		for _, test := range []struct {
			name  string
			check error
			want  error
		}{
			{"check passes", nil, io.ErrUnexpectedEOF},
			{"check fails", errMoved, errMoved},
		} {
			t.Run(test.name, func(t *testing.T) {
				r := &uploadPartReader{
					rc:        io.NopCloser(strings.NewReader(strings.Repeat("a", 60))),
					remaining: 100,
					check:     func() error { return test.check },
				}

				_, err := io.ReadAll(r)
				if !errors.Is(err, test.want) {
					t.Fatalf("expected %v, got %v", test.want, err)
				}
			})
		}
	})

	t.Run("checks an empty part", func(t *testing.T) {
		r := &uploadPartReader{
			rc:    io.NopCloser(strings.NewReader("")),
			check: func() error { return errMoved },
		}

		_, err := io.ReadAll(r)
		if !errors.Is(err, errMoved) {
			t.Fatalf("expected the check error, got %v", err)
		}
	})
}
