// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an "AS
// IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied.  See the License for the specific language
// governing permissions and limitations under the License.

//go:build linux && cgo && daos

package daos

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Close waits for a call that is under way.
func TestCloseWaitsForCalls(t *testing.T) {
	f := &dfsFS{gate: callGate{slots: newCallSlots(1)}}
	var releaseRan atomic.Bool
	var inRead atomic.Bool

	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.gate.RLock()
		inRead.Store(true)
		time.Sleep(150 * time.Millisecond)
		f.gate.RUnlock()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for !inRead.Load() {
		if time.Now().After(deadline) {
			t.Fatal("reader never started")
		}
		time.Sleep(time.Millisecond)
	}

	closed := make(chan struct{})
	go func() {
		f.Close()
		releaseRan.Store(true)
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("write lock acquired while reader still held the read lock")
	case <-time.After(50 * time.Millisecond):
	}
	if releaseRan.Load() {
		t.Fatal("release ran before the reader returned")
	}
	wg.Wait()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("write lock never acquired after readers drained")
	}
}

// Transfer buffers are used again, up to the number of calls at once.
func TestTransferMemory(t *testing.T) {
	f := &dfsFS{mem: make(chan []byte, 1)}
	take := func(n int) []byte {
		t.Helper()
		mem := f.takeMem(n)
		if len(mem) < n {
			t.Fatalf("%d bytes for %d", len(mem), n)
		}
		mem[n-1] = 1
		return mem
	}
	small := take(1)
	f.putMem(small)
	if again := take(minTransferBuf); &again[0] != &small[0] {
		t.Error("a buffer that is large enough was not used again")
	}
	f.putMem(small)
	large := take(minTransferBuf + 1)
	if len(f.mem) != 0 {
		t.Error("the buffer that was too small is still there")
	}
	f.putMem(large)
	f.putMem(take(maxTransferBuf + 1)) // larger than what is worth keeping
	if len(f.mem) != 0 {
		t.Errorf("%d buffers kept", len(f.mem))
	}
	one, two := take(1), take(1)
	f.putMem(one)
	f.putMem(two)
	if len(f.mem) != 1 {
		t.Errorf("%d buffers kept, want 1", len(f.mem))
	}
	freeMem(<-f.mem)

	f.putMem(take(1))
	f.gate.slots = newCallSlots(1)
	f.Close()
	f.putMem(take(1))
	if len(f.mem) != 0 {
		t.Error("a buffer is kept after Close")
	}
}
