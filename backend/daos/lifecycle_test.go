// Copyright 2026 Versity Software
// Copyright 2026 Gluesys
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

package daos

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInitRefPairsEachAttempt(t *testing.T) {
	var inits, finis, disconnects int
	a, err := acquireInit(func() error { inits++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	b, err := acquireInit(func() error { inits++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := a.release(func() error { disconnects++; return nil }, func() error { finis++; return nil }); err != nil {
		t.Fatal(err)
	}
	if inits != 2 || finis != 1 || disconnects != 1 || !b.held {
		t.Fatalf("inits %d finis %d disconnects %d held %v", inits, finis, disconnects, b.held)
	}
	if err := a.release(func() error { disconnects++; return nil }, func() error { finis++; return nil }); err != nil {
		t.Fatal(err)
	}
	if disconnects != 1 || finis != 1 {
		t.Fatalf("repeat disconnects %d finis %d", disconnects, finis)
	}
	if _, err := acquireInit(func() error { return errors.New("init") }); err == nil {
		t.Fatal("failed init owned a reference")
	}
	failed, err := acquireInit(func() error { inits++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	disconnectErr := errors.New("disconnect")
	finiErr := errors.New("fini")
	rel := failed.release(func() error { return disconnectErr }, func() error { finis++; return finiErr })
	if !errors.Is(rel, disconnectErr) || !errors.Is(rel, finiErr) {
		t.Fatal(rel)
	}
	if !b.held || finis != 2 {
		t.Fatalf("other held %v finis %d", b.held, finis)
	}
}

// Two calls per CPU are under way at once, not more. Close waits for them and
// for the others that came before it.
func TestCallGate(t *testing.T) {
	g := callGate{slots: newCallSlots(2)}
	const most = 4
	var came, now, peak, ended atomic.Int32
	var calls sync.WaitGroup
	var once sync.Once
	full, leave := make(chan struct{}), make(chan struct{})
	for i := 0; i < 5*most; i++ {
		calls.Add(1)
		go func() {
			defer calls.Done()
			came.Add(1)
			g.RLock()
			defer g.RUnlock()
			n := now.Add(1)
			defer now.Add(-1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			if n == most {
				once.Do(func() { close(full) })
			}
			<-leave
			ended.Add(1)
		}()
	}
	select {
	case <-full:
	case <-time.After(5 * time.Second):
		t.Fatalf("only %d calls at once", peak.Load())
	}
	for came.Load() < 5*most {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // for the last ones to queue up
	if n := peak.Load(); n != most {
		t.Errorf("%d calls at once, want %d", n, most)
	}
	closed := make(chan struct{})
	go func() {
		g.Lock()
		defer g.Unlock()
		if n := ended.Load(); n < 5*most/2 {
			t.Errorf("closed after %d calls, with others in the queue", n)
		}
		close(closed)
	}()
	select {
	case <-closed:
		t.Error("closed during calls")
	case <-time.After(50 * time.Millisecond):
	}
	for i := 0; i < 5*most; i++ {
		leave <- struct{}{}
	}
	calls.Wait()
	<-closed
}
