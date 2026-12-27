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
)

// initRef is one successful dfs_init owned by one connection attempt.
type initRef struct {
	held bool
}

func acquireInit(init func() error) (initRef, error) {
	if err := init(); err != nil {
		return initRef{}, err
	}
	return initRef{held: true}, nil
}

// release disconnects this handle and releases its own init reference.
// A second call does nothing. A failed disconnect is still returned,
// and this reference is still released.
func (r *initRef) release(disconnect, fini func() error) error {
	if r == nil || !r.held {
		return nil
	}
	var derr error
	if disconnect != nil {
		derr = disconnect()
	}
	r.held = false
	var ferr error
	if fini != nil {
		ferr = fini()
	}
	return errors.Join(derr, ferr)
}

// callGate is held shared by every libdfs call, and alone by Close, which
// so waits for the calls under way.
//
// It also limits their number. A call polls for its answer and keeps a CPU
// busy meanwhile. With many more calls than CPUs, all of them can stall
// for seconds.
type callGate struct {
	mu    sync.RWMutex
	slots chan struct{}
}

func newCallSlots(cpus int) chan struct{} { return make(chan struct{}, 2*cpus) }

// RLock waits for a slot last, so that Close also waits for the calls in
// the queue. A call that holds it must not take it again.
func (g *callGate) RLock() {
	g.mu.RLock()
	g.slots <- struct{}{}
}

func (g *callGate) RUnlock() {
	<-g.slots
	g.mu.RUnlock()
}

func (g *callGate) Lock()   { g.mu.Lock() }
func (g *callGate) Unlock() { g.mu.Unlock() }
