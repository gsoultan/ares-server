// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package torengine

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeGtor struct {
	mu     sync.Mutex
	isos   []string
	closed atomic.Bool
}

func (f *fakeGtor) DialIsolated(ctx context.Context, iso, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.isos = append(f.isos, iso)
	f.mu.Unlock()
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func (f *fakeGtor) Close() error { f.closed.Store(true); return nil }

func socksConnect(t *testing.T, proxy, host string) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...)
	c.Write(append(req, 0, 80, 'h', 'i'))
	buf := make([]byte, 14)
	if _, err := io.ReadFull(c, buf); err != nil || buf[3] != 0 || string(buf[12:]) != "hi" {
		t.Fatalf("socks reply %x %v", buf, err)
	}
}

func TestGtorBackend(t *testing.T) {
	g := &fakeGtor{}
	var starts atomic.Int32
	e := fakeEngine(t, "ok", &starts, Config{Backend: BackendAuto})
	e.cfg.gtorClient = func(context.Context, string) (gtorClient, error) { return g, nil }
	addr, err := e.Proxy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.Backend() != BackendGtor || starts.Load() != 0 {
		t.Fatalf("backend %q, tor starts %d", e.Backend(), starts.Load())
	}
	socksConnect(t, addr, "a.example")
	socksConnect(t, addr, "b.example")
	g.mu.Lock()
	if len(g.isos) != 2 || g.isos[0] == g.isos[1] || !strings.Contains(g.isos[0], "a.example") {
		t.Fatalf("isolation keys %q", g.isos)
	}
	g.mu.Unlock()
	e.Close()
	deadline := time.Now().Add(5 * time.Second)
	for !g.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !g.closed.Load() {
		t.Fatal("gtor not closed")
	}
}

func TestGtorFallsBackToSystemTor(t *testing.T) {
	var starts atomic.Int32
	e := fakeEngine(t, "ok", &starts, Config{Backend: BackendAuto})
	e.cfg.gtorClient = func(context.Context, string) (gtorClient, error) { return nil, errors.New("no route") }
	if _, err := e.Proxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.Backend() != BackendSystem || starts.Load() != 1 {
		t.Fatalf("backend %q, tor starts %d", e.Backend(), starts.Load())
	}
}

func TestGtorOnly(t *testing.T) {
	var starts atomic.Int32
	e := fakeEngine(t, "ok", &starts, Config{Backend: BackendGtor})
	e.cfg.gtorClient = func(context.Context, string) (gtorClient, error) { return nil, errors.New("no route") }
	if _, err := e.Proxy(context.Background()); err == nil || !strings.Contains(err.Error(), "gtor") || starts.Load() != 0 {
		t.Fatalf("err %v, tor starts %d", err, starts.Load())
	}
}
