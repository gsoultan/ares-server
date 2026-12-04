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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestFakeTor is not a test: it is the fake `tor` the engine starts in the
// tests below (selected by FAKE_TOR_MODE).
func TestFakeTor(t *testing.T) {
	mode := os.Getenv("FAKE_TOR_MODE")
	if mode == "" {
		t.Skip("helper process")
	}
	switch mode {
	case "ok":
		fmt.Println("[notice] Bootstrapped 10% (conn): Connecting to a relay")
		fmt.Println("[notice] Bootstrapped 100% (done): Done")
		time.Sleep(time.Hour)
	case "crash":
		fmt.Println("[err] Could not bind to 127.0.0.1")
		os.Exit(1)
	case "hang":
		time.Sleep(time.Hour)
	}
	os.Exit(0)
}

func fakeEngine(t *testing.T, mode string, starts *atomic.Int32, cfg Config) *Engine {
	t.Helper()
	cfg.DataDir = t.TempDir()
	if cfg.Backend == "" {
		cfg.Backend = BackendSystem
	}
	cfg.lookPath = func(string) (string, error) { return os.Args[0], nil }
	cfg.command = func(bin string, args ...string) *exec.Cmd {
		if starts != nil {
			starts.Add(1)
		}
		if len(args) < 2 || args[0] != "-f" {
			t.Errorf("tor args = %v", args)
		}
		c := exec.Command(bin, "-test.run=^TestFakeTor$")
		c.Env = append(os.Environ(), "FAKE_TOR_MODE="+mode)
		return c
	}
	e := New(cfg)
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func TestProxyStartsOnceAndIsShared(t *testing.T) {
	var starts atomic.Int32
	e := fakeEngine(t, "ok", &starts, Config{})
	var wg sync.WaitGroup
	addrs := make([]string, 5)
	for i := range addrs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a, err := e.Proxy(context.Background())
			if err != nil {
				t.Errorf("Proxy: %v", err)
			}
			addrs[i] = a
		}(i)
	}
	wg.Wait()
	if starts.Load() != 1 {
		t.Fatalf("tor started %d times, want 1", starts.Load())
	}
	for _, a := range addrs {
		if a != addrs[0] || !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatalf("addresses = %v", addrs)
		}
	}
	if st, _ := e.Status(); st != StatusReady {
		t.Fatalf("status = %s", st)
	}
	conf, err := os.ReadFile(filepath.Join(e.cfg.DataDir, "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SocksPort " + addrs[0], "ClientOnly 1", "ORPort 0", "SocksPolicy reject *"} {
		if !strings.Contains(string(conf), want) {
			t.Fatalf("torrc missing %q:\n%s", want, conf)
		}
	}
}

func TestProxyReportsCrash(t *testing.T) {
	e := fakeEngine(t, "crash", nil, Config{})
	_, err := e.Proxy(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Could not bind") {
		t.Fatalf("err = %v", err)
	}
	if st, _ := e.Status(); st != StatusUnavailable {
		t.Fatalf("status = %s", st)
	}
}

func TestProxyTimesOut(t *testing.T) {
	e := fakeEngine(t, "hang", nil, Config{StartTimeout: 300 * time.Millisecond})
	_, err := e.Proxy(context.Background())
	if err == nil || !strings.Contains(err.Error(), "did not finish connecting") {
		t.Fatalf("err = %v", err)
	}
}

func TestIdleStopAndRestart(t *testing.T) {
	var starts atomic.Int32
	e := fakeEngine(t, "ok", &starts, Config{IdleStop: 200 * time.Millisecond})
	if _, err := e.Proxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if st, _ := e.Status(); st == StatusOff {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tor was not stopped when idle")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := e.Proxy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 2 {
		t.Fatalf("starts = %d, want 2", starts.Load())
	}
}

func TestMissingBinaryAndDisabled(t *testing.T) {
	e := New(Config{Backend: BackendSystem, DataDir: t.TempDir(), lookPath: func(string) (string, error) { return "", exec.ErrNotFound }})
	if _, err := e.Proxy(context.Background()); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("err = %v", err)
	}
	d := New(Config{Disabled: true})
	if _, err := d.Proxy(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("err = %v", err)
	}
}
