// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package torengine runs and manages a private Tor client for the server, so
// darkintel's Tor confirmation works without the operator setting up a proxy.
//
// By default the engine runs gtor, a Tor client built into the server, so
// nothing has to be installed. If gtor cannot connect, it falls back to the
// `tor` program when one is installed (ARES_TOR=gtor or ARES_TOR=system picks
// one backend only).
//
// The engine starts Tor on demand (the first job that asks for it), in a
// private data directory, with its SOCKS listener bound to a random
// loopback port. It waits for Tor to finish bootstrapping, hands the address
// to the job, and stops Tor again after it has been idle for a while and when
// the server shuts down. Tor runs as a client only: it never relays traffic or
// hosts a service, and nothing outside this machine can reach its listener.
package torengine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Status is the engine's state, for logs and the job audit trail.
type Status string

const (
	StatusOff         Status = "off"         // not started (or stopped when idle)
	StatusStarting    Status = "starting"    // tor is bootstrapping
	StatusReady       Status = "ready"       // the SOCKS listener is usable
	StatusUnavailable Status = "unavailable" // disabled, tor missing, or it failed to start
)

// Backend selects the Tor implementation.
type Backend string

const (
	BackendAuto   Backend = "auto"   // gtor, then the tor program if gtor fails
	BackendGtor   Backend = "gtor"   // the built-in gtor client only
	BackendSystem Backend = "system" // the tor program only
)

// ErrDisabled is returned when the operator turned the engine off.
var ErrDisabled = errors.New("the built-in Tor engine is turned off (ARES_TOR=off)")

// Config configures the engine. The zero value is usable: it looks up `tor` on
// PATH and keeps its state under the OS temp directory.
type Config struct {
	// Backend picks gtor, the tor program, or both (default BackendAuto).
	Backend Backend
	// Binary is the tor executable; default: "tor" looked up on PATH.
	Binary string
	// DataDir holds Tor's state (consensus cache, keys); default:
	// <tmp>/ares-tor. Keeping it lets later starts bootstrap in seconds.
	DataDir string
	// Disabled turns the engine off; Proxy then always fails with ErrDisabled.
	Disabled bool
	// StartTimeout bounds bootstrapping (default 3 minutes).
	StartTimeout time.Duration
	// IdleStop stops Tor after this long without a Proxy call (default 15
	// minutes; negative keeps it running until Close).
	IdleStop time.Duration

	// command builds the process; replaced in tests.
	command func(bin string, args ...string) *exec.Cmd
	// lookPath resolves the binary; replaced in tests.
	lookPath func(string) (string, error)
	// gtorClient bootstraps gtor; replaced in tests.
	gtorClient func(ctx context.Context, dataDir string) (gtorClient, error)
}

// Engine is a lazily started, self-stopping Tor client. Safe for concurrent use.
type Engine struct {
	cfg Config

	mu       sync.Mutex
	status   Status
	lastErr  error
	addr     string
	cmd      *exec.Cmd
	gt       *gtorBackend
	backend  Backend // the backend that is running, once ready
	exited   chan struct{}
	starting chan struct{} // closed when an in-flight start finishes
	lastUse  time.Time
	idle     *time.Timer
	closed   bool
}

// New returns an engine; nothing starts until the first Proxy call.
func New(cfg Config) *Engine {
	if cfg.Binary == "" {
		cfg.Binary = "tor"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = filepath.Join(os.TempDir(), "ares-tor")
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = 3 * time.Minute
	}
	if cfg.IdleStop == 0 {
		cfg.IdleStop = 15 * time.Minute
	}
	if cfg.command == nil {
		cfg.command = exec.Command
	}
	if cfg.lookPath == nil {
		cfg.lookPath = exec.LookPath
	}
	if cfg.gtorClient == nil {
		cfg.gtorClient = newGtorClient
	}
	if cfg.Backend == "" {
		cfg.Backend = BackendAuto
	}
	st := StatusOff
	if cfg.Disabled {
		st = StatusUnavailable
	}
	return &Engine{cfg: cfg, status: st}
}

// FromEnv builds the engine from ARES_TOR (on|auto, gtor, system or off;
// default on, which runs gtor and falls back to the tor program),
// ARES_TOR_BINARY and ARES_TOR_DATA_DIR.
func FromEnv() *Engine {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("ARES_TOR")))
	backend := BackendAuto
	switch mode {
	case "gtor":
		backend = BackendGtor
	case "system", "tor":
		backend = BackendSystem
	}
	return New(Config{
		Backend:  backend,
		Disabled: mode == "off",
		Binary:   strings.TrimSpace(os.Getenv("ARES_TOR_BINARY")),
		DataDir:  strings.TrimSpace(os.Getenv("ARES_TOR_DATA_DIR")),
	})
}

// Backend reports which implementation is running ("" when none is).
func (e *Engine) Backend() Backend {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.status != StatusReady {
		return ""
	}
	return e.backend
}

// Status reports the engine's current state and the last start error, if any.
func (e *Engine) Status() (Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status, e.lastErr
}

// Proxy returns the address of a ready Tor SOCKS5 listener, starting Tor and
// waiting for it to bootstrap if needed. Every call resets the idle timer.
func (e *Engine) Proxy(ctx context.Context) (string, error) {
	if e.cfg.Disabled {
		return "", ErrDisabled
	}
	for {
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			return "", errors.New("Tor engine closed")
		}
		switch {
		case e.status == StatusReady:
			addr := e.addr
			e.touchLocked()
			e.mu.Unlock()
			return addr, nil
		case e.starting != nil:
			wait := e.starting
			e.mu.Unlock()
			select {
			case <-wait:
				continue // re-check the outcome of that start
			case <-ctx.Done():
				return "", ctx.Err()
			}
		default:
			done := make(chan struct{})
			e.starting = done
			e.status = StatusStarting
			e.mu.Unlock()
			addr, err := e.start(ctx)
			e.mu.Lock()
			e.starting = nil
			close(done)
			if err != nil {
				e.status, e.lastErr = StatusUnavailable, err
				e.mu.Unlock()
				return "", err
			}
			e.status, e.addr, e.lastErr = StatusReady, addr, nil
			e.touchLocked()
			e.mu.Unlock()
			return addr, nil
		}
	}
}

// touchLocked records use and (re)arms the idle stop. Caller holds mu.
func (e *Engine) touchLocked() {
	e.lastUse = time.Now()
	if e.cfg.IdleStop < 0 {
		return
	}
	if e.idle != nil {
		e.idle.Stop()
	}
	e.idle = time.AfterFunc(e.cfg.IdleStop, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if time.Since(e.lastUse) >= e.cfg.IdleStop && e.status == StatusReady {
			e.stopLocked()
		}
	})
}

// start brings up the configured backend. It does not hold mu.
func (e *Engine) start(ctx context.Context) (string, error) {
	if e.cfg.Backend == BackendSystem {
		return e.startSystem(ctx)
	}
	addr, gt, gerr := e.startGtor(ctx)
	if gerr == nil {
		e.mu.Lock()
		e.gt, e.backend = gt, BackendGtor
		e.mu.Unlock()
		return addr, nil
	}
	if e.cfg.Backend == BackendGtor || ctx.Err() != nil {
		return "", gerr
	}
	addr, err := e.startSystem(ctx)
	if err != nil {
		return "", fmt.Errorf("%v; fallback to the tor program also failed: %w", gerr, err)
	}
	return addr, nil
}

// startSystem launches tor and waits for "Bootstrapped 100%". It does not hold mu.
func (e *Engine) startSystem(ctx context.Context) (string, error) {
	bin, err := e.cfg.lookPath(e.cfg.Binary)
	if err != nil {
		return "", fmt.Errorf("the tor program is not installed on this server (install it once, e.g. `apt install tor`, `brew install tor`, or the Tor Expert Bundle on Windows; or set ARES_TOR_BINARY): %w", err)
	}
	if err := os.MkdirAll(e.cfg.DataDir, 0o700); err != nil {
		return "", fmt.Errorf("Tor data directory: %w", err)
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return "", err
	}
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	torrc := filepath.Join(e.cfg.DataDir, "torrc")
	conf := strings.Join([]string{
		"SocksPort " + addr + " IsolateDestAddr",
		"SocksPolicy accept 127.0.0.1",
		"SocksPolicy reject *",
		"DataDirectory " + e.cfg.DataDir,
		"ClientOnly 1",
		"ExitRelay 0",
		"ORPort 0",
		"ControlPort 0",
		"AvoidDiskWrites 1",
		"Log notice stdout",
		"",
	}, "\n")
	if err := os.WriteFile(torrc, []byte(conf), 0o600); err != nil {
		return "", fmt.Errorf("write torrc: %w", err)
	}

	cmd := e.cfg.command(bin, "-f", torrc, "--ignore-missing-torrc")
	cmd.Dir = e.cfg.DataDir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start tor: %w", err)
	}
	exited := make(chan struct{})
	boot := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		var last string
		sent := false
		for sc.Scan() {
			line := sc.Text()
			last = line
			if !sent && strings.Contains(line, "Bootstrapped 100%") {
				boot <- nil
				sent = true
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
		err := cmd.Wait()
		if !sent {
			boot <- fmt.Errorf("tor exited before it was ready: %v (last log: %s)", err, last)
		}
		close(exited)
		e.mu.Lock()
		if e.cmd == cmd { // it died while in use: mark it off so the next job restarts it
			e.cmd, e.addr, e.status = nil, "", StatusOff
		}
		e.mu.Unlock()
	}()

	timer := time.NewTimer(e.cfg.StartTimeout)
	defer timer.Stop()
	select {
	case err := <-boot:
		if err != nil {
			return "", err
		}
	case <-timer.C:
		_ = cmd.Process.Kill()
		<-exited
		return "", fmt.Errorf("Tor did not finish connecting within %s (is outbound internet blocked?)", e.cfg.StartTimeout)
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-exited
		return "", ctx.Err()
	}
	e.mu.Lock()
	e.cmd, e.exited, e.backend = cmd, exited, BackendSystem
	e.mu.Unlock()
	return addr, nil
}

// stopLocked stops a running tor. Caller holds mu.
func (e *Engine) stopLocked() {
	if e.idle != nil {
		e.idle.Stop()
		e.idle = nil
	}
	if e.cmd != nil && e.cmd.Process != nil {
		cmd, exited := e.cmd, e.exited
		e.cmd = nil
		_ = cmd.Process.Signal(os.Interrupt)
		go func() {
			select {
			case <-exited:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
			}
		}()
	}
	if e.gt != nil {
		go e.gt.stop()
		e.gt = nil
	}
	e.addr = ""
	if e.status != StatusUnavailable {
		e.status = StatusOff
	}
}

// Close stops Tor and refuses further use.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.stopLocked()
	return nil
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("pick a port for Tor: %w", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}
