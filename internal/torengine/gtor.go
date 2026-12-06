// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package torengine

import (
	"context"
	"fmt"
	"net"
	"path/filepath"

	"github.com/gsoultan/gtor"
	"github.com/gsoultan/gtor/socks"
)

// gtorBackend is a running in-process gtor client and its SOCKS listener.
type gtorBackend struct {
	closer interface{ Close() error }
	srv    *socks.Server
}

func (b *gtorBackend) stop() {
	b.srv.Close()
	b.closer.Close()
}

// gtorClient is what startGtor needs from a gtor client; tests replace it.
type gtorClient interface {
	socks.Dialer
	Close() error
}

// newGtorClient bootstraps an in-process gtor client.
func newGtorClient(ctx context.Context, dataDir string) (gtorClient, error) {
	c, err := gtor.New(gtor.Config{DataDir: dataDir})
	if err != nil {
		return nil, err
	}
	if err := c.Bootstrap(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// startGtor bootstraps gtor and serves SOCKS5 on a random loopback port.
// Streams with different SOCKS credentials use different circuits, and gtor
// isolates by destination host as C tor's IsolateDestAddr does when the
// caller gives no credentials.
func (e *Engine) startGtor(ctx context.Context) (string, *gtorBackend, error) {
	ctx, cancel := context.WithTimeout(ctx, e.cfg.StartTimeout)
	defer cancel()
	c, err := e.cfg.gtorClient(ctx, filepath.Join(e.cfg.DataDir, "gtor"))
	if err != nil {
		return "", nil, fmt.Errorf("built-in Tor (gtor) could not connect: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		c.Close()
		return "", nil, fmt.Errorf("built-in Tor listener: %w", err)
	}
	srv := &socks.Server{Dialer: destIsolated{c}}
	go srv.Serve(ln)
	return ln.Addr().String(), &gtorBackend{closer: c, srv: srv}, nil
}

// destIsolated adds the destination host to the isolation key, matching the
// IsolateDestAddr the system-tor backend sets.
type destIsolated struct{ d socks.Dialer }

func (d destIsolated) DialIsolated(ctx context.Context, iso, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return d.d.DialIsolated(ctx, iso+"|dest:"+host, network, addr)
}
