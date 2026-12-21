// herdr's bundled userspace Tailscale node. The local control listener is
// private to the invoking user. Only explicit sharing creates a network listener.
package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gofrs/flock"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

func main() {
	log.SetOutput(io.Discard)
	if len(os.Args) != 2 {
		return
	}
	dir := os.Args[1]
	lock := flock.New(filepath.Join(dir, "node.lock"))
	ok, err := lock.TryLock()
	if err != nil || !ok {
		return
	}
	defer lock.Close()
	name, _ := os.Hostname()
	name, _, _ = strings.Cut(name, ".")
	s := &tsnet.Server{Dir: dir, Hostname: "herdr-" + name, UserLogf: logger.Discard, Logf: logger.Discard}
	defer s.Close()
	lc, err := s.LocalClient()
	if err != nil {
		return
	}
	b := &broker{network: network{s, lc}, links: make(map[net.Conn]link)}
	ln, err := listenControl(filepath.Join(dir, "control.sock"))
	if err != nil {
		return
	}
	defer ln.Close()
	b.serve(ln)
}

func (b *broker) serve(ln net.Listener) {
	var active atomic.Int32
	var last atomic.Int64
	last.Store(time.Now().Unix())
	done := make(chan struct{})
	defer close(done)
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				b.mu.Lock()
				idle := b.host == nil && active.Load() == 0 && time.Now().Unix()-last.Load() > 60
				b.mu.Unlock()
				if idle {
					ln.Close()
					return
				}
				b.recheck()
			}
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		active.Add(1)
		go func() {
			defer func() { c.Close(); last.Store(time.Now().Unix()); active.Add(-1) }()
			c.SetDeadline(time.Now().Add(15 * time.Second))
			var r request
			if readFrame(c, &r) != nil || r.Version != version {
				return
			}
			if err := b.handle(c, r); err != nil {
				send(c, reply{Error: err.Error()})
			}
		}()
	}
}

func (b *broker) recheck() {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	st, err := b.client.Status(ctx)
	if err != nil {
		return
	}
	b.refresh(st)
}

// Invalidate pending requests as well as live connections before acting on a
// grant. A peer that disappeared from the network map must pair again.
func (b *broker) refresh(st *ipnstate.Status) {
	id, _ := owner(st)
	valid := make(map[string]bool)
	for _, p := range st.Peer {
		if eligible(id, p) {
			valid[string(p.ID)] = true
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if h := b.host; h != nil {
		if h.owner.key != id.key {
			b.stopLocked()
		} else {
			for peer, p := range h.requests {
				if !valid[peer] {
					delete(h.requests, peer)
					p.decision <- false
				}
			}
			for peer := range h.grants {
				if !valid[peer] {
					delete(h.grants, peer)
				}
			}
		}
	}
	for c, l := range b.links {
		if id.key != l.owner.key || !valid[l.peer] {
			c.Close()
		}
	}
}

func (b *broker) handle(c net.Conn, r request) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if r.Op == "logout" || r.Op == "unshare" {
		b.mu.Lock()
		b.stopLocked()
		if r.Op == "logout" {
			for nc := range b.links {
				nc.Close()
			}
		}
		b.mu.Unlock()
		if r.Op == "logout" && b.client.Logout(ctx) != nil {
			return errors.New("Tailscale logout failed")
		}
		return send(c, reply{})
	}
	st, err := b.client.Status(ctx)
	if err != nil {
		return unavailable
	}
	id, err := owner(st)
	if r.Op == "status" || r.Op == "login" {
		res := reply{State: st.BackendState}
		if r.Op == "login" && st.AuthURL == "" && (st.BackendState == "NeedsLogin" || st.BackendState == "Stopped") {
			b.mu.Lock()
			start := time.Since(b.lastLogin) > 10*time.Second
			if start {
				b.lastLogin = time.Now()
			}
			b.mu.Unlock()
			if start && b.client.StartLoginInteractive(ctx) != nil {
				return errors.New("Tailscale could not start interactive login")
			}
		}
		if res.State == "Running" {
			if err != nil {
				return err
			}
			res.Self = &id.self
		}
		if r.Op == "login" && st.AuthURL != "" {
			u, e := url.Parse(st.AuthURL)
			if e == nil && u.Scheme == "https" && u.Host == "login.tailscale.com" && u.User == nil {
				res.Login = st.AuthURL
			}
		}
		return send(c, res)
	}
	if err != nil {
		return err
	}
	switch r.Op {
	case "share":
		if err := b.start(id, r); err != nil {
			return err
		}
	case "requests", "revoke", "approve", "deny":
		if r.Op == "approve" {
			if !b.server.Sys().HealthTracker.Get().GetInPollNetMap() {
				return errors.New("wait for the Tailscale control connection before approving")
			}
			b.refresh(st)
		}
		out, err := b.manage(r, id)
		if err != nil {
			return err
		}
		return send(c, out)
	case "discover":
		go func() {
			select {
			case <-ctx.Done():
			case <-closed(c):
				cancel()
			}
		}()
		return send(c, reply{Devices: b.discover(ctx, id, st, r.ID)})
	case "pair", "open":
		if r.Op == "pair" && !b.server.Sys().HealthTracker.Get().GetInPollNetMap() {
			return errors.New("wait for the Tailscale control connection before pairing")
		}
		peer := r.ID
		if r.Op == "open" {
			if r.Binding == nil || r.Binding.Owner != id.key {
				return identityError
			}
			peer = r.Binding.Peer
		}
		nc, err := b.dial(ctx, id, peer)
		if err != nil {
			return err
		}
		defer nc.Close()
		b.mu.Lock()
		defer b.track(nc, link{id, peer, false})()
		b.mu.Unlock()
		if r.Op == "open" {
			ready, err := exchange(nc, "open", r.Binding.Share)
			if err != nil {
				return err
			}
			if ready.State != "ready" {
				return denied
			}
			if err = send(c, reply{State: "ready"}); err != nil {
				return err
			}
			relay(c, nc)
			return nil
		}
		go func() { <-closed(c); nc.Close() }()
		res, err := exchange(nc, "pair", "")
		if err != nil {
			return err
		}
		if res.Code != "" {
			if len(res.Code) != 6 || strings.Trim(res.Code, "0123456789") != "" {
				return denied
			}
			if err = send(c, reply{Code: res.Code, Self: &id.self}); err != nil {
				return err
			}
			deadline := time.Now().Add(pairTimeout + handshake)
			c.SetDeadline(deadline)
			nc.SetDeadline(deadline)
			res = reply{}
			if readFrame(nc, &res) != nil || res.Error != "" || res.Version != version {
				return denied
			}
		}
		if res.Session == "" || len(res.Share) != 32 {
			return denied
		}
		return send(c, reply{Binding: &binding{id.key, peer, res.Share}, Session: res.Session})
	default:
		return errors.New("unknown Tailscale operation")
	}
	return send(c, reply{})
}
