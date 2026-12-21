package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sort"
	"sync"
	"time"
)

type pending struct {
	prompt
	deadline time.Time
	decision chan bool
}
type sharing struct {
	listener            net.Listener
	lease               net.Conn
	boot                [32]byte
	owner               identity
	id, session, socket string
	requests            map[string]*pending
	grants              map[string]device
	last                map[string]time.Time
}
type link struct {
	owner   identity
	peer    string
	inbound bool
}
type broker struct {
	network
	mu        sync.Mutex
	host      *sharing
	links     map[net.Conn]link
	lastLogin time.Time
}

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// The local server acknowledges an endpoint-only connection before any
// remote data is forwarded. A new process at the same path cannot inherit it.
func endpoint(path, mode string) (net.Conn, [32]byte, error) {
	var boot [32]byte
	c, err := dialHost(path)
	if err != nil {
		return nil, boot, errors.New("start this Herdr session on the host first")
	}
	c.SetDeadline(time.Now().Add(handshake))
	if _, err = io.WriteString(c, mode); err == nil {
		_, err = io.ReadFull(c, boot[:])
	}
	if err != nil {
		c.Close()
		return nil, boot, errors.New("this Herdr server does not support restricted endpoints; update it on the host")
	}
	c.SetDeadline(time.Time{})
	return c, boot, nil
}

func (b *broker) start(id identity, r request) error {
	if r.Socket == "" || r.Session == "" {
		return errors.New("select a running session")
	}
	c, boot, err := endpoint(r.Socket, "HRL1")
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.host != nil {
		c.Close()
		return errors.New("stop the current share before starting another")
	}
	ln, err := b.server.Listen("tcp", ":"+port)
	if err != nil {
		c.Close()
		return errors.New("cannot start Tailscale listener")
	}
	h := &sharing{ln, c, boot, id, randomID(), r.Session, r.Socket, make(map[string]*pending), make(map[string]device), make(map[string]time.Time)}
	b.host = h
	go func() {
		var buf [1]byte
		c.Read(buf[:])
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.host == h {
			b.stopLocked()
		}
	}()
	go b.accept(h)
	return nil
}

func (b *broker) stopLocked() {
	if h := b.host; h != nil {
		b.host = nil
		h.listener.Close()
		h.lease.Close()
		for _, p := range h.requests {
			p.decision <- false
		}
		for c, l := range b.links {
			if l.inbound {
				c.Close()
			}
		}
	}
}

func (b *broker) manage(r request, id identity) (reply, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.host
	var out reply
	if h == nil || h.owner.key != id.key {
		if r.Op == "requests" {
			return out, nil
		}
		return out, errors.New("no active share")
	}
	switch r.Op {
	case "revoke":
		if _, ok := h.grants[r.ID]; !ok {
			return out, errors.New("device not approved")
		}
		delete(h.grants, r.ID)
		for c, l := range b.links {
			if l.inbound && l.peer == r.ID {
				c.Close()
			}
		}
	case "approve", "deny":
		for peer, p := range h.requests {
			if p.ID != r.ID {
				continue
			}
			delete(h.requests, peer)
			if !time.Now().Before(p.deadline) {
				p.decision <- false
				break
			}
			if r.Op == "approve" {
				h.grants[peer] = p.Device
			}
			p.decision <- r.Op == "approve"
			return out, nil
		}
		return out, errors.New("request cancelled or expired")
	case "requests":
		out.Session = h.session
		for _, p := range h.requests {
			if time.Now().Before(p.deadline) {
				out.Requests = append(out.Requests, p.prompt)
			}
		}
		for _, d := range h.grants {
			out.Devices = append(out.Devices, d)
		}
		sort.Slice(out.Devices, func(i, j int) bool { return out.Devices[i].ID < out.Devices[j].ID })
		sort.Slice(out.Requests, func(i, j int) bool { return out.Requests[i].ID < out.Requests[j].ID })
	}
	return out, nil
}

func (b *broker) accept(h *sharing) {
	slots := make(chan struct{}, 32)
	for {
		c, err := h.listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer c.Close()
				if err := b.incoming(h, c); err != nil {
					send(c, reply{Error: "access denied"})
				}
			}()
		default:
			c.Close()
		}
	}
}

func (b *broker) track(c net.Conn, l link) func() {
	b.links[c] = l
	return func() { b.mu.Lock(); defer b.mu.Unlock(); delete(b.links, c) }
}

func (b *broker) incoming(h *sharing, c net.Conn) error {
	c.SetDeadline(time.Now().Add(handshake))
	ctx, cancel := context.WithTimeout(context.Background(), handshake)
	defer cancel()
	peer, err := b.verify(ctx, c.RemoteAddr(), h.owner, "")
	if err != nil {
		return err
	}
	var r wireRequest
	if readFrame(c, &r) != nil || r.Version != version {
		return denied
	}
	b.mu.Lock()
	if b.host != h {
		b.mu.Unlock()
		return denied
	}
	defer b.track(c, link{h.owner, peer.ID, true})()
	_, ok := h.grants[peer.ID]
	b.mu.Unlock()
	switch r.Op {
	case "probe":
		return send(c, reply{State: "sharing"})
	case "pair":
		if !ok {
			if err = b.awaitApproval(h, peer, c); err != nil {
				return err
			}
		}
		b.mu.Lock()
		_, ok = h.grants[peer.ID]
		valid := ok && b.host == h
		b.mu.Unlock()
		if !valid {
			return denied
		}
		return send(c, reply{Session: h.session, Share: h.id})
	case "open":
		if !ok || r.Share != h.id {
			return denied
		}
		local, boot, err := endpoint(h.socket, "HRE1")
		if err != nil {
			return err
		}
		defer local.Close()
		if boot != h.boot {
			return denied
		}
		if err = send(c, reply{State: "ready"}); err != nil {
			return err
		}
		relay(c, local)
		return nil
	default:
		return denied
	}
}

func (b *broker) awaitApproval(h *sharing, peer device, c net.Conn) error {
	now := time.Now()
	deadline := now.Add(pairTimeout)
	num, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return err
	}
	p := &pending{prompt{peer, randomID(), fmt.Sprintf("%06d", num.Int64()), deadline.Unix()}, deadline, make(chan bool, 1)}
	b.mu.Lock()
	if _, granted := h.grants[peer.ID]; granted {
		b.mu.Unlock()
		return denied
	}
	if b.host != h || len(h.requests) >= 8 || h.requests[peer.ID] != nil || now.Sub(h.last[peer.ID]) < 3*time.Second {
		b.mu.Unlock()
		return denied
	}
	h.last[peer.ID] = now
	h.requests[peer.ID] = p
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if h.requests[peer.ID] == p {
			delete(h.requests, peer.ID)
		}
	}()
	if err := send(c, reply{Code: p.Code}); err != nil {
		return err
	}
	c.SetDeadline(deadline)
	gone := closed(c)
	select {
	case <-gone:
		return denied
	case yes := <-p.decision:
		if !yes {
			return denied
		}
		return nil
	case <-time.After(time.Until(deadline)):
		return denied
	}
}

// Pair requests are single use. EOF or further input cancels an outstanding request.
func closed(c net.Conn) <-chan struct{} {
	done := make(chan struct{})
	go func() { var buf [1]byte; c.Read(buf[:]); close(done) }()
	return done
}
func relay(a, b net.Conn) {
	a.SetDeadline(time.Time{})
	b.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() { io.Copy(a, b); a.Close(); b.Close(); close(done) }()
	io.Copy(b, a)
	a.Close()
	b.Close()
	<-done
}
