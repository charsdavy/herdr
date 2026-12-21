package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testControl(t *testing.T, same bool) *testcontrol.Server {
	t.Helper()
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_AUDIENCE", "TS_ID_TOKEN", "TS_CONTROL_URL", "TSNET_FORCE_LOGIN"} {
		t.Setenv(key, "")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	ctl := &testcontrol.Server{AllOnline: true, AllNodesSameUser: same, Logf: logger.Discard,
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		MagicDNSDomain: "herdr.test.ts.net", DNSConfig: &tailcfg.DNSConfig{Proxied: true}}
	ctl.HTTPTestServer = httptest.NewServer(ctl)
	t.Cleanup(ctl.HTTPTestServer.Close)
	return ctl
}

func testNode(t *testing.T, ctl *testcontrol.Server, name string) (*broker, identity) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	s := &tsnet.Server{Hostname: name, Dir: t.TempDir(), Store: new(mem.Store), ControlURL: ctl.HTTPTestServer.URL, Ephemeral: true, UserLogf: logger.Discard}
	t.Cleanup(func() { s.Close() })
	st, err := s.Up(ctx)
	check(t, err)
	lc, err := s.LocalClient()
	check(t, err)
	node := ctl.Node(st.Self.PublicKey)
	node.StableTailnetID = "test-tailnet"
	ctl.UpdateNode(node)
	for {
		st, err = lc.Status(ctx)
		check(t, err)
		id, err := owner(st)
		if err == nil {
			return &broker{network: network{s, lc}, links: make(map[net.Conn]link)}, id
		}
		if ctx.Err() != nil {
			t.Fatal("missing stable identity")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMissingIdentity(t *testing.T) {
	s := &ipnstate.Status{BackendState: "Running", Self: &ipnstate.PeerStatus{ID: "node", UserID: 1}}
	if _, err := owner(s); err == nil {
		t.Fatal("trusted node without tailnet ID")
	}
	s.CurrentTailnet = &ipnstate.TailnetStatus{StableID: "network"}
	id, err := owner(s)
	check(t, err)
	p := &ipnstate.PeerStatus{ID: "other", UserID: 1, InNetworkMap: true}
	if !eligible(id, p) {
		t.Fatal("personal device rejected")
	}
	for _, bad := range []ipnstate.PeerStatus{{ID: "node", UserID: 1, InNetworkMap: true}, {ID: "other", UserID: 2, InNetworkMap: true}, {ID: "other", UserID: 1, InNetworkMap: true, Expired: true}, {ID: "other", UserID: 1, InNetworkMap: true, ShareeNode: true}} {
		if eligible(id, &bad) {
			t.Fatal("unsafe peer accepted")
		}
	}
}
func TestRestrictedWire(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go writeFrame(a, request{Version: version, Op: "share", Socket: "private"}, maxFrame)
	if readFrame(b, &wireRequest{}) == nil {
		t.Fatal("management request accepted")
	}
}
func TestPairExpiryAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		h := &sharing{requests: map[string]*pending{}, grants: map[string]device{}, last: map[string]time.Time{}}
		b := &broker{host: h}
		a, c := net.Pipe()
		done := make(chan error)
		go func() { done <- b.awaitApproval(h, device{ID: "test"}, c); c.Close() }()
		var msg reply
		check(t, readFrame(a, &msg))
		if len(msg.Code) != 6 || msg.Session != "" {
			t.Fatal("invalid approval prompt")
		}
		b.mu.Lock()
		p := h.requests["test"]
		if !cancelled {
			p.deadline = time.Now().Add(-time.Second)
		}
		b.mu.Unlock()
		if cancelled {
			a.Close()
			<-done
		}
		if _, err := b.manage(request{Op: "approve", ID: p.ID}, identity{}); err == nil {
			t.Fatal("stale approval accepted")
		}
		if !cancelled {
			<-done
			a.Close()
		}
		if len(h.grants) != 0 {
			t.Fatal("unexpected grant")
		}
	}
}

// Keep the path under Darwin's sockaddr_un limit even with long test names.
func testSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hd-")
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "srv")
}

func TestTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctl := testControl(t, true)
	host, h := testNode(t, ctl, "herdr-test-host")
	client, id := testNode(t, ctl, "herdr-test-client")
	path := testSocket(t)
	ln, err := listenControl(path)
	check(t, err)
	defer ln.Close()
	incoming := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var marker [4]byte
			if _, err = io.ReadFull(c, marker[:]); err != nil {
				c.Close()
				return
			}
			c.Write(make([]byte, 32))
			incoming <- c
		}
	}()
	check(t, host.start(h, request{Socket: path, Session: "work"}))
	lease := <-incoming
	defer lease.Close()
	defer func() { host.mu.Lock(); host.stopLocked(); host.mu.Unlock() }()
	dial := func() net.Conn {
		c, err := client.dial(ctx, id, h.self.ID)
		check(t, err)
		t.Cleanup(func() { c.Close() })
		return c
	}
	for {
		st, err := client.client.Status(ctx)
		check(t, err)
		if len(client.discover(ctx, id, st, "")) == 1 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("discovery timed out")
		}
		time.Sleep(50 * time.Millisecond)
	}
	unauthorized := dial()
	if _, err := exchange(unauthorized, "open", ""); !errors.Is(err, denied) {
		t.Fatalf("unapproved open: %v", err)
	}
	if len(incoming) != 0 {
		t.Fatal("opened local endpoint before approval")
	}
	c := dial()
	res, err := exchange(c, "pair", "")
	check(t, err)
	req, err := host.manage(request{Op: "requests"}, h)
	check(t, err)
	if len(req.Requests) != 1 || res.Code != req.Requests[0].Code || res.Session != "" {
		t.Fatal("wrong code or early disclosure")
	}
	approve := request{Op: "approve", ID: req.Requests[0].ID}
	_, err = host.manage(approve, h)
	check(t, err)
	if _, err = host.manage(approve, h); err == nil {
		t.Fatal("replay accepted")
	}
	var info reply
	check(t, readFrame(c, &info))
	if info.Session != "work" || info.Share == "" {
		t.Fatal("missing session")
	}
	if _, err = exchange(dial(), "open", "other"); !errors.Is(err, denied) {
		t.Fatal("wrong share accepted")
	}
	conn := dial()
	_, err = exchange(conn, "open", info.Share)
	check(t, err)
	local := <-incoming
	defer local.Close()
	_, err = conn.Write([]byte("hello"))
	check(t, err)
	var buf [5]byte
	_, err = io.ReadFull(local, buf[:])
	check(t, err)
	if string(buf[:]) != "hello" {
		t.Fatal("corrupted endpoint stream")
	}
	_, err = host.manage(request{Op: "revoke", ID: id.self.ID}, h)
	check(t, err)
	if _, err = conn.Read(buf[:]); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("revoke did not close stream")
	}
	if _, err = exchange(dial(), "open", info.Share); !errors.Is(err, denied) {
		t.Fatal("reconnected after revocation")
	}
}

func TestDifferentOwnerCannotProbeOrRequest(t *testing.T) {
	ctl := testControl(t, false)
	host, h := testNode(t, ctl, "herdr-a")
	client, c := testNode(t, ctl, "herdr-b")
	if c.user == h.user {
		t.Fatal("test control did not separate accounts")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		st, err := client.client.Status(ctx)
		check(t, err)
		if len(st.Peer) == 0 {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if len(client.discover(ctx, c, st, h.self.ID)) != 0 {
			t.Fatal("different owner in discovery")
		}
		if _, err := client.dial(ctx, c, h.self.ID); !errors.Is(err, identityError) {
			t.Fatalf("different owner dial returned %v", err)
		}
		if len(host.links) != 0 {
			t.Fatal("untrusted connection tracked")
		}
		break
	}
}

func TestLossOfHostLeaseInvalidatesApproval(t *testing.T) {
	ctl := testControl(t, true)
	host, h := testNode(t, ctl, "herdr-test-lease")
	path := testSocket(t)
	ln, err := listenControl(path)
	check(t, err)
	defer ln.Close()
	remote := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var buf [4]byte
			if _, err = io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "HRL1" {
				c.Close()
				return
			}
			c.Write(make([]byte, 32))
			remote <- c
		}
	}()
	r := request{Socket: path, Session: "dev"}
	check(t, host.start(h, r))
	host.mu.Lock()
	old := host.host.id
	host.host.grants["node"] = device{ID: "node"}
	host.mu.Unlock()
	(<-remote).Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		host.mu.Lock()
		stopped := host.host == nil
		host.mu.Unlock()
		if stopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("host lease survived server shutdown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	check(t, host.start(h, r))
	defer (<-remote).Close()
	host.mu.Lock()
	defer host.mu.Unlock()
	if old == host.host.id || len(host.host.grants) != 0 {
		t.Fatal("new share inherited prior trust")
	}
	host.stopLocked()
}
