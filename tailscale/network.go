package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

var (
	identityError = errors.New("Tailscale identity unavailable or changed; check your login and tailnet")
	unavailable   = errors.New("Herdr host unavailable; check sharing and tailnet policy")
	denied        = errors.New("access not granted; request approval on the host")
)

type network struct {
	server *tsnet.Server
	client *local.Client
}
type identity struct {
	key  string
	self device
	user int64
}

func personal(p *ipnstate.PeerStatus) bool {
	return p != nil && p.ID != "" && p.UserID != 0 &&
		(p.Tags == nil || p.Tags.Len() == 0) &&
		p.AltSharerUserID == 0 && !p.ShareeNode && !p.Expired &&
		(p.KeyExpiry == nil || p.KeyExpiry.IsZero() || p.KeyExpiry.After(time.Now()))
}
func describe(p *ipnstate.PeerStatus) device { return device{string(p.ID), p.HostName, p.OS} }
func owner(st *ipnstate.Status) (identity, error) {
	if st.BackendState != "Running" || !personal(st.Self) || st.CurrentTailnet == nil || st.CurrentTailnet.StableID == "" {
		return identity{}, identityError
	}
	return identity{fmt.Sprintf("%s/%d/%s", st.CurrentTailnet.StableID, st.Self.UserID, st.Self.ID), describe(st.Self), int64(st.Self.UserID)}, nil
}
func eligible(id identity, p *ipnstate.PeerStatus) bool {
	return personal(p) && p.InNetworkMap && string(p.ID) != id.self.ID && int64(p.UserID) == id.user
}

// Resolve both directions through this tsnet instance, never the system daemon.
// Require an exact assigned address, not a routed subnet or a claimed name.
func (n network) verify(ctx context.Context, addr net.Addr, expected identity, want string) (device, error) {
	st, err := n.client.Status(ctx)
	if err != nil {
		return device{}, identityError
	}
	id, err := owner(st)
	if err != nil || id.key != expected.key {
		return device{}, identityError
	}
	who, err := n.client.WhoIs(ctx, addr.String())
	if err != nil || who.Node == nil {
		return device{}, identityError
	}
	node := who.Node
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil || node.Sharer != 0 || len(node.Tags) > 0 || int64(node.User) != id.user || node.StableID == "" || want != "" && string(node.StableID) != want {
		return device{}, identityError
	}
	p := st.Peer[node.Key]
	if eligible(id, p) && p.ID == node.StableID {
		for _, ip := range p.TailscaleIPs {
			if ip == ap.Addr().Unmap() {
				return describe(p), nil
			}
		}
	}
	return device{}, identityError
}
func (n network) dial(ctx context.Context, id identity, peer string) (net.Conn, error) {
	st, err := n.client.Status(ctx)
	if err != nil {
		return nil, unavailable
	}
	for _, p := range st.Peer {
		if string(p.ID) != peer {
			continue
		}
		if !eligible(id, p) {
			return nil, identityError
		}
		for _, ip := range p.TailscaleIPs {
			c, err := n.server.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			if err != nil {
				return nil, unavailable
			}
			if _, err = n.verify(ctx, c.RemoteAddr(), id, peer); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}
	}
	return nil, unavailable
}

func exchange(c net.Conn, op, share string) (reply, error) {
	var res reply
	c.SetDeadline(time.Now().Add(handshake))
	if writeFrame(c, wireRequest{version, op, share}, maxFrame) != nil || readFrame(c, &res) != nil || res.Version != version {
		return reply{}, unavailable
	}
	if res.Error != "" {
		return reply{}, denied
	}
	return res, nil
}
func (n network) discover(ctx context.Context, id identity, st *ipnstate.Status, manual string) []device {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var found []device
	slots := make(chan struct{}, 4)
scan:
	for _, p := range st.Peer {
		if !eligible(id, p) || !p.Online {
			continue
		}
		if manual != "" && string(p.ID) != manual || manual == "" && !strings.HasPrefix(p.HostName, "herdr-") {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			break scan
		}
		d := describe(p)
		wg.Go(func() {
			defer func() { <-slots }()
			probe, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			c, err := n.dial(probe, id, d.ID)
			if err != nil {
				return
			}
			defer c.Close()
			stop := context.AfterFunc(probe, func() { c.Close() })
			defer stop()
			if res, err := exchange(c, "probe", ""); err == nil && res.State == "sharing" {
				mu.Lock()
				found = append(found, d)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	return found
}
