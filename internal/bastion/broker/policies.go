package broker

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// allowed asks the policies whether somebody at addr could reach a server from there, and returns the address of the server that the answer is about. The
// session has to go there, as the name can lead somewhere else a moment later.
func (b *Broker) allowed(l auth.Login, addr string, s api.SshServer) (string, error) {
	no := refuse("no policy lets you reach the server %s from your address", s.Name)
	from, err := netip.ParseAddr(addr)
	if err != nil || b.MayReach == nil {
		return "", no
	}
	from = from.Unmap().WithZone("")
	host, port, err := net.SplitHostPort(address(s))
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	all, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", refuse("the name of the server %s has no address", s.Name)
	}
	for _, a := range all {
		a = a.Unmap()
		if a.Is4() != from.Is4() {
			continue
		}
		to, err := netip.ParseAddrPort(net.JoinHostPort(a.String(), port))
		if err != nil {
			return "", err
		}
		ok, err := b.MayReach(l.User, l.Groups, from, to)
		if err != nil {
			slog.Error("the policies cannot decide about an SSH session", "server", s.Name, "error", err)
		} else if ok {
			return to.String(), nil
		}
	}
	return "", no
}

// MayWatch refuses somebody at addr who wants to join a terminal on a server that
// follows the policies, if these would not let them reach it.
func (b *Broker) MayWatch(l auth.Login, addr string, s api.SshServer) error {
	if !model.Bool(s.FollowPolicies) {
		return nil
	}
	_, err := b.allowed(l, addr, s)
	return err
}
