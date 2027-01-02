package system

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	// holdDrain is how long a service gets to answer what it was asked before.
	holdDrain = 100 * time.Millisecond
	// holdMost is how long questions wait for a service that does not come back.
	// Whoever asked gives up by then.
	holdMost  = 4 * time.Second
	holdTable = "table inet kvguard_hold"
)

// holdProbe is where our own questions come from, which never wait.
var holdProbe = netip.MustParseAddr("127.0.0.53")

// holding runs restart while questions for u wait in the kernel. They get their
// answers a moment later, instead of being refused. Without the queue it only
// restarts.
func holding(ctx context.Context, u render.Unit, restart func()) {
	h, err := classify.NewHold(classify.HoldQueue)
	if err != nil {
		slog.Warn("questions are refused during a restart", "unit", u.Name, "error", err)
		restart()
		return
	}
	defer h.Close()
	if _, err := run(ctx, holdRules(u), "nft", "-f", "-"); err != nil {
		slog.Warn("questions are refused during a restart", "unit", u.Name, "error", err)
		restart()
		return
	}
	defer func() {
		h.Release()
		// Also when ctx has ended. The chain stays, because the kernel drops all
		// that waits in any queue when one goes away.
		if _, err := run(context.WithoutCancel(ctx), "flush chain inet kvguard_hold input\n", "nft", "-f", "-"); err != nil {
			slog.Warn("cannot remove the rules for a restart", "error", err)
		}
	}()
	time.Sleep(holdDrain)
	restart()
	for end := time.Now().Add(holdMost); time.Now().Before(end) && ctx.Err() == nil; {
		if replies(u.Answers) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	slog.Warn("a service does not answer after its restart", "unit", u.Name)
}

// holdRules come after the rules of the firewall, so only what may ask waits.
// If this program ends, the kernel lets everything pass again.
func holdRules(u render.Unit) string {
	s := "add " + holdTable + "\nadd chain inet kvguard_hold input { type filter hook input priority 10; }\nflush chain inet kvguard_hold input\n"
	add := func(rule string) { s += "add rule inet kvguard_hold input " + rule + "\n" }
	wait := fmt.Sprintf("queue flags bypass to %d", classify.HoldQueue)
	port := u.Answers.Port()
	add("iif lo ip saddr " + holdProbe.String() + " accept")
	add(fmt.Sprintf("udp dport %d %s", port, wait))
	// Connections that are open end with the service.
	add(fmt.Sprintf("tcp dport %d tcp flags & (syn | ack) == syn %s", port, wait))
	if u.Dhcp {
		add("udp dport { 67, 547 } " + wait)
	}
	return s
}

// replies asks the DNS server at a for its version. Any answer will do.
func replies(a netip.AddrPort) bool {
	c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(holdProbe, 0)), net.UDPAddrFromAddrPort(a))
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
	question := []byte("\x4e\x47\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03")
	if _, err := c.Write(question); err != nil {
		return false
	}
	_, err = c.Read(make([]byte, 512))
	return err == nil
}

// RestartNames restarts the DHCP and DNS server, if it runs.
func (s *System) RestartNames(ctx context.Context) error {
	var err error
	holding(ctx, render.Dnsmasq, func() {
		_, err = run(ctx, "", "systemctl", "try-restart", render.Dnsmasq.Name)
	})
	return err
}
