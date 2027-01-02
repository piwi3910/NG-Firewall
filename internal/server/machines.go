package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// maxScreen is the largest message of a screen: a whole picture without compression.
const maxScreen = 64 << 20

// machineScreen passes the screen of a virtual machine on to a browser.
type machineScreen struct {
	s     *Server
	c     *caller
	token string
	name  string
}

// OpenVirtualMachineScreen checks the request. The answer does the rest.
func (s *Server) OpenVirtualMachineScreen(ctx context.Context, r api.OpenVirtualMachineScreenRequestObject) (api.OpenVirtualMachineScreenResponseObject, error) {
	c := from(ctx)
	c.detail = r.Name
	m := machineScreen{s: s, c: c, token: tokenOf(c.request), name: r.Name}
	if m.token == "" {
		return nil, fail(http.StatusForbidden, "Open the screen on the firewall where you signed in")
	}
	if !strings.EqualFold(c.request.Header.Get("Upgrade"), "websocket") {
		return nil, fail(http.StatusUpgradeRequired, "A screen needs a WebSocket")
	}
	return m, nil
}

// VisitOpenVirtualMachineScreenResponse runs until one of both sides ends it.
func (m machineScreen) VisitOpenVirtualMachineScreenResponse(w http.ResponseWriter) error {
	// This also refuses pages of others, as for a terminal.
	conn, err := websocket.Accept(w, m.c.request, nil)
	if err != nil {
		slog.Debug("screen refused", "error", err)
		return nil //nolint:nilerr // it answered already
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(1 << 20)
	if m.s.terminals.Add(1) > maxTerminals {
		m.s.terminals.Add(-1)
		_ = conn.Close(websocket.StatusTryAgainLater, "Too many screens are open. Close one first")
		return nil
	}
	defer m.s.terminals.Add(-1)
	ctx, cancel := context.WithCancelCause(m.c.request.Context())
	defer cancel(nil)
	wait, stop := context.WithTimeout(ctx, terminalPatience)
	machine, err := m.s.Platform.Screen(wait, m.name)
	stop()
	if err != nil {
		slog.Debug("no screen", "machine", m.name, "error", err)
		_ = conn.Close(websocket.StatusTryAgainLater, "The screen does not open. The machine may be starting")
		return nil
	}
	defer func() { _ = machine.CloseNow() }()
	machine.SetReadLimit(maxScreen)
	t := terminal{s: m.s, c: m.c, token: m.token}
	go t.watch(ctx, cancel, "OpenVirtualMachineScreen")
	go alive(ctx, conn, cancel)
	go func() { cancel(pass(ctx, machine, conn)) }()
	go func() { cancel(pass(ctx, conn, machine)) }()
	<-ctx.Done()
	if errors.Is(context.Cause(ctx), errSessionOver) {
		_ = conn.Close(websocket.StatusPolicyViolation, "You are signed out, or your role changed")
	} else {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}
	return nil
}

// pass copies messages from one side to the other.
func pass(ctx context.Context, to, from *websocket.Conn) error {
	for {
		_, b, err := from.Read(ctx)
		if err != nil {
			return err
		}
		wait, stop := context.WithTimeout(ctx, 2*time.Minute)
		err = to.Write(wait, websocket.MessageBinary, b)
		stop()
		if err != nil {
			return err
		}
	}
}
