package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func fileError(err error) error {
	var r engine.Refused
	if errors.As(err, &r) {
		return fail(http.StatusUnprocessableEntity, "%s", r)
	}
	return err
}

// BackupConfig gives the running configuration as a file.
func (s *Server) BackupConfig(ctx context.Context, r api.BackupConfigRequestObject) (api.BackupConfigResponseObject, error) {
	text, err := s.engine.Backup(model.Str(r.Body.Password))
	if err != nil {
		return nil, fileError(err)
	}
	c, v := s.engine.Running()
	name := c.System.Hostname + "-" + v.Time.UTC().Format(time.DateOnly) + ".conf"
	from(ctx).detail = name
	return api.BackupConfig200JSONResponse{Name: name, Text: text}, nil
}

// LoadFile puts a configuration file into the draft.
func (s *Server) LoadFile(ctx context.Context, r api.LoadFileRequestObject) (api.LoadFileResponseObject, error) {
	d, err := s.engine.LoadFile(r.Body.Text, model.Str(r.Body.Password), s.guards(ctx)...)
	if err != nil {
		return nil, fileError(err)
	}
	return api.LoadFile200JSONResponse(d), nil
}

// ControlPower restarts the machine or shuts it down.
func (s *Server) ControlPower(ctx context.Context, r api.ControlPowerRequestObject) (api.ControlPowerResponseObject, error) {
	verb := map[api.PowerRequestAction]string{api.PowerRequestActionRestart: "reboot", api.PowerRequestActionShutDown: "poweroff"}[r.Body.Action]
	if verb == "" {
		return nil, fail(http.StatusUnprocessableEntity, "The action must be restart or shut-down")
	}
	if s.Power == nil {
		return nil, fail(http.StatusConflict, "This firewall does not control the machine it runs on")
	}
	if s.Updates.Busy() {
		return nil, fail(http.StatusConflict, "An update is being installed. Wait until it has finished")
	}
	from(ctx).detail = string(r.Body.Action)
	slog.Info("an administrator asked for this", "action", r.Body.Action, "user", from(ctx).Name)
	// The answer has to get out first.
	time.AfterFunc(time.Second, func() {
		if err := s.Power(verb); err != nil {
			slog.Error("the machine does not restart or stop", "error", err)
		}
	})
	return api.ControlPower202Response{}, nil
}

// Systemctl runs a command of systemctl for the whole machine.
func Systemctl(verb string) error { return exec.Command("systemctl", verb).Run() }
