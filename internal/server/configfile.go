package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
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

// GetBackups tells about the copies elsewhere.
func (s *Server) GetBackups(context.Context, api.GetBackupsRequestObject) (api.GetBackupsResponseObject, error) {
	st, err := s.Offsite.Status()
	return api.GetBackups200JSONResponse(st), err
}

// CopyBackup stores a copy now, with the settings in the draft.
func (s *Server) CopyBackup(ctx context.Context, r api.CopyBackupRequestObject) (api.CopyBackupResponseObject, error) {
	d := s.engine.DraftConfig()
	l := model.List(d.Backups)
	i := slices.IndexFunc(l, func(p api.BackupPlace) bool { return p.Name == r.Body.Name })
	if i < 0 {
		return nil, fail(http.StatusNotFound, "There is no place for backups named %q", r.Body.Name)
	}
	if err := faultless(d, "backups", r.Body.Name); err != nil {
		return nil, err
	}
	from(ctx).detail = r.Body.Name
	st, err := s.Offsite.Copy(ctx, l[i])
	if err != nil {
		return nil, fail(http.StatusBadGateway, "Not stored: %v", err)
	}
	return api.CopyBackup200JSONResponse(st), nil
}

// places are those for copies of the configuration, or for backups of containers and machines.
func places(c model.Config, workloads *bool) []api.BackupPlace {
	if model.Bool(workloads) {
		return model.WorkloadDestinations(c)
	}
	return model.List(c.Backups)
}

// signInPlace finds the place in the draft that somebody signs in for.
func (s *Server) signInPlace(ctx context.Context, name string, workloads *bool) (api.BackupPlace, error) {
	from(ctx).detail = name
	l := places(s.engine.DraftConfig(), workloads)
	i := slices.IndexFunc(l, func(p api.BackupPlace) bool { return p.Name == name })
	if i < 0 {
		return api.BackupPlace{}, fail(http.StatusNotFound, "There is no place for backups named %q", name)
	}
	return l[i], nil
}

// StartBackupSignIn asks a cloud service for what somebody has to do in a browser.
func (s *Server) StartBackupSignIn(ctx context.Context, r api.StartBackupSignInRequestObject) (api.StartBackupSignInResponseObject, error) {
	p, err := s.signInPlace(ctx, r.Body.Name, r.Body.Workloads)
	if err != nil {
		return nil, err
	}
	out, err := s.Offsite.StartSignIn(ctx, p)
	if err != nil {
		return nil, fail(http.StatusBadGateway, "No sign-in: %v", err)
	}
	return api.StartBackupSignIn200JSONResponse(out), nil
}

// FinishBackupSignIn puts the sign-in in the draft once it is complete.
func (s *Server) FinishBackupSignIn(ctx context.Context, r api.FinishBackupSignInRequestObject) (api.FinishBackupSignInResponseObject, error) {
	p, err := s.signInPlace(ctx, r.Body.Name, r.Body.Workloads)
	if err != nil {
		return nil, err
	}
	token, err := s.Offsite.FinishSignIn(ctx, p, r.Body.Id, model.Str(r.Body.Code))
	if err != nil {
		return nil, fail(http.StatusBadGateway, "No sign-in: %v", err)
	}
	if token == "" {
		return api.FinishBackupSignIn200JSONResponse{}, nil
	}
	_, err = s.editDraft(ctx, func(c *model.Config) error {
		l := places(*c, r.Body.Workloads)
		i := slices.IndexFunc(l, func(q api.BackupPlace) bool { return q.Name == p.Name && model.SignInApp(q) == model.SignInApp(p) })
		if i < 0 {
			return fail(http.StatusConflict, "%s changed meanwhile. Sign in again", p.Name)
		}
		l[i].Token = &token
		return nil
	})
	return api.FinishBackupSignIn200JSONResponse{Done: err == nil}, err
}

// ForgetBackupKey trusts a server that was installed again.
func (s *Server) ForgetBackupKey(ctx context.Context, r api.ForgetBackupKeyRequestObject) (api.ForgetBackupKeyResponseObject, error) {
	from(ctx).detail = r.Name
	known := false
	if model.Bool(r.Params.Workloads) {
		for _, p := range model.WorkloadDestinations(s.engine.Effective()) {
			known = known || p.Name == r.Name && s.Offsite.Meet(p, true) != ""
		}
	} else {
		known = s.Offsite.ForgetKey(r.Name)
	}
	if !known {
		return nil, fail(http.StatusNotFound, "No key is known of the server of %q", r.Name)
	}
	return api.ForgetBackupKey204Response{}, nil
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
