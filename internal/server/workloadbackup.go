package server

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
)

func (s *Server) GetWorkloadBackups(context.Context, api.GetWorkloadBackupsRequestObject) (api.GetWorkloadBackupsResponseObject, error) {
	out := s.Workloads.Status(time.Now(), func(p api.BackupPlace) string { return s.Offsite.Meet(p, false) })
	if b, err := s.Offsite.Status(); err == nil {
		out.PublicKey = &b.PublicKey
	}
	return api.GetWorkloadBackups200JSONResponse(out), nil
}

func backupError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, platform.ErrNoBackup), errors.Is(err, platform.ErrNotStored):
		return fail(http.StatusNotFound, "%s", sentence(err.Error()))
	}
	return fail(http.StatusConflict, "%s", sentence(err.Error()))
}

func (s *Server) StartWorkloadBackup(ctx context.Context, r api.StartWorkloadBackupRequestObject) (api.StartWorkloadBackupResponseObject, error) {
	from(ctx).detail = r.Body.Schedule
	err := s.Workloads.Start(r.Body.Schedule)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fail(http.StatusNotFound, "The running configuration has no schedule %q for backups of containers and virtual machines", r.Body.Schedule)
	}
	return api.StartWorkloadBackup202Response{}, backupError(err)
}

func (s *Server) DeleteWorkloadBackup(ctx context.Context, r api.DeleteWorkloadBackupRequestObject) (api.DeleteWorkloadBackupResponseObject, error) {
	from(ctx).detail = r.Id
	return api.DeleteWorkloadBackup202Response{}, backupError(s.Workloads.Delete(ctx, r.Id))
}

// RestoreWorkload brings back the data of something, and its settings when it is gone.
func (s *Server) RestoreWorkload(ctx context.Context, r api.RestoreWorkloadRequestObject) (api.RestoreWorkloadResponseObject, error) {
	name, to := r.Body.Name, model.Str(r.Body.As)
	from(ctx).detail = name + " from " + r.Id
	another := to != "" && to != name
	if to == "" {
		to = name
	}
	if !model.ContainerName(to) {
		return nil, fail(http.StatusUnprocessableEntity, "%q is not possible as a name. Use small letters, digits and dashes", to)
	}
	x, m, err := s.Workloads.Settings(ctx, r.Id, name)
	if err != nil {
		return nil, backupError(err)
	}
	c, draft := s.engine.View(), s.engine.DraftConfig()
	same := func(c model.Config) bool {
		if m != nil {
			return slices.ContainsFunc(model.Machines(c), func(y api.VirtualMachine) bool { return y.Name == to })
		}
		return slices.ContainsFunc(model.Containers(c), func(y api.Container) bool { return y.Name == to })
	}
	switch there := s.hasContainer(to); {
	case another && (there || platform.HasData(to)):
		return nil, fail(http.StatusConflict, "%s exists already, or left its data here. Choose another name", to)
	case there && !same(c) && !same(draft):
		return nil, fail(http.StatusConflict, "%s is something else now. Give the restored one another name", to)
	case same(c) != same(draft):
		return nil, fail(http.StatusConflict, "The draft adds or deletes %s. Commit or discard it first", to)
	}
	out := api.RestoreWorkload202JSONResponse{}
	if !same(c) {
		d, err := s.editDraft(ctx, func(c *model.Config) error {
			return bring(c, x, m, to, another, func() error { return catalog.Assign(c, s.around(ctx)) })
		})
		if err != nil {
			return nil, err
		}
		out.Commit, out.Draft = true, &d
	}
	return out, backupError(s.Workloads.Restore(r.Id, name, to))
}

// bring adds the settings from a backup to c.
func bring(c *model.Config, x *api.Container, m *api.VirtualMachine, to string, another bool, assign func() error) error {
	var err error
	// What has the address or the uuid now keeps it.
	taken := func(address string, uuid *api.Uuid) (addressTaken, uuidTaken bool) {
		look := func(a string, u *api.Uuid) {
			addressTaken = addressTaken || a == address
			uuidTaken = uuidTaken || u != nil && uuid != nil && *u == *uuid
		}
		for _, y := range model.Containers(*c) {
			look(y.Address, y.Uuid)
		}
		for _, y := range model.Machines(*c) {
			look(y.Address, y.Uuid)
		}
		return addressTaken, uuidTaken
	}
	if m != nil {
		n := *m
		a, u := taken(n.Address, n.Uuid)
		if another || u {
			if n, err = platform.Anew(n); err != nil {
				return err
			}
		}
		if n.Name = to; another || a {
			n.Address = catalog.Auto
		}
		l := append(slices.Clone(model.Machines(*c)), n)
		c.VirtualMachines = &l
	} else {
		n := *x
		a, u := taken(n.Address, n.Uuid)
		if another || u {
			if n, err = platform.Anew(n); err != nil {
				return err
			}
		}
		if n.Name = to; another || a {
			n.Address, n.HostPart = catalog.Auto, nil
		}
		l := append(slices.Clone(model.Containers(*c)), n)
		c.Containers = &l
	}
	if err := assign(); err != nil {
		return fail(http.StatusUnprocessableEntity, "%s. Nothing was restored", sentence(err.Error()))
	}
	return nil
}
