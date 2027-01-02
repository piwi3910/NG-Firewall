package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// StorageProfiles asks the service that has the disks on a NAS.
type StorageProfiles interface {
	States(context.Context) ([]storage.State, error)
	Delete(ctx context.Context, profile, disk string) error
}

func (s *Server) GetStorage(ctx context.Context, _ api.GetStorageRequestObject) (api.GetStorageResponseObject, error) {
	out := api.GetStorage200JSONResponse{}
	profiles := model.StorageProfiles(s.engine.View())
	if len(profiles) == 0 {
		return out, nil
	}
	used := map[string]bool{}
	for _, c := range s.keeps() {
		for _, d := range model.StoredDisks(c) {
			used[d.ID] = true
		}
	}
	states, err := s.Storage.States(ctx)
	for _, p := range profiles {
		x := api.StorageStatus{Name: p.Name, Type: string(p.Type), State: api.ModuleStateStarting, Disks: []api.StorageDisk{}}
		if err != nil {
			x.State, x.Message = api.ModuleStateFault, model.Ptr(sentence(err.Error()))
		}
		if model.Bool(p.Disabled) {
			x.State, x.Message = api.ModuleStateOff, nil
		}
		if i := slices.IndexFunc(states, func(t storage.State) bool { return t.ID == model.StorageID(p) }); i >= 0 {
			t := states[i]
			x.State, x.Message, x.Initiator = t.State, unlessEmpty(t.Message), unlessEmpty(t.Initiator)
			if t.Size > 0 {
				x.SizeBytes, x.FreeBytes = &t.Size, &t.Free
			}
			for _, d := range t.Disks {
				x.Disks = append(x.Disks, api.StorageDisk{Id: d.ID, Workload: d.Workload, Path: d.Path, Place: unlessEmpty(d.Place), Machine: d.Machine, InUse: used[d.ID], Ready: d.Ready, Message: unlessEmpty(d.Message)})
			}
			slices.SortFunc(x.Disks, func(a, b api.StorageDisk) int {
				return cmp.Or(cmp.Compare(a.Workload, b.Workload), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Id, b.Id))
			})
		}
		out = append(out, x)
	}
	return out, nil
}

func unlessEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Server) DeleteStorageDisk(ctx context.Context, r api.DeleteStorageDiskRequestObject) (api.DeleteStorageDiskResponseObject, error) {
	from(ctx).detail = r.Profile + " " + r.Id
	p, ok := model.StorageProfile(s.engine.View(), r.Profile)
	if !ok {
		return nil, fail(http.StatusNotFound, "There is no storage profile %q", r.Profile)
	}
	for _, c := range s.keeps() {
		for _, d := range model.StoredDisks(c) {
			if d.ID == r.Id {
				return nil, fail(http.StatusConflict, "%s of %s is in use. Delete it there first, and confirm that commit", d.Path, d.Workload)
			}
		}
	}
	if err := s.Storage.Delete(ctx, model.StorageID(p), r.Id); err != nil {
		return nil, fail(http.StatusBadGateway, "%s", sentence(err.Error()))
	}
	return api.DeleteStorageDisk204Response{}, nil
}

func (s *Server) TestStorageProfile(ctx context.Context, r api.TestStorageProfileRequestObject) (api.TestStorageProfileResponseObject, error) {
	p := *r.Body
	from(ctx).detail = p.Name
	draft := s.engine.DraftConfig()
	old, _ := model.StorageProfile(draft, p.Name)
	for _, x := range model.StorageProfiles(draft) {
		// It can have another name by now.
		if id := model.Str(p.Uuid); id != "" && model.Str(x.Uuid) == id {
			old = x
		}
	}
	for _, x := range []struct{ now, was **string }{{&p.Password, &old.Password}, {&p.ApiKey, &old.ApiKey}, {&p.SmbPassword, &old.SmbPassword}} {
		if model.Str(*x.now) != model.SecretMask {
			continue
		}
		// A stored password must not get to another server than it was entered for.
		if model.Str(old.Server) != model.Str(p.Server) {
			return nil, fail(http.StatusUnprocessableEntity, "Enter the password again, because the server is another one")
		}
		*x.now = *x.was
	}
	c := model.Clone(draft)
	c.StorageProfiles = &[]api.StorageProfile{p}
	if err := faultless(c, "storageProfiles", p.Name); err != nil {
		return nil, err
	}
	v, err := storage.Trial(ctx, storage.Profile{ID: model.StorageID(p), Settings: p})
	if err != nil {
		return nil, err
	}
	return api.TestStorageProfile200JSONResponse{Ok: v.OK, Message: v.Message}, nil
}
