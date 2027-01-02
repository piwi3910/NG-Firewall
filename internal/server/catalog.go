package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"unicode/utf8"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/helm"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipam"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// editDraft changes the draft. It tries again when somebody else was faster.
func (s *Server) editDraft(ctx context.Context, change func(*model.Config) error) (api.Draft, error) {
	for try := 0; ; try++ {
		d := s.engine.Draft()
		c := model.Clone(d.Config)
		if err := change(&c); err != nil {
			return api.Draft{}, err
		}
		next, err := s.engine.SetDraft(d.Revision, c, s.guards(ctx)...)
		if !errors.Is(err, engine.ErrConflict) || try == 4 {
			return next, err
		}
	}
}

// leased returns the IPv4 address that an interface has now and did not get from
// our configuration, where more of them have /32.
func leased(iface string) netip.Addr {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return netip.Addr{}
	}
	l, _ := i.Addrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Bits() < 32 {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// thisMachine is what the catalogue needs to know about the computer.
func (s *Server) thisMachine() catalog.Machine {
	m := catalog.ThisMachine()
	for _, c := range s.Hardware.Capabilities() {
		if c.Name == api.CapabilityNameVirtualMachines && !c.Available {
			m.NoMachines = model.Str(c.Reason)
		}
	}
	return m
}

// around is what the catalogue needs to know besides the configuration.
func (s *Server) around(ctx context.Context) catalog.Surroundings {
	// Addresses that devices use without telling the DHCP server.
	seen := hardware(ctx)
	// An app that is to be replaced still answers, until the draft is committed.
	ours := map[string]bool{}
	c := s.engine.Effective()
	for _, x := range model.Containers(c) {
		ours[x.Address] = true
	}
	for _, x := range model.Machines(c) {
		ours[x.Address] = true
	}
	return catalog.Surroundings{Machine: s.thisMachine(), HasData: platform.HasData, Own: leased,
		Seen: func(a netip.Addr) bool { return seen[a.String()] != "" },
		Device: func(iface string, a netip.Addr) string {
			if ours[a.String()] {
				return ""
			}
			return s.deviceAt(ctx, iface, a)
		},
		Plan: func(c model.Config) *ipam.Plan {
			p, _ := s.plan(ctx, c, ipam.Join(ipam.Own(c, s.live(ctx)), ipam.Own(s.engine.Effective(), ipam.Live{})), true)
			return p
		}}
}

// follow lets policies and addresses follow containers and machines that somebody moved
// or deleted, before a draft is stored.
func (s *Server) follow(ctx context.Context, u *api.PutDraftJSONRequestBody) {
	d := s.engine.Draft()
	places := func(c model.Config) []byte {
		b, _ := json.Marshal([]any{c.Containers, c.VirtualMachines})
		return b
	}
	// A draft that is no longer the newest is refused later.
	if d.Revision == u.Revision && !bytes.Equal(places(d.Config), places(u.Config)) {
		catalog.Follow(&u.Config, d.Config, s.around(ctx))
	}
}

// assign gives containers and machines that ask for it an address, before a draft is stored.
func (s *Server) assign(ctx context.Context, c *model.Config) error {
	if !slices.ContainsFunc(model.Containers(*c), func(x api.Container) bool { return x.Address == catalog.Auto }) &&
		!slices.ContainsFunc(model.Machines(*c), func(x api.VirtualMachine) bool { return x.Address == catalog.Auto }) {
		return nil
	}
	if err := catalog.Assign(c, s.around(ctx)); err != nil {
		return fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	return nil
}

func catalogError(err error) error {
	if errors.Is(err, catalog.ErrNotInstalled) {
		return fail(http.StatusNotFound, "%s", err)
	}
	return fail(http.StatusUnprocessableEntity, "%s", err)
}

func (s *Server) GetContainerApps(context.Context, api.GetContainerAppsRequestObject) (api.GetContainerAppsResponseObject, error) {
	m := s.thisMachine()
	out := api.GetContainerApps200JSONResponse{}
	for _, a := range catalog.All() {
		out = append(out, a.Info(m))
	}
	return out, nil
}

// describeApps is the catalogue for the assistant, which has no use for pictures.
func (s *Server) describeApps(ctx context.Context, q api.GetContainerAppsRequestObject) (any, error) {
	l, err := s.GetContainerApps(ctx, q)
	if apps, ok := l.(api.GetContainerApps200JSONResponse); ok {
		for i := range apps {
			apps[i].Logo = nil
		}
	}
	return l, err
}

// offersApps reports whether this machine is large enough for containers.
func (s *Server) offersApps() bool {
	return slices.ContainsFunc(s.Hardware.Capabilities(), func(c api.Capability) bool { return c.Name == api.CapabilityNameModules && c.Available })
}

func (s *Server) GetAppCatalogStatus(context.Context, api.GetAppCatalogStatusRequestObject) (api.GetAppCatalogStatusResponseObject, error) {
	return api.GetAppCatalogStatus200JSONResponse(s.Catalog.Status()), nil
}

func (s *Server) RefreshAppCatalog(ctx context.Context, _ api.RefreshAppCatalogRequestObject) (api.RefreshAppCatalogResponseObject, error) {
	if err := s.Catalog.Refresh(ctx); err != nil {
		return nil, fail(http.StatusBadGateway, "The catalogue could not be fetched: %s", err)
	}
	return api.RefreshAppCatalog200JSONResponse(s.Catalog.Status()), nil
}

func (s *Server) InstallContainerApp(ctx context.Context, r api.InstallContainerAppRequestObject) (api.InstallContainerAppResponseObject, error) {
	a, ok := catalog.Find(r.App)
	if !ok {
		return nil, fail(http.StatusNotFound, "There is no app %q in the catalogue", r.App)
	}
	around := s.around(ctx)
	var done catalog.Installed
	d, err := s.editDraft(ctx, func(c *model.Config) error {
		var err error
		if done, err = catalog.Install(c, a, *r.Body, around); err != nil {
			return catalogError(err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := api.InstalledApp{Draft: d, Name: done.Name, Address: done.Address, Notes: append([]string{}, done.Notes...)}
	if done.Web != "" {
		out.Web = &done.Web
	}
	return api.InstallContainerApp200JSONResponse(out), nil
}

func (s *Server) UpdateInstalledApp(ctx context.Context, r api.UpdateInstalledAppRequestObject) (api.UpdateInstalledAppResponseObject, error) {
	d, err := s.editDraft(ctx, func(c *model.Config) error {
		if err := catalog.Update(c, r.Name); err != nil {
			return catalogError(err)
		}
		return nil
	})
	return api.UpdateInstalledApp200JSONResponse(d), err
}

func (s *Server) RemoveInstalledApp(ctx context.Context, r api.RemoveInstalledAppRequestObject) (api.RemoveInstalledAppResponseObject, error) {
	d, err := s.editDraft(ctx, func(c *model.Config) error {
		if err := catalog.Remove(c, r.Name); err != nil {
			return catalogError(err)
		}
		return nil
	})
	return api.RemoveInstalledApp200JSONResponse(d), err
}

func (s *Server) GetContainerRemoval(_ context.Context, r api.GetContainerRemovalRequestObject) (api.GetContainerRemovalResponseObject, error) {
	changes, uses, err := catalog.Goes(s.engine.Draft().Config, r.Name)
	if err != nil {
		return nil, fail(http.StatusNotFound, "There is no container or virtual machine %q", r.Name)
	}
	return api.GetContainerRemoval200JSONResponse{Changes: changes, Uses: uses}, nil
}

// hasContainer reports whether the running configuration or the draft has a
// container or virtual machine called name.
func (s *Server) hasContainer(name string) bool {
	return slices.ContainsFunc(append(slices.Clone(model.Machines(s.engine.View())), model.Machines(s.engine.DraftConfig())...),
		func(x api.VirtualMachine) bool { return x.Name == name }) ||
		slices.ContainsFunc(append(slices.Clone(model.Containers(s.engine.View())), model.Containers(s.engine.DraftConfig())...),
			func(x api.Container) bool { return x.Name == name })
}

func (s *Server) GetContainerData(context.Context, api.GetContainerDataRequestObject) (api.GetContainerDataResponseObject, error) {
	data, err := platform.Data(render.VolumesDir)
	if err != nil {
		return nil, err
	}
	out := api.GetContainerData200JSONResponse{}
	for n, b := range data {
		out = append(out, api.ContainerData{Name: n, Bytes: b, InUse: s.hasContainer(n)})
	}
	slices.SortFunc(out, func(a, b api.ContainerData) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return out, nil
}

func (s *Server) DeleteContainerData(ctx context.Context, r api.DeleteContainerDataRequestObject) (api.DeleteContainerDataResponseObject, error) {
	from(ctx).detail = r.Name
	if s.hasContainer(r.Name) {
		return nil, fail(http.StatusConflict, "%s still exists. Delete it and commit first", r.Name)
	}
	err := platform.DeleteData(render.VolumesDir, r.Name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fail(http.StatusNotFound, "No container named %q kept data", r.Name)
	}
	return api.DeleteContainerData204Response{}, err
}

func (s *Server) ApplyKubernetesFile(ctx context.Context, r api.ApplyKubernetesFileRequestObject) (api.ApplyKubernetesFileResponseObject, error) {
	q := *r.Body
	for _, t := range []string{model.Str(q.Text), model.Str(q.Values)} {
		if utf8.RuneCountInString(t) > 1000000 {
			return nil, fail(http.StatusRequestEntityTooLarge, "The file has more than 1,000,000 characters")
		}
	}
	size := 0
	for _, f := range model.List(q.Files) {
		size += len(f.Text)
	}
	if size > 4<<20 || len(model.List(q.Files)) > 200 {
		return nil, fail(http.StatusRequestEntityTooLarge, "The files are too many or larger than 4 MB together")
	}
	from(ctx).detail = model.Str(q.Name)
	var chart *catalog.Chart
	if q.Archive != nil || model.Str(q.Chart) != "" {
		var archive []byte
		if q.Archive != nil {
			archive = *q.Archive
		}
		a, err := helm.Render(ctx, s.Helm, helm.Request{Archive: archive, Chart: model.Str(q.Chart), Repository: model.Str(q.Repository), Version: model.Str(q.Version), Name: model.Str(q.Name), Values: model.Str(q.Values)})
		if err != nil {
			return nil, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
		}
		q.Text, q.Name, chart = &a.Text, &a.Name, &catalog.Chart{Name: a.Chart, Version: a.Version, Again: a.Again}
	}
	around := s.around(ctx)
	var done catalog.Offered
	d, err := s.editDraft(ctx, func(c *model.Config) error {
		var err error
		if done, err = catalog.Apply(c, q, chart, around); err != nil {
			return fail(http.StatusUnprocessableEntity, "%s", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	all := func(l []string) []string { return append([]string{}, l...) }
	out := api.ApplyKubernetesFile200JSONResponse{Draft: d, Containers: all(done.Containers), Offered: all(done.Offered), Notes: all(done.Notes)}
	if done.Name != "" {
		out.Name = &done.Name
	}
	return out, nil
}
