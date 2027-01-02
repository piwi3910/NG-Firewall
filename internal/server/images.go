package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/registry"
)

// atOnce is how many registries are asked at the same time.
const atOnce = 4

// ContainerUpdates fetches the app catalogue and looks for newer images of the containers
// that run. No image is downloaded.
func (s *Server) ContainerUpdates(ctx context.Context) []api.UpdatePart {
	var out []api.UpdatePart
	type image struct {
		name, image string
		part        int
	}
	var all []image
	// The catalogue only has versions that were tried, so for its apps nobody else is asked.
	add := func(c api.Container, companion, name, at string) {
		p := api.UpdatePart{Kind: api.UpdatePartKindContainer, Name: name, Title: "Container " + name, Version: at}
		if next, known := catalog.Newest(c, companion, at); known {
			p.Checked = s.Catalog.Status().Checked
			if next != "" {
				p.Newer = &next
			}
		} else {
			all = append(all, image{name, at, len(out)})
		}
		out = append(out, p)
	}
	if s.offersApps() {
		_ = s.Catalog.Refresh(ctx) // its status has the error
		c := s.Catalog.Status()
		out = append(out, api.UpdatePart{Kind: api.UpdatePartKindCatalog, Name: "app-catalog", Title: "App catalogue", Version: c.Built.Format(time.DateOnly), Checked: c.Checked, Error: c.Error})
	}
	for _, x := range model.Containers(s.engine.View()) {
		if model.Bool(x.Disabled) {
			continue
		}
		add(x, "", x.Name, x.Image)
		for _, y := range model.Companions(x) {
			add(x, y.Name, x.Name+"/"+y.Name, y.Image)
		}
	}
	client, limit := registry.New(), make(chan struct{}, atOnce)
	var wait sync.WaitGroup
	for _, x := range all {
		wait.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			newer, err := newerImage(ctx, client, x.image, s.Platform.Digest(x.name))
			if err != nil {
				out[x.part].Error = model.Ptr(err.Error())
			} else if newer != "" {
				out[x.part].Newer = &newer
			}
			out[x.part].Checked = model.Ptr(time.Now())
		})
	}
	wait.Wait()
	return out
}

// newerImage returns the one that should replace image, or nothing.
// running is the digest of what runs, if it is known.
func newerImage(ctx context.Context, c *registry.Client, image, running string) (string, error) {
	now, err := registry.Parse(image)
	if err != nil {
		return "", err
	}
	if now.Tag == "" {
		return "", nil // somebody wants exactly this one
	}
	next, err := c.Newer(ctx, now)
	if err != nil {
		return "", err
	}
	if now.Digest != "" {
		running = now.Digest
	}
	if next.Tag == now.Tag && (running == "" || next.Digest == running) {
		return "", nil
	}
	return next.String(), nil
}

// UpdateContainer changes the draft, so the commit can be undone like any other.
func (s *Server) UpdateContainer(ctx context.Context, r api.UpdateContainerRequestObject) (api.UpdateContainerResponseObject, error) {
	from(ctx).detail = r.Name
	image, before := "", ""
	for _, p := range s.Updates.Status().Parts {
		if p.Kind == api.UpdatePartKindContainer && p.Name == r.Name && p.Newer != nil {
			image, before = *p.Newer, p.Version
		}
	}
	if image == "" {
		return nil, fail(http.StatusConflict, "No newer image was found for the container %s", r.Name)
	}
	d, err := s.editDraft(ctx, func(c *model.Config) error {
		list := model.Containers(*c)
		for i := range list {
			at := &list[i].Image
			if name, companion, ok := strings.Cut(r.Name, "/"); list[i].Name != name {
				continue
			} else if with := model.Companions(list[i]); ok {
				k := slices.IndexFunc(with, func(y api.ContainerCompanion) bool { return y.Name == companion })
				if k < 0 {
					continue
				}
				at = &with[k].Image
			}
			if *at != before && *at != image {
				return fail(http.StatusConflict, "The draft already has another image for the container %s", r.Name)
			}
			*at = image
			return nil
		}
		return fail(http.StatusNotFound, "The draft has no container %s", r.Name)
	})
	return api.UpdateContainer200JSONResponse(d), err
}
