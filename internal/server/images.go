package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/catalog"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/registry"
)

// atOnce is how many registries are asked at the same time.
const atOnce = 4

// ContainerUpdates looks for newer images of the containers that run. Nothing is
// downloaded.
func (s *Server) ContainerUpdates(ctx context.Context) []api.UpdatePart {
	var out []api.UpdatePart
	var all []api.Container
	for _, x := range model.Containers(s.engine.View()) {
		if !model.Bool(x.Disabled) {
			all = append(all, x)
			out = append(out, api.UpdatePart{Kind: api.UpdatePartKindContainer, Name: x.Name, Title: "Container " + x.Name, Version: x.Image})
		}
	}
	client, limit := registry.New(), make(chan struct{}, atOnce)
	var wait sync.WaitGroup
	for i, x := range all {
		wait.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			newer, err := newerImage(ctx, client, x, s.Platform.Digest(x.Name))
			if err != nil {
				out[i].Error = model.Ptr(err.Error())
			} else if newer != "" {
				out[i].Newer = &newer
			}
			out[i].Checked = model.Ptr(time.Now())
		})
	}
	wait.Wait()
	return out
}

// newerImage returns the image that should replace that of x, or nothing. running
// is the digest of what runs, if it is known.
func newerImage(ctx context.Context, c *registry.Client, x api.Container, running string) (string, error) {
	now, err := registry.Parse(x.Image)
	if err != nil {
		return "", err
	}
	if now.Tag == "" {
		return "", nil // somebody wants exactly this one
	}
	next, err := c.Newer(ctx, now, catalog.Allows(x))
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
			if list[i].Name != r.Name {
				continue
			}
			if list[i].Image != before && list[i].Image != image {
				return fail(http.StatusConflict, "The draft already has another image for the container %s", r.Name)
			}
			list[i].Image = image
			return nil
		}
		return fail(http.StatusNotFound, "The draft has no container %s", r.Name)
	})
	return api.UpdateContainer200JSONResponse(d), err
}
