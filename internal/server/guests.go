package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// UseGuests connects guest access to sign-in and the network.
func (s *Server) UseGuests(m *guests.Manager) {
	s.Guests = m
	m.Check, m.Certificate = s.auth.Check, s.certs.Issued
	m.Known = func(es []identity.Entry) { s.engine.Identities().Set("guest", es) }
	m.Neighbours = func(ctx context.Context) ([]guests.Neighbour, error) {
		seen, err := neighbours(ctx)
		var out []guests.Neighbour
		for _, n := range seen {
			mac, bad := net.ParseMAC(n.Lladdr)
			addr, wrong := netip.ParseAddr(n.Dst)
			if bad == nil && wrong == nil && len(mac) == 6 && !slices.Contains(n.State, "FAILED") {
				out = append(out, guests.Neighbour{Addr: addr, Interface: n.Dev, MAC: mac.String()})
			}
		}
		return out, err
	}
}

func guestError(err error) error {
	var refused guests.Refused
	switch {
	case errors.As(err, &refused):
		return fail(422, "%s", refused.Error())
	case errors.Is(err, fs.ErrNotExist):
		return fail(404, "There is no such image")
	case errors.Is(err, guests.ErrNotFound):
		return fail(404, "%s", sentence(err.Error()))
	case errors.Is(err, guests.ErrFull):
		return fail(409, "%s", sentence(err.Error()))
	}
	return err
}

func (s *Server) GetGuests(context.Context, api.GetGuestsRequestObject) (api.GetGuestsResponseObject, error) {
	out := s.Guests.Status()
	if len(out.Devices) > 0 {
		names := map[string]*string{}
		if ls, err := leases(); err == nil {
			for _, l := range ls {
				names[strings.ToLower(l.Mac)] = l.Hostname
			}
		}
		for i := range out.Devices {
			out.Devices[i].Hostname = names[out.Devices[i].Mac]
		}
	}
	return api.GetGuests200JSONResponse(out), nil
}

func (s *Server) EndGuest(ctx context.Context, r api.EndGuestRequestObject) (api.EndGuestResponseObject, error) {
	mac, err := net.ParseMAC(r.Mac)
	if err != nil {
		return nil, fail(422, "%q is not a hardware address", r.Mac)
	}
	from(ctx).detail = mac.String()
	return api.EndGuest204Response{}, guestError(s.Guests.End(ctx, mac.String()))
}

func (s *Server) GetVouchers(context.Context, api.GetVouchersRequestObject) (api.GetVouchersResponseObject, error) {
	return api.GetVouchers200JSONResponse(s.Guests.Vouchers()), nil
}

func (s *Server) CreateVouchers(ctx context.Context, r api.CreateVouchersRequestObject) (api.CreateVouchersResponseObject, error) {
	number := func(p *int, normal, most int, what string) (int, error) {
		n := normal
		if p != nil {
			n = *p
		}
		if n < 1 || n > most {
			return 0, fail(422, "Use 1 to %d %s", most, what)
		}
		return n, nil
	}
	count, e1 := number(r.Body.Count, 1, 500, "vouchers")
	hours, e2 := number(r.Body.Hours, 24, 8760, "hours")
	devices, e3 := number(r.Body.Devices, 1, 1000, "devices")
	days, e4 := number(r.Body.UseWithinDays, 365, 3650, "days")
	for _, err := range []error{e1, e2, e3, e4} {
		if err != nil {
			return nil, err
		}
	}
	text := strings.TrimSpace(model.Str(r.Body.Description))
	if len(text) > 200 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' }) {
		return nil, fail(422, "Use a description of up to 200 characters on one line")
	}
	c := from(ctx)
	c.detail = strings.TrimSuffix(fmt.Sprintf("%d for %d hours, %s", count, hours, text), ", ")
	out, err := s.Guests.Add(guests.Voucher{Description: text, Hours: hours, Devices: devices, CreatedBy: c.Name}, count, time.Duration(days)*24*time.Hour)
	return api.CreateVouchers200JSONResponse(out), guestError(err)
}

func (s *Server) DeleteVoucher(ctx context.Context, r api.DeleteVoucherRequestObject) (api.DeleteVoucherResponseObject, error) {
	from(ctx).detail = "ending in " + r.Code[max(0, len(r.Code)-5):]
	return api.DeleteVoucher204Response{}, guestError(s.Guests.Delete(r.Code))
}

// imageInUse reports whether the page shows an image now, or with the draft.
func (s *Server) imageInUse(name string) bool {
	return slices.Contains(model.KeptGuestImages(s.engine.View()), name) || slices.Contains(model.KeptGuestImages(s.engine.DraftConfig()), name)
}

func (s *Server) GetPortalImages(context.Context, api.GetPortalImagesRequestObject) (api.GetPortalImagesResponseObject, error) {
	l, err := s.Guests.Images()
	out := make([]api.PortalImage, len(l))
	for i, x := range l {
		out[i] = api.PortalImage{Name: x.Name, Size: x.Size, Used: s.imageInUse(x.Name)}
	}
	return api.GetPortalImages200JSONResponse(out), err
}

func (s *Server) UploadPortalImage(ctx context.Context, r api.UploadPortalImageRequestObject) (api.UploadPortalImageResponseObject, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, guests.MaxImage+1))
	if err != nil {
		return nil, err
	}
	x, err := s.Guests.AddImage(r.Params.Name, b)
	from(ctx).detail = x.Name
	return api.UploadPortalImage200JSONResponse{Name: x.Name, Size: x.Size, Used: s.imageInUse(x.Name)}, guestError(err)
}

func (s *Server) GetPortalImage(_ context.Context, r api.GetPortalImageRequestObject) (api.GetPortalImageResponseObject, error) {
	b, kind, err := s.Guests.Image(r.Name)
	if err != nil {
		return nil, guestError(err)
	}
	n, body := int64(len(b)), bytes.NewReader(b)
	switch kind {
	case "image/png":
		return api.GetPortalImage200ImagepngResponse{Body: body, ContentLength: n}, nil
	case "image/jpeg":
		return api.GetPortalImage200ImagejpegResponse{Body: body, ContentLength: n}, nil
	}
	return api.GetPortalImage200ImagewebpResponse{Body: body, ContentLength: n}, nil
}

func (s *Server) DeletePortalImage(ctx context.Context, r api.DeletePortalImageRequestObject) (api.DeletePortalImageResponseObject, error) {
	from(ctx).detail = r.Name
	if s.imageInUse(r.Name) {
		return nil, fail(409, "The login page or its draft shows %s. Take it off the page first, and commit that", r.Name)
	}
	return api.DeletePortalImage204Response{}, guestError(s.Guests.DeleteImage(r.Name))
}

func (s *Server) PreviewPortalPage(_ context.Context, r api.PreviewPortalPageRequestObject) (api.PreviewPortalPageResponseObject, error) {
	view := api.PortalPreviewRequestViewLogin
	if r.Body.View != nil {
		view = *r.Body.View
	}
	html, err := s.Guests.Preview(model.Config{GuestAccess: &r.Body.Settings}, view, model.Bool(r.Body.Editing))
	return api.PreviewPortalPage200JSONResponse{Html: html}, err
}
