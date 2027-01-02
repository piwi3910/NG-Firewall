package server

import (
	"context"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The places that use a certificate are those that people know, not the parts
// that this software makes from a policy.
func TestWhereCertificatesAreUsed(t *testing.T) {
	s, _, _ := newServer(t)
	_, err := s.engine.Change(context.Background(), "test", "", 0, func(c *model.Config) error {
		c.Certificates = &[]api.Certificate{{Name: "nas", Domains: []string{"nas.example.com"}, Challenge: api.CertificateChallengeSelfSigned}}
		c.ServerPools = &[]api.ServerPool{{Name: "nas", Servers: []api.PublishedServer{{Name: "one", Address: "192.168.1.10", Port: 8080}}}}
		c.Policies = append(c.Policies, api.Policy{Name: "nas", From: "outside", Services: &[]string{"https"}, Action: api.PolicyActionAllow,
			SendTo: &api.SendTo{Pool: model.Ptr("nas"), Certificate: model.Ptr("nas"), HostNames: &[]string{"nas.example.com"}}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.certs.Running(s.engine.Effective())
	r, err := s.GetCertificates(context.Background(), api.GetCertificatesRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.(api.GetCertificates200JSONResponse); len(got) != 1 || !slices.Equal(*got[0].UsedIn, []string{"policies nas sendTo certificate"}) {
		t.Fatalf("%+v %v", got, *got[0].UsedIn)
	}
}
