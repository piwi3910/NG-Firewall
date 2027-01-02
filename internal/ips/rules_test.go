package ips

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const rules = `# a comment
alert http any any -> any any (msg:"one"; sid:1; metadata:signature_severity Major;)
alert http any any -> any any (msg:"two"; sid:2; metadata:signature_severity Informational;)
#alert http any any -> any any (msg:"off"; sid:3;)
alert tcp any any -> any any (msg:"by class"; classtype:trojan-activity; sid:4;)
alert tcp any any -> any any (msg:"own class"; classtype:own; sid:5;)
alert tcp any any -> any any (msg:"quiet"; flowbits:set,x; flowbits:noalert; sid:6; metadata:signature_severity Major;)
drop tcp any any -> any any (msg:"drops"; sid:7;)
alert tcp any any -> any any (msg:"runs code"; lua:x.lua; sid:8;)
alert tcp any any -> any any (msg:"twice"; sid:1;)
pass tcp any any -> any any (msg:"pass"; sid:9;)
`

func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for n, s := range files {
		if err := w.WriteHeader(&tar.Header{Name: n, Size: int64(len(s)), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(s))
	}
	_ = w.Close()
	_ = z.Close()
	return b.Bytes()
}

func TestBuild(t *testing.T) {
	file := archive(t, map[string]string{"rules/x.rules": rules, "rules/classification.config": "config classification: own,Our own,1\n", "rules/README": "alert me"})
	for name, c := range map[string]struct {
		settings api.Ips
		blocked  string // sids that stop traffic
		absent   string
	}{
		"usual":     {api.Ips{}, "1 4 5 7", "3 8"},
		"critical":  {api.Ips{BlockSeverity: model.Ptr(api.IpsBlockSeverityCritical)}, "7", "3 8"},
		"exception": {api.Ips{Exceptions: &[]api.IpsException{{Signature: "1", Action: api.IpsExceptionActionDetect}, {Signature: "2", Action: api.IpsExceptionActionBlock}, {Signature: "4", Action: api.IpsExceptionActionIgnore}}}, "2 5 7", "3 4 8"},
	} {
		t.Run(name, func(t *testing.T) {
			s := model.IpsSettings(model.Config{Ips: &c.settings})
			b, err := build(s, model.AllIpsModes, func(string) ([]byte, error) { return file, nil })
			if err != nil {
				t.Fatal(err)
			}
			find := func(mode api.IpsMode, sid string) string {
				for l := range strings.Lines(b.rules[mode].String()) {
					if strings.Contains(l, "sid:"+sid+";") {
						return strings.Fields(l)[0]
					}
				}
				return ""
			}
			for _, sid := range strings.Fields("1 2 3 4 5 6 7 8 9") {
				got := find(api.IpsModeBlock, sid)
				if want := strings.Contains(c.blocked, sid); (got == "drop") != want {
					t.Errorf("signature %s: %q", sid, got)
				}
				if want := strings.Contains(c.absent, sid); (got == "") != want {
					t.Errorf("signature %s: %q", sid, got)
				}
				if find(api.IpsModeDetect, sid) == "drop" {
					t.Errorf("signature %s stops traffic in detect mode", sid)
				}
			}
			if n := len(strings.Fields(c.blocked)); b.blocking[api.IpsModeBlock] != n {
				t.Errorf("counted %d that block", b.blocking[api.IpsModeBlock])
			}
			if !strings.Contains(b.classes, "Our own") {
				t.Error("the classes of the source are missing")
			}
		})
	}
}
