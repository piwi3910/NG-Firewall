package decrypt

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestChosenAuthorityAndBack(t *testing.T) {
	m := NewManager(t.TempDir(), "")
	if err := m.Make("fw"); err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		b, err := os.ReadFile(filepath.Join(m.dir, AuthorityFile))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ours := read()
	c := model.Config{Authorities: &[]api.CertificateAuthority{{Name: "a", Type: "own"}, {Name: "b", Type: "own"}}, Decryption: &api.Decryption{}}
	model.MakeSecrets(&c)
	var p Proxy
	for _, name := range []string{"a", "b"} {
		c.Decryption.Authority = &name
		m.Running(c)
		want, _ := model.Authority((*c.Authorities)[map[string]int{"a": 0, "b": 1}[name]])
		if got, _, err := m.Authority(); err != nil || got.Name != want.Leaf.Subject.CommonName {
			t.Fatal(name, got.Name, err)
		}
		if err := p.Sign(read()); err != nil || !p.issuer.Load().ca.Equal(want.Leaf) {
			t.Error("the proxy did not take it", err)
		}
	}
	c.Decryption.Authority = nil
	m.Running(c)
	if !bytes.Equal(read(), ours) {
		t.Error("devices that trust ours have to start again")
	}
}
