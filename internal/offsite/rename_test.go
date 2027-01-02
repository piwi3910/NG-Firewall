package offsite

import (
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestANewNameIsNoOtherPlace(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "backups.json"), nil)
	p := api.BackupPlace{Name: "nas", Server: model.Ptr("nas.example.com")}
	m.state.Records["nas"] = &record{Settings: hash(p), Version: 7}
	m.Renamed([]model.Renamed{{Collection: "backups", From: "nas", To: "store"}})
	p.Name = "store"
	if r := m.state.Records["store"]; r == nil || r.Version != 7 || r.Settings != hash(p) {
		t.Errorf("%+v", r)
	}
}
