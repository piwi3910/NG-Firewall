package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDeleteDataStaysInItsDirectory(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "volumes")
	for f, size := range map[string]int{"volumes/one/data/x": 10, "volumes/one/log/y": 5, "volumes/two/z": 1, "outside/w": 1} {
		p := filepath.Join(top, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A container can put links in its directories.
	if err := os.Symlink(filepath.Join(top, "outside"), filepath.Join(dir, "one/data/link")); err != nil {
		t.Fatal(err)
	}
	d, err := Data(dir)
	if err != nil || len(d) != 2 || d[0].Name != "one" || d[0].Bytes != 15 || d[1].Bytes != 1 || d[0].InUse {
		t.Errorf("%v %v", d, err)
	}
	shared := model.Config{Containers: &[]api.Container{{Name: "one", Volumes: &[]string{"/log"}, Companions: &[]api.ContainerCompanion{{Name: "db", SharedDirectories: &[]api.ContainerShare{{Name: "data", Path: "/d"}}}}}}}
	if used, _ := directoriesOf("one", []model.Config{shared}); !used["shared:data"] || !used["log"] || used["data"] {
		t.Errorf("it uses %v", used)
	}
	for _, bad := range []string{"", ".", "..", "../outside", "one/data", "none"} {
		if DeleteData(dir, bad, "") == nil || bad != "" && DeleteData(dir, "one", bad) == nil {
			t.Errorf("%q was deleted", bad)
		}
	}
	if err := DeleteData(dir, "one", ""); err != nil {
		t.Error(err)
	}
	for _, p := range []string{"outside/w", "volumes/two/z"} {
		if _, err := os.Stat(filepath.Join(top, p)); err != nil {
			t.Error(err)
		}
	}
}
