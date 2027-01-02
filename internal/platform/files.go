package platform

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// containerFiles has the files that the configuration gives to containers, in a directory
// for each pod. Only root gets into it, because the files can have passwords.
const containerFiles = render.PlatformDir + "/files"

// fileName names a file after its content. So a changed one is another file, which
// replaces the pod, and no program sees a file change while it reads it.
func fileName(f api.ContainerFile) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(f.Path+"\x00"+f.Text)))[:32]
}

// programs lists what runs in the pod of x.
func programs(x api.Container) []api.ContainerCompanion {
	return append([]api.ContainerCompanion{model.MainProgram(x)}, model.Companions(x)...)
}

// makeFiles writes the files of the containers in c to dir, and makes the directories for
// their data in volumes that are not there yet. Kubernetes would make those for root only,
// and then a program that runs as somebody else cannot write to them.
func makeFiles(dir, volumes string, c model.Config) error {
	for _, x := range model.Containers(c) {
		if model.Bool(x.Disabled) {
			continue
		}
		data, files := path.Join(volumes, x.Name), path.Join(dir, x.Name)
		for _, p := range programs(x) {
			for _, d := range model.List(p.Volumes) {
				if err := makeDir(volumePath(p, x.Name, data, d), p.User, p.Group); err != nil {
					return err
				}
			}
			for _, d := range model.List(p.SharedDirectories) {
				// Each of its users can run as somebody else.
				if err := makeDir(path.Join(data, sharedDir(d.Name)), nil, nil); err != nil {
					return err
				}
			}
			for _, f := range model.List(p.Files) {
				if err := writeFile(path.Join(files, fileName(f)), f.Text); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// makeDir makes at for a program that runs as user. Where only the image knows who that
// is, everybody in the pod may write. Others do not get as far as this directory.
func makeDir(at string, user, group *int) error {
	if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(at, 0o755); errors.Is(err, fs.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	if user == nil {
		return os.Chmod(at, 0o777)
	}
	gid := 0
	if group != nil {
		gid = *group
	}
	return os.Chown(at, *user, gid)
}

func writeFile(at, text string) error {
	if _, err := os.Lstat(at); err == nil {
		return nil // its name says what is in it
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(at), 0o700), os.Chmod(filepath.Dir(filepath.Dir(at)), 0o700)); err != nil {
		return err
	}
	mode := fs.FileMode(0o444)
	if strings.HasPrefix(text, "#!") {
		mode = 0o555
	}
	// A file that is there has to be whole.
	next := at + ".new"
	if err := os.WriteFile(next, []byte(text), 0o600); err != nil {
		return err
	}
	return errors.Join(os.Chmod(next, mode), os.Rename(next, at))
}

// dropFiles removes the files in dir that nothing in c uses. A pod that still stops keeps
// those that it has open.
func dropFiles(dir string, c model.Config) {
	keep := map[string]bool{}
	for _, x := range model.Containers(c) {
		for _, p := range programs(x) {
			for _, f := range model.List(p.Files) {
				keep[x.Name], keep[x.Name+"/"+fileName(f)] = true, true
			}
		}
	}
	pods, _ := os.ReadDir(dir)
	for _, p := range pods {
		if !keep[p.Name()] {
			_ = os.RemoveAll(filepath.Join(dir, p.Name()))
			continue
		}
		files, _ := os.ReadDir(filepath.Join(dir, p.Name()))
		for _, f := range files {
			if !keep[p.Name()+"/"+f.Name()] {
				_ = os.Remove(filepath.Join(dir, p.Name(), f.Name()))
			}
		}
	}
}
