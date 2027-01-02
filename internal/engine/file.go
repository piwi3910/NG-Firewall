package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
	"github.com/azrtydxb/Kuvryn-Guard/internal/seal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// ConfigFile is the configuration as text. It is what the firewall starts
// with: a change made in it by hand is loaded at the next start.
const ConfigFile = "ngfw.conf"

const fileHeader = `# Configuration of Kuvryn Guard.
#
# Every commit writes this file again, without comments added by hand. After
# changing it, run: systemctl restart kvguardd
# A file with a mistake is kept as ngfw.conf.rejected, and the last good
# configuration stays in force. A new password can be typed as it is.
# An entry with the same uuid and another name was renamed: what uses it follows by
# itself. Leave the uuid out of a new entry.

`

func (e *Engine) writeFile(c model.Config) error {
	text, err := sealed(c, e.key)
	if err != nil {
		return err
	}
	return store.Write(e.path(ConfigFile), []byte(fileHeader+text), 0o600)
}

// CheckFile says whether this version understands the configuration in dir. It
// changes nothing.
func CheckFile(dir string) error {
	key, err := seal.Load(filepath.Join(dir, "secret.key"))
	if err != nil {
		return err
	}
	_, err = (&Engine{dir: dir, key: key}).readFile()
	return err
}

// readFile also makes missing keys, so the file has to be written afterwards.
func (e *Engine) readFile() (model.Config, error) {
	var c model.Config
	b, err := os.ReadFile(e.path(ConfigFile))
	if err != nil {
		return c, err
	}
	t, err := conf.Parse(string(b))
	if err != nil {
		return c, err
	}
	if c, err = e.fromTree(t); err != nil {
		return c, err
	}
	// A file from before the web interface had a port of its own. An edit of a later one
	// must not move the web interface by itself.
	if e.running.Version == 0 || e.running.Config.System.WebPort != nil {
		model.KeepWebPort(&c)
	}
	// A new name that somebody typed for an entry counts everywhere.
	read := model.Clone(c)
	model.Link(e.running.Config, &c)
	e.linked = !reflect.DeepEqual(read, c)
	model.MakeSecrets(&c)
	if _, err := hashPasswords(&c); err != nil {
		return c, err
	}
	if p := model.Validate(c); len(p) > 0 {
		return c, Problems(p)
	}
	return c, nil
}

// fromTree also opens sealed secrets.
func (e *Engine) fromTree(t conf.Tree) (model.Config, error) {
	err := schema.Secrets(t, func(path []string, v string) (string, error) {
		s, err := e.key.Open(v)
		if err != nil {
			return "", fmt.Errorf("%s %w", strings.Join(path, " "), err)
		}
		return s, nil
	})
	if err != nil {
		return model.Config{}, err
	}
	c, err := conf.FromTree(t)
	model.Modernize(&c)
	return c, err
}

// followFile takes over changes made in the file while the service was down.
func (e *Engine) followFile() error {
	c, err := e.readFile()
	if errors.Is(err, fs.ErrNotExist) {
		return e.writeFile(e.running.Config)
	}
	if err == nil && len(model.Diff(e.running.Config, c)) == 0 {
		if e.linked {
			// From before entries had a uuid. Whoever edits the file next needs them there.
			return e.writeFile(e.running.Config)
		}
		return nil
	}
	if err == nil {
		_, err = e.check(context.Background(), c)
	}
	if err != nil {
		slog.Error("the configuration file was refused", "error", err)
		e.state.Notice = fmt.Sprintf("%s was refused and kept as %s.rejected. The last good configuration is in force. %s", ConfigFile, ConfigFile, err)
		if err := os.Rename(e.path(ConfigFile), e.path(ConfigFile+".rejected")); err != nil {
			return err
		}
		return errors.Join(e.writeFile(e.running.Config), e.saveState())
	}
	next := version{
		Version: e.state.Last + 1, Base: e.running.Version, Time: time.Now(),
		User: "file", Comment: "Changed in " + ConfigFile, Config: c,
	}
	untouched := len(model.Diff(e.running.Config, e.draft.Config)) == 0
	e.state = state{Current: next.Version, Last: next.Version}
	if err := errors.Join(e.writeVersion(next), e.saveState()); err != nil {
		return err
	}
	given := model.Renames(e.running.Config, c)
	e.objects.Rename(given)
	e.undone = append(e.undone, given...)
	e.running = next
	// Passwords that were typed into the file must not stay readable there.
	if err := e.writeFile(c); err != nil {
		return err
	}
	slog.Info("loaded the changed configuration file", "version", next.Version)
	if untouched {
		return e.saveDraft(c)
	}
	return nil
}
