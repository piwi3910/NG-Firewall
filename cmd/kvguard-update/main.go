// Command kvguard-update changes which system the machine runs. The control
// service, systemd and the installer call it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
)

const usage = `Usage: kvguard-update COMMAND

In a system:
  setup [-grub=false]    prepare a new installation for updates
  disk SECOND DATA       format and use these partitions for the other system
                         and for data. SECOND is - if there is none
  entry                  tell the boot loader about the kernel of this system
  install [-start] [-all]
                         install the update that was uploaded or downloaded, in
                         the running system if that is possible. With -all also
                         newer parts of Debian, and always in the other system.
                         With -start, restart into that
  install-debian [-start]
                         install the newest parts of Debian in the other system.
                         With -start, restart into that
  install-module         install the update of a module in the running system
  check-debian           look for newer parts of Debian
  start SYSTEM           restart into another system, on trial
  synchronize            make the other system a copy of the running one
  mirror [-installing] DRIVE
                         keep everything on this drive too, which is erased
  mirror-finish          go on with that after the restart
  mirror-remove DRIVE    take a drive out of the mirror. missing is any that is gone
  volumes                add directories on the data partition that are new in this version
  boot                   early at every start: see what the boot loader did
  judge                  on trial: keep this system or go back
  graphics on|off        let drivers of graphics processors start from the next start on
  finish                 complete a new system, called inside of it

To make updates:
  key FILE               make a key
  public FILE            show the public half of a key
  pack -key FILE -version V -arch A -install P,... [-notes FILE] DIR FILE
                         with -module NAME -for V -program V for one module
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	switch command {
	case "setup":
		grub := fs.Bool("grub", true, "install the boot loader")
		_ = fs.Parse(args)
		return update.Setup(*grub)
	case "disk":
		if len(args) != 2 {
			return errors.New(usage)
		}
		return update.Disk(strings.TrimPrefix(args[0], "-"), args[1])
	case "entry":
		return update.Entry()
	case "graphics":
		if len(args) != 1 || args[0] != "on" && args[0] != "off" {
			return errors.New(usage)
		}
		return update.Graphics(args[0] == "on")
	case "finish":
		return update.Finish()
	case "boot":
		return update.Boot()
	case "volumes":
		return update.AddVolumes()
	case "judge":
		return update.Judge(ctx)
	case "install":
		start := fs.Bool("start", false, "restart into the new system")
		all := fs.Bool("all", false, "everything, in the other system")
		_ = fs.Parse(args)
		return update.Job{}.Run(func() error { return update.InstallAndStart(ctx, *start, *all) })
	case "install-debian":
		start := fs.Bool("start", false, "restart into the new system")
		_ = fs.Parse(args)
		return update.Job{}.Run(func() error { return update.InstallDebian(ctx, *start) })
	case "install-module":
		return update.Job{}.Run(func() error { return update.InstallModule(ctx) })
	case "check-debian":
		return update.CheckDebian()
	case "start":
		if len(args) != 1 {
			return errors.New(usage)
		}
		return update.Job{}.Run(func() error { return update.Start(args[0]) })
	case "synchronize":
		return update.Job{}.Run(update.Synchronize)
	case "mirror":
		installing := fs.Bool("installing", false, "in the installer, where nothing runs yet")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			return errors.New(usage)
		}
		return update.Job{}.RunDrives(func() error { return update.Mirror(fs.Arg(0), *installing) })
	case "mirror-finish":
		return update.Job{}.RunDrives(update.FinishMirror)
	case "mirror-remove":
		if len(args) != 1 {
			return errors.New(usage)
		}
		return update.Job{}.RunDrives(func() error { return update.RemoveDrive(args[0]) })
	case "key":
		if len(args) != 1 {
			return errors.New(usage)
		}
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		return os.WriteFile(args[0], []byte(base64.StdEncoding.EncodeToString(k.Seed())+"\n"), 0o600)
	case "public":
		if len(args) != 1 {
			return errors.New(usage)
		}
		k, err := readKey(args[0])
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)))
		return nil
	case "pack":
		return pack(fs, args)
	}
	return errors.New(usage)
}

func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func pack(fs *flag.FlagSet, args []string) error {
	m := update.Manifest{Built: time.Now().UTC().Truncate(time.Second)}
	key := fs.String("key", "", "file with the key")
	fs.StringVar(&m.Version, "version", "", "version of the package kvguard")
	fs.StringVar(&m.Architecture, "arch", "", "architecture")
	fs.StringVar(&m.Module, "module", "", "for an update of this module alone, such as ips")
	fs.StringVar(&m.For, "for", "", "version of the firewall that the module is for")
	fs.StringVar(&m.Program, "program", "", "version of the program in the module")
	install := fs.String("install", "kvguard", "packages that must be installed, separated by commas")
	notes := fs.String("notes", "", "file with what is new")
	_ = fs.Parse(args)
	if fs.NArg() != 2 {
		return errors.New(usage)
	}
	k, err := readKey(*key)
	if err != nil {
		return err
	}
	if *notes != "" {
		b, err := os.ReadFile(*notes)
		if err != nil {
			return err
		}
		m.Notes = strings.TrimSpace(string(b))
	}
	m.Install = strings.Split(*install, ",")
	f, err := os.Create(fs.Arg(1))
	if err != nil {
		return err
	}
	if err := errors.Join(update.Pack(f, m, fs.Arg(0), k), f.Close()); err != nil {
		return errors.Join(err, os.Remove(fs.Arg(1)))
	}
	return nil
}
