// Command kvguard-docs writes the pages of the documentation that follow from the
// code: all commands and all settings.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/azrtydxb/Kuvryn-Guard/internal/cli"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: kvguard-docs <directory>")
		os.Exit(2)
	}
	for name, write := range map[string]func(io.Writer){"commands.md": cli.WriteCommands, "settings.md": cli.WriteSettings} {
		var b bytes.Buffer
		write(&b)
		if err := os.WriteFile(filepath.Join(os.Args[1], name), b.Bytes(), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
