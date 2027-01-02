package storage

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// Trial connects to a profile and disconnects again. It runs in a unit and a mount
// namespace of its own, so that nothing stays behind when the NAS hangs halfway.
func Trial(ctx context.Context, p Profile) (Verdict, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	in, err := json.Marshal(p)
	if err != nil {
		return Verdict{}, err
	}
	// The settings have passwords, so they do not go on the command line.
	cmd := exec.CommandContext(ctx, "systemd-run", "--pipe", "--wait", "--collect", "--quiet", "-p", "PrivateMounts=yes", "-p", "RuntimeMaxSec=45", Program, "test")
	cmd.Stdin = bytes.NewReader(in)
	var out, problem bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &problem
	err = cmd.Run()
	var v Verdict
	if json.Unmarshal(out.Bytes(), &v) == nil && v.Message != "" {
		return v, nil
	}
	if err == nil {
		err = errors.New("no answer")
	}
	return Verdict{Message: "The storage system did not answer in time: " + cmp.Or(strings.TrimSpace(problem.String()), err.Error())}, nil
}
