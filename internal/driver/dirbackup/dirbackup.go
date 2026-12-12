// Package dirbackup backs up devices whose whole state is one host
// directory bind mounted into a Docker container (docker-qemu disks, redroid
// /data): the container is frozen while the directory is copied.
package dirbackup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/finn-freitag/tb-agent/internal/dockerapi"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
)

// Docker is the subset of the Docker client used here.
type Docker interface {
	InspectContainer(ctx context.Context, id string) (*dockerapi.ContainerInfo, error)
	PauseContainer(ctx context.Context, id string) error
	UnpauseContainer(ctx context.Context, id string) error
	KillContainer(ctx context.Context, id string) error
}

func filesDir(b driver.Backup) string { return filepath.Join(b.Dir, "files") }

// Create copies dir into the backup. A running container is paused
// (frozen) during the copy, so the copy is consistent like after a power
// cut, and resumed afterwards.
func Create(ctx context.Context, docker Docker, container, dir string, b driver.Backup, progress func(string)) error {
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("device storage: %w", err)
	}
	ci, err := docker.InspectContainer(ctx, container)
	if err != nil && !errors.Is(err, dockerapi.ErrNotFound) {
		return err
	}
	if ci != nil && ci.State.Running && ci.State.Status != "paused" {
		progress("Pausing device")
		if err := docker.PauseContainer(ctx, ci.ID); err != nil {
			return fmt.Errorf("pause device: %w", err)
		}
		defer func() {
			if err := docker.UnpauseContainer(context.WithoutCancel(ctx), ci.ID); err != nil && !errors.Is(err, dockerapi.ErrNotFound) {
				progress("Could not resume device: " + err.Error())
			}
		}()
	}
	return fsutil.CopyTree(dir, filesDir(b), copyProgress(dir, "Copying", progress))
}

// Restore kills the container and replaces dir with the backup's copy. The
// caller starts the container again.
func Restore(ctx context.Context, docker Docker, container, dir string, b driver.Backup, progress func(string)) error {
	src := filesDir(b)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("backup data: %w", err)
	}
	ci, err := docker.InspectContainer(ctx, container)
	if err != nil && !errors.Is(err, dockerapi.ErrNotFound) {
		return err
	}
	if ci != nil {
		progress("Powering off")
		if ci.State.Status == "paused" {
			_ = docker.UnpauseContainer(ctx, ci.ID)
		}
		if err := docker.KillContainer(ctx, ci.ID); err != nil {
			return fmt.Errorf("power off: %w", err)
		}
		// Wait until it is down so nothing writes into dir any more.
		for i := 0; i < 60; i++ {
			ci, err := docker.InspectContainer(ctx, container)
			if err != nil || !ci.State.Running {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	return fsutil.ReplaceTree(src, dir, copyProgress(src, "Restoring backup", progress))
}

func copyProgress(src, verb string, progress func(string)) func(int64) {
	total := max(fsutil.Usage(src), 1)
	last := time.Time{}
	return func(done int64) {
		if time.Since(last) < 2*time.Second {
			return
		}
		last = time.Now()
		progress(fmt.Sprintf("%s (%d%%)", verb, min(done*100/total, 99)))
	}
}
