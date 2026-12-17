//go:build windows

package android

import (
	"errors"
	"os/exec"
)

func setSession(*exec.Cmd) {}

func pidAlive(int) bool { return false }

func groupStop(int) error {
	return errors.New("the Android Emulator driver is not supported on Windows")
}

func groupCont(int) {}

func groupTerm(int) {}

func groupKill(int) {}
