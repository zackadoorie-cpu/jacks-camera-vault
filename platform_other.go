//go:build !windows

package main

import (
	"os/exec"
	"errors"
)

func hide(c *exec.Cmd)               {}
func openDashboard(url string) error { return exec.Command("xdg-open", url).Start() }

func launchUpdate(path string) error { return errors.New("In-app installation is available only on Windows") }
