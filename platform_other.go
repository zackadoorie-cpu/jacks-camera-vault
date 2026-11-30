//go:build !windows

package main

import (
	"os/exec"
)

func hide(c *exec.Cmd)               {}
func openDashboard(url string) error { return exec.Command("xdg-open", url).Start() }
