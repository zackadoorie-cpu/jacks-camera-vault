//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func launchUpdate(path string) error {
	c := exec.Command(path)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000010}
	if err := c.Start(); err != nil { return err }
	_ = c.Process.Release()
	return nil
}
func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
func openDashboard(url string) error {
	for _, root := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LOCALAPPDATA")} {
		if root == "" {
			continue
		}
		p := filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, e := os.Stat(p); e == nil {
			if e := exec.Command(p, "--app="+url).Start(); e == nil {
				return nil
			}
		}
	}
	c := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	hide(c)
	return c.Start()
}
