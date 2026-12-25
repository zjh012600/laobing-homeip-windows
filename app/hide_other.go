//go:build !windows

package main

import "os/exec"

func hideWindow(c *exec.Cmd) {}

func killProcessTree(c *exec.Cmd) {
	if c.Process != nil {
		c.Process.Kill()
	}
}
