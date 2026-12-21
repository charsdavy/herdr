//go:build !windows

package main

import (
	"net"
	"os"
	"time"
)

func listenControl(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}
func dialHost(path string) (net.Conn, error) { return net.DialTimeout("unix", path, 3*time.Second) }
