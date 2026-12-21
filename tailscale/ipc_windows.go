package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"time"

	winio "github.com/Microsoft/go-winio"
)

// Windows named-pipe names cannot contain a drive letter or path separator.
// Hash the private state path so each Herdr state directory still gets its own
// control channel without exposing a local path in the pipe namespace.
func pipeName(path string) string {
	sum := sha256.Sum256([]byte(path))
	return "\\\\.\\pipe\\herdr-tailnet-" + hex.EncodeToString(sum[:16])
}

func listenControl(path string) (net.Listener, error) {
	return winio.ListenPipe(pipeName(path), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;OW)", InputBufferSize: 65536, OutputBufferSize: 65536})
}
func dialHost(path string) (net.Conn, error) {
	timeout := 3 * time.Second
	return winio.DialPipe(pipeName(path), &timeout)
}
