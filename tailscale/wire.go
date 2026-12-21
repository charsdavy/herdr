// The local management and tailnet protocols have distinct request types.
// A network peer can never name a socket, modify a grant, or start a login.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	version     = "herdr.tailnet.v1"
	port        = "49327"
	maxFrame    = 8192
	handshake   = 5 * time.Second
	pairTimeout = 90 * time.Second
)

type request struct {
	Version string   `json:"version"`
	Op      string   `json:"op"`
	ID      string   `json:"id,omitempty"`
	Socket  string   `json:"socket,omitempty"`
	Session string   `json:"session,omitempty"`
	Binding *binding `json:"binding,omitempty"`
}
type wireRequest struct {
	Version string `json:"version"`
	Op      string `json:"op"`
	Share   string `json:"share,omitempty"`
}
type binding struct {
	Owner string `json:"owner"`
	Peer  string `json:"peer"`
	Share string `json:"share"`
}
type device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	OS   string `json:"os"`
}
type prompt struct {
	Device  device `json:"device"`
	ID      string `json:"id"`
	Code    string `json:"code"`
	Expires int64  `json:"expires"`
}
type reply struct {
	Version  string   `json:"version"`
	Error    string   `json:"error,omitempty"`
	State    string   `json:"state,omitempty"`
	Login    string   `json:"login,omitempty"`
	Self     *device  `json:"self,omitempty"`
	Devices  []device `json:"devices,omitempty"`
	Requests []prompt `json:"requests,omitempty"`
	Code     string   `json:"code,omitempty"`
	Session  string   `json:"session,omitempty"`
	Share    string   `json:"share,omitempty"`
	Binding  *binding `json:"binding,omitempty"`
}

func send(w io.Writer, r reply) error {
	r.Version = version
	return writeFrame(w, r, 1<<20)
}

func writeFrame(w io.Writer, v any, limit int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > limit {
		return errors.New("frame too large")
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	_, err = io.Copy(w, bytes.NewReader(append(frame, b...)))
	return err
}
func readFrame(r io.Reader, v any) error {
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return err
	}
	if size == 0 || size > maxFrame {
		return errors.New("invalid frame size")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
