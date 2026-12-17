package android

import (
	"io"
	"net"
	"sync"
)

// forwarders serve adb of offline emulator devices: those run in their own
// network namespace (no interfaces but loopback, so no network at all), and
// the agent reaches the emulator's loopback adb port through a listener on
// the host's 127.0.0.1 that dials inside the namespace (dialInNetns).
type forwarders struct {
	mu sync.Mutex
	m  map[string]*forwarder
}

type forwarder struct {
	pid    int
	target string
	ln     net.Listener
}

func newForwarders() *forwarders { return &forwarders{m: map[string]*forwarder{}} }

// endpoint returns the host address forwarding to target inside the network
// namespace of process pid, starting the forwarder if needed.
func (f *forwarders) endpoint(id string, pid int, target string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fw := f.m[id]; fw != nil {
		if fw.pid == pid && fw.target == target {
			return fw.ln.Addr().String(), nil
		}
		fw.ln.Close()
		delete(f.m, id)
	}
	ns, err := openNetns(pid)
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ns.Close()
		return "", err
	}
	fw := &forwarder{pid: pid, target: target, ln: ln}
	f.m[id] = fw
	go func() {
		defer ns.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := dialInNetns(ns, target)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { io.Copy(up, c); closeWrite(up) }()
				io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), nil
}

func (f *forwarders) close(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fw := f.m[id]; fw != nil {
		fw.ln.Close()
		delete(f.m, id)
	}
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
