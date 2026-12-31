//go:build !js

package sdk

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/gossip"
)

type nodeDialTestConn struct {
	written int
	closed  bool
}

func (self *nodeDialTestConn) Read(b []byte) (int, error) { return 0, io.EOF }
func (self *nodeDialTestConn) Write(b []byte) (int, error) {
	self.written += len(b)
	return len(b), nil
}
func (self *nodeDialTestConn) Close() error                       { self.closed = true; return nil }
func (self *nodeDialTestConn) LocalAddr() net.Addr                { return nodeDialTestAddr{} }
func (self *nodeDialTestConn) RemoteAddr() net.Addr               { return nodeDialTestAddr{} }
func (self *nodeDialTestConn) SetDeadline(t time.Time) error      { return nil }
func (self *nodeDialTestConn) SetReadDeadline(t time.Time) error  { return nil }
func (self *nodeDialTestConn) SetWriteDeadline(t time.Time) error { return nil }

type nodeDialTestAddr struct{}

func (nodeDialTestAddr) Network() string { return "tcp" }
func (nodeDialTestAddr) String() string  { return "test" }

type nodeCountedConn struct {
	net.Conn
	read  *int
	write *int
}

func (self *nodeCountedConn) Read(b []byte) (int, error) {
	n, err := self.Conn.Read(b)
	*self.read += n
	return n, err
}

func (self *nodeCountedConn) Write(b []byte) (int, error) {
	n, err := self.Conn.Write(b)
	*self.write += n
	return n, err
}

// The node gets the space's shared ConnectSettings with nil hook, untouched.
// With a hook installed the node gets its own copy with ConnWrapper composed
// over any existing wrapper, so its dials are counted while the space's shared
// settings and every other dial of the space stay unwrapped.
func TestSpaceExtenderNodeSettingsWrapsNodeDialsOnly(t *testing.T) {
	previous := SetExtenderNodeConnWrapper(nil)
	t.Cleanup(func() { SetExtenderNodeConnWrapper(previous) })

	strategySettings := connect.DefaultClientStrategySettings()
	var sharedDials int
	strategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			sharedDials++
			return &nodeDialTestConn{}, nil
		},
	}
	var existingWrapperCalls int
	strategySettings.ConnectSettings.ConnWrapper = func(conn net.Conn) net.Conn {
		existingWrapperCalls++
		return conn
	}
	settings := func() *gossip.NodeSettings {
		return spaceExtenderNodeSettings(
			NewNetworkSpaceKey("space.example", "main"),
			&NetworkSpaceValues{},
			gossip.NodeRoleMember,
			nil,
			nil,
			nil,
			nil,
			strategySettings,
			nil,
		)
	}

	// nil hook: the node shares the space's settings exactly, as before
	unhooked := settings()
	if unhooked.ConnectSettings != &strategySettings.ConnectSettings {
		t.Fatal("with no hook the node did not share the space's ConnectSettings")
	}
	if _, err := unhooked.ConnectSettings.DialContext(context.Background(), "tcp", "192.0.2.1:443"); err != nil {
		t.Fatal(err)
	}
	if existingWrapperCalls != 1 {
		t.Fatalf("existing wrapper calls = %d, want 1", existingWrapperCalls)
	}

	// a hook wraps only the node's copy
	var hookCalls, hookRead, hookWrite int
	SetExtenderNodeConnWrapper(func(conn net.Conn) net.Conn {
		hookCalls++
		return &nodeCountedConn{Conn: conn, read: &hookRead, write: &hookWrite}
	})
	hooked := settings()
	if hooked.ConnectSettings == &strategySettings.ConnectSettings {
		t.Fatal("the node was handed the space's shared ConnectSettings instead of a copy")
	}
	if strategySettings.ConnectSettings.ConnWrapper == nil {
		t.Fatal("the hook removed the space's own ConnWrapper")
	}
	if hooked.ConnectSettings.DialContextSettings != strategySettings.ConnectSettings.DialContextSettings {
		t.Fatal("the node's copied settings lost the space's DialContextSettings")
	}

	// other space traffic: the shared settings dial is not wrapped by the hook
	sharedConn, err := strategySettings.ConnectSettings.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if hookCalls != 0 {
		t.Fatalf("the hook wrapped other space traffic (%d calls)", hookCalls)
	}
	if _, err := sharedConn.Write([]byte("other")); err != nil {
		t.Fatal(err)
	}
	if hookWrite != 0 {
		t.Fatalf("other space traffic counted %d bytes", hookWrite)
	}

	// the node's dial is wrapped, and both wrappers run
	nodeConn, err := hooked.ConnectSettings.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if hookCalls != 1 {
		t.Fatalf("the hook saw %d node dials, want 1", hookCalls)
	}
	if existingWrapperCalls != 3 {
		t.Fatalf("existing wrapper calls = %d, want 3 (one no-hook dial, one shared dial, one node dial)", existingWrapperCalls)
	}
	if _, err := nodeConn.Write([]byte("gossip bytes")); err != nil {
		t.Fatal(err)
	}
	if hookWrite != len("gossip bytes") {
		t.Fatalf("the node dial counted %d written bytes, want %d", hookWrite, len("gossip bytes"))
	}
	if sharedDials != 3 {
		t.Fatalf("dial count = %d, want 3", sharedDials)
	}
}

// With no existing wrapper on the space settings, the node's copy carries the
// hook alone and the shared settings stay with no wrapper at all.
func TestSpaceExtenderNodeSettingsHookWithoutExistingWrapper(t *testing.T) {
	previous := SetExtenderNodeConnWrapper(nil)
	t.Cleanup(func() { SetExtenderNodeConnWrapper(previous) })

	strategySettings := connect.DefaultClientStrategySettings()
	strategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return &nodeDialTestConn{}, nil
		},
	}
	var hookCalls int
	SetExtenderNodeConnWrapper(func(conn net.Conn) net.Conn {
		hookCalls++
		return conn
	})
	nodeSettings := spaceExtenderNodeSettings(
		NewNetworkSpaceKey("space.example", "main"),
		&NetworkSpaceValues{},
		gossip.NodeRoleExtender,
		nil,
		nil,
		nil,
		nil,
		strategySettings,
		nil,
	)
	if strategySettings.ConnectSettings.ConnWrapper != nil {
		t.Fatal("the hook set ConnWrapper on the space's shared settings")
	}
	if nodeSettings.ConnectSettings == &strategySettings.ConnectSettings {
		t.Fatal("the node did not get its own copy")
	}
	if nodeSettings.ConnectSettings.ConnWrapper == nil {
		t.Fatal("the node's copy carries no ConnWrapper")
	}
	if _, err := nodeSettings.ConnectSettings.DialContext(context.Background(), "tcp", "192.0.2.1:443"); err != nil {
		t.Fatal(err)
	}
	if hookCalls != 1 {
		t.Fatalf("the hook saw %d dials, want 1", hookCalls)
	}
}
