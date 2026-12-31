package sdk

import (
	"net"
	"sync"
)

// extender_node_conn_wrapper.go — an optional hook for the connections a
// space's extender gossip node dials.
//
// The node dials its operator link and every extender carrier through the
// space's ConnectSettings. A host that counts the node's traffic (a provider
// separating gossip from its other work) sets a wrapper here; the node gets a
// copy of the space's ConnectSettings with that wrapper, so the shared settings
// and every other dial of the space are unchanged. Nil, the default, leaves
// every dial exactly as it was.

var extenderNodeConnWrapperState struct {
	sync.RWMutex
	wrap func(net.Conn) net.Conn
}

// SetExtenderNodeConnWrapper sets an optional wrapper for every connection a
// space's extender gossip node dials. It returns the previous wrapper, so a
// caller can restore it. Nil removes the wrapper and is a no-op, the default.
func SetExtenderNodeConnWrapper(wrap func(conn net.Conn) net.Conn) func(conn net.Conn) net.Conn {
	extenderNodeConnWrapperState.Lock()
	defer extenderNodeConnWrapperState.Unlock()
	previous := extenderNodeConnWrapperState.wrap
	extenderNodeConnWrapperState.wrap = wrap
	return previous
}

func extenderNodeConnWrapper() func(conn net.Conn) net.Conn {
	extenderNodeConnWrapperState.RLock()
	defer extenderNodeConnWrapperState.RUnlock()
	return extenderNodeConnWrapperState.wrap
}
