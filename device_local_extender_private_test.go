//go:build !ios && !android && !js

package sdk

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/gossip"
)

// Records the role's private-mode line so a test has a deterministic barrier
// for the branch that decides whether public activation starts.
type testPrivateExtenderLogger struct {
	connect.Logger
	stateLock   sync.Mutex
	privateMode chan struct{}
	once        sync.Once
}

func newTestPrivateExtenderLogger() *testPrivateExtenderLogger {
	return &testPrivateExtenderLogger{
		Logger:      connect.NewNoopLogger(),
		privateMode: make(chan struct{}),
	}
}

func (self *testPrivateExtenderLogger) Infof(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if strings.Contains(line, "private mode: public activation and discovery are skipped") {
		self.once.Do(func() { close(self.privateMode) })
	}
}

// A private extender (shared secrets configured) behaves as 3.23-fix does: it
// skips public activation, joins no gossip mesh, refuses the gossip and feed
// services, and attaches no webrtc answerer. Only the secret-protected server
// keeps listening.
func TestDeviceLocalProviderExtenderPrivateSkipsPublicSurface(t *testing.T) {
	logger := newTestPrivateExtenderLogger()
	privateSetting := make(chan bool, 1)
	fixture := newTestProvideExtenderFixtureWithOptions(t, &testProvideExtenderFixtureOptions{
		webRtc: true,
		configureDevice: func(settings *DeviceLocalSettings) {
			settings.ProvideExtenderPrivate = true
		},
		configure: func(settings *deviceLocalExtenderSettings) {
			select {
			case privateSetting <- settings.Private:
			default:
			}
			settings.Log = logger
		},
	})
	if private := <-privateSetting; !private {
		t.Fatal("the provider did not pass ProvideExtenderPrivate to the role")
	}

	select {
	case <-logger.privateMode:
	case <-time.After(60 * time.Second):
		t.Fatal("the role never reached the private-mode branch")
	}

	extender := fixture.extender()
	if extender == nil {
		t.Fatal("the private role is not running")
	}
	if activator := extender.currentActivator(); activator != nil {
		t.Fatal("a private extender started a public activation loop")
	}
	if extender.gossipNodeRuns() {
		t.Fatal("a private extender runs a gossip node")
	}
	if extenderNode := fixture.networkSpace.getExtenderNode(); extenderNode != nil && extenderNode.role() == gossip.NodeRoleExtender {
		t.Fatalf("a private extender joined the gossip mesh in role %q", extenderNode.role())
	}
	serverSettings := extender.serverSettings(extender.gossipNodeRuns())
	if serverSettings.GossipConnHandler != nil {
		t.Fatal("a private extender did not refuse the gossip service")
	}
	if serverSettings.FeedConnHandler != nil {
		t.Fatal("a private extender did not refuse the feed service")
	}
	providerManager := fixture.device.provider.Client().WebRtcManager()
	if providerManager.HasExtenderCarrierAnswerer() {
		t.Fatal("a private extender installed a webrtc answerer")
	}
	status := fixture.waitStatus("private role listening", func(status *ExtenderProvideStatus) bool {
		return status.Enabled && status.Listening
	})
	if status.WebRtcCarrier || status.ActivatedV4 || status.ActivatedV6 {
		t.Fatalf("private status = %+v, expected listening with no activation or webrtc carrier", status)
	}
	fixture.operator.stateLock.Lock()
	posts := fixture.operator.postCounts[4] + fixture.operator.postCounts[6]
	fixture.operator.stateLock.Unlock()
	if posts != 0 {
		t.Fatalf("a private extender posted %d public activations", posts)
	}
	select {
	case <-fixture.operator.hellos:
		t.Fatal("a private extender posted a public address check")
	default:
	}
}
