package sdk

import (
	"testing"

	"github.com/urnetwork/connect"
)

// The extender's activation and ping reports post with the same login, so they
// share what the platform said of it.
func TestDeviceLocalExtenderSharesTheTokenRefusal(t *testing.T) {
	activators := make(chan connect.ExtenderActivatorSettings, 8)
	reporters := make(chan connect.ExtenderPingReporterSettings, 8)
	fixture := newTestProvideExtenderFixture(t, func(settings *deviceLocalExtenderSettings) {
		settings.ConfigureActivator = func(settings *connect.ExtenderActivatorSettings) {
			activators <- *settings
		}
		settings.ConfigurePingReporter = func(settings *connect.ExtenderPingReporterSettings) {
			reporters <- *settings
		}
	})
	fixture.waitActivated()

	activator, reporter := <-activators, <-reporters
	if activator.TokenRefusal == nil || activator.TokenRefusal != reporter.TokenRefusal {
		t.Fatalf("refusals = %p %p, expected one", activator.TokenRefusal, reporter.TokenRefusal)
	}
	if activator.Label != "direct" || reporter.Label != "direct" {
		t.Fatalf("labels = %q %q", activator.Label, reporter.Label)
	}
}
