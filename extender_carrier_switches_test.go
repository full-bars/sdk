//go:build !ios && !android && !js

package sdk

import (
	"testing"

	"github.com/urnetwork/connect"
)

// A disabled socket carrier is not bound or offered by the role's ports map.
func TestExtenderCarrierSwitchesOmitDisabledPorts(t *testing.T) {
	all := &deviceLocalExtender{settings: &deviceLocalExtenderSettings{
		TcpPort: 443, UdpPort: 443, DnsPort: 4053,
	}}
	ports := all.ports()
	if len(ports[443]) != 2 || len(ports[4053]) != 1 {
		t.Fatalf("all carriers ports = %v", ports)
	}

	noUdp443 := &deviceLocalExtender{settings: &deviceLocalExtenderSettings{
		TcpPort: 443, UdpPort: 443, DnsPort: 4053, DisableUdp443: true,
	}}
	ports = noUdp443.ports()
	if len(ports[443]) != 1 || ports[443][0] != connect.ExtenderConnectModeTcpTls {
		t.Fatalf("disabled udp 443 ports[443] = %v", ports[443])
	}

	noDns := &deviceLocalExtender{settings: &deviceLocalExtenderSettings{
		TcpPort: 443, UdpPort: 443, DnsPort: 4053, DisableUdp4053: true,
	}}
	if _, ok := noDns.ports()[4053]; ok {
		t.Fatalf("disabled dns carrier still binds 4053: %v", noDns.ports())
	}
}

// The device exposes a live setter that stores the carrier switches for a
// future role.
func TestDeviceLocalSetProvideExtenderCarriersStoresSettings(t *testing.T) {
	device := &DeviceLocal{settings: &DeviceLocalSettings{}}
	device.SetProvideExtenderCarriers(false, true, false, true)
	if !device.settings.DisableExtenderTcp443 || device.settings.DisableExtenderUdp443 ||
		!device.settings.DisableExtenderUdp4053 || !device.settings.ProvideExtenderDnsPrivilegedPort {
		t.Fatalf("stored settings = %+v", *device.settings)
	}
}
