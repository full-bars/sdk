package sdk

import (
	"testing"

	"github.com/urnetwork/connect"
)

// The device packet stats carry the IPv6 share of the remote billable bytes
// through both the flat copy and the combined accumulator, so the IPv4 part
// stays the total minus the IPv6 part.
func TestPacketStatsFamilySplitSurvivesCopyAndCombine(t *testing.T) {
	flat := packetStatsFlatFromConnect(&connect.PacketStats{
		RemoteIngressPacketCount: 2,
		RemoteIngressByteCount:   70,
		RemoteIngressByteCountV6: 40,
		RemoteEgressPacketCount:  1,
		RemoteEgressByteCount:    50,
		RemoteEgressByteCountV6:  50,
	})
	if flat.RemoteIngressByteCount != 70 || flat.RemoteIngressByteCountV6 != 40 {
		t.Fatalf("flat ingress %d bytes (v6 %d), want 70 and 40", flat.RemoteIngressByteCount, flat.RemoteIngressByteCountV6)
	}
	if v4 := flat.RemoteIngressByteCount - flat.RemoteIngressByteCountV6; v4 != 30 {
		t.Fatalf("flat ingress v4 (total minus v6) %d bytes, want 30", v4)
	}
	if flat.RemoteEgressByteCount != 50 || flat.RemoteEgressByteCountV6 != 50 {
		t.Fatalf("flat egress %d bytes (v6 %d), want 50 and 50", flat.RemoteEgressByteCount, flat.RemoteEgressByteCountV6)
	}

	out := connect.PacketStats{
		RemoteIngressByteCount:   100,
		RemoteIngressByteCountV6: 60,
		RemoteEgressByteCount:    10,
		RemoteEgressByteCountV6:  10,
	}
	addConnectPacketStats(&out, &connect.PacketStats{
		RemoteIngressByteCount:   20,
		RemoteIngressByteCountV6: 20,
		RemoteEgressByteCount:    5,
		RemoteEgressByteCountV6:  0,
	})
	if out.RemoteIngressByteCount != 120 || out.RemoteIngressByteCountV6 != 80 {
		t.Fatalf("combined ingress %d bytes (v6 %d), want 120 and 80", out.RemoteIngressByteCount, out.RemoteIngressByteCountV6)
	}
	if out.RemoteEgressByteCount != 15 || out.RemoteEgressByteCountV6 != 10 {
		t.Fatalf("combined egress %d bytes (v6 %d), want 15 and 10", out.RemoteEgressByteCount, out.RemoteEgressByteCountV6)
	}
	if v4 := out.RemoteIngressByteCount - out.RemoteIngressByteCountV6; v4 != 40 {
		t.Fatalf("combined ingress v4 (total minus v6) %d bytes, want 40", v4)
	}
}
