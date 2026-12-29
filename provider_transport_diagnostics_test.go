package sdk

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// gomobile's gobind binds only basic types except uint, uint16, uint32,
// uint64 and uintptr, byte slices and pointers to named package types as
// exported struct fields. The accessor's snapshot types must use only those
// forms, or gobind skips the fields and mobile hosts lose the values.
func TestProviderTransportDiagnosticsGomobileSupportedFields(t *testing.T) {
	pkgPath := reflect.TypeOf(ProviderTransportDiagnostics{}).PkgPath()
	var supportedType func(reflect.Type) bool
	supportedType = func(candidate reflect.Type) bool {
		switch candidate.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Uint8, reflect.Int16, reflect.Int32,
			reflect.Int64, reflect.Float32, reflect.Float64, reflect.String:
			return true
		case reflect.Slice:
			return candidate.Elem().Kind() == reflect.Uint8
		case reflect.Pointer:
			element := candidate.Elem()
			return element.Kind() == reflect.Struct && element.Name() != "" && element.PkgPath() == pkgPath
		}
		return false
	}
	seen := map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(candidate reflect.Type) {
		if seen[candidate] {
			return
		}
		seen[candidate] = true
		for index := 0; index < candidate.NumField(); index++ {
			field := candidate.Field(index)
			if field.PkgPath != "" {
				continue
			}
			if !supportedType(field.Type) {
				t.Errorf("%s.%s type %s is not gomobile-safe", candidate.Name(), field.Name, field.Type)
			}
			switch {
			case field.Type.Kind() == reflect.Struct:
				check(field.Type)
			case field.Type.Kind() == reflect.Pointer && field.Type.Elem().Kind() == reflect.Struct:
				check(field.Type.Elem())
			}
		}
	}
	for _, candidate := range []reflect.Type{
		reflect.TypeOf(ProviderTransportDiagnostics{}),
		reflect.TypeOf(ProviderPQECurve{}),
	} {
		check(candidate)
	}
}

// The provider's H1 stats collectors are installed on the platform transport
// settings the provider builds, and the provider accessor reads them.
func TestProviderTransportDiagnosticsPlatformSettingsWire(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	device, _ := testing_newBlockDevice(ctx, t, true)
	defer device.Close()

	device.stateLock.Lock()
	provider := device.provider
	device.stateLock.Unlock()
	if provider == nil {
		t.Fatal("device with AllowProvider has no provider")
	}
	settings := provider.platformTransportSettings
	if settings == nil {
		t.Fatal("provider has no platform transport settings")
	}
	if settings.H1ConnectionStats != &provider.h1ConnectionStats {
		t.Fatal("platform transport settings do not share the provider H1 connection stats")
	}
	if settings.H1PlusStats != &provider.h1PlusStats {
		t.Fatal("platform transport settings do not share the provider H1 plus stats")
	}

	wireProvider := &deviceLocalProvider{}
	wireSettings := connect.DefaultPlatformTransportSettings()
	wireProvider.attachPlatformTransportStats(wireSettings)
	if wireSettings.H1ConnectionStats != &wireProvider.h1ConnectionStats ||
		wireSettings.H1PlusStats != &wireProvider.h1PlusStats {
		t.Fatal("provider stats attach did not install both H1 collectors")
	}
	connect.RecordH1PlusSelection(wireSettings.H1PlusStats, 20*time.Millisecond, context.DeadlineExceeded)

	diagnostics := wireProvider.providerTransportDiagnostics()
	if diagnostics.H1PlusUpgrade.Attempts != 1 ||
		diagnostics.H1PlusUpgrade.Failures != 1 ||
		diagnostics.H1PlusUpgrade.LastErrorClass != "timeout" {
		t.Fatalf("H1 plus upgrade = %+v, want one timeout failure", diagnostics.H1PlusUpgrade)
	}
	if diagnostics.H1WebSocketUpgrade.Attempts != 0 ||
		diagnostics.H1WebSocketUpgrade.Failures != 0 ||
		diagnostics.H1WebSocketUpgrade.LastErrorClass != "" {
		t.Fatalf("H1 WebSocket upgrade = %+v, want zero", diagnostics.H1WebSocketUpgrade)
	}
}

// The provider registers its encryption manager so the PQE totals include it,
// and retires it on close so the totals keep its lifetime counts.
func TestProviderTransportDiagnosticsRegistersAndRetiresManager(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device, _ := testing_newBlockDevice(ctx, t, true)
	defer device.Close()
	device.stateLock.Lock()
	provider := device.provider
	device.stateLock.Unlock()
	if provider == nil || provider.client == nil {
		t.Fatal("device with AllowProvider has no provider client")
	}
	manager := provider.client.EncryptionSessionManager()
	if manager == nil {
		t.Fatal("provider client has no encryption session manager")
	}
	if !providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager was not registered")
	}
	device.Close()
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer closeCancel()
	if err := device.CloseAndWait(closeCtx); err != nil {
		t.Fatalf("device close join: %v", err)
	}
	if providerEncryptionManagerRegistered(manager) {
		t.Fatal("closed provider encryption manager was not retired")
	}
}

// A provider's PQE manager stays live until its client shutdown has joined its
// workers, so late handshake outcomes are folded into the retired totals
// instead of being lost after an early retirement snapshot.
func TestProviderTransportDiagnosticsManagerRetiresAfterClientJoin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device, _ := testing_newBlockDevice(ctx, t, true)
	defer device.Close()
	device.stateLock.Lock()
	provider := device.provider
	device.stateLock.Unlock()
	if provider == nil || provider.client == nil {
		t.Fatal("device with AllowProvider has no provider client")
	}
	manager := provider.client.EncryptionSessionManager()
	if manager == nil {
		t.Fatal("provider client has no encryption session manager")
	}
	if !providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager was not registered")
	}

	// Hold the provider close join open. The synchronous close path has
	// initiated client shutdown, but its workers are not joined yet.
	provider.migrationWorkers.Add(1)
	device.Close()
	if !providerEncryptionManagerRegistered(manager) {
		t.Error("provider encryption manager retired before the client close join")
	}
	provider.migrationWorkers.Done()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer closeCancel()
	if err := device.CloseAndWait(closeCtx); err != nil {
		t.Fatalf("device close join: %v", err)
	}
	if providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager still registered after the client close join")
	}
}

// A replaced transport generation keeps the provider's shared H1 collectors.
func TestProviderTransportDiagnosticsH1StatsSurviveMigration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := &deviceLocalProvider{
		ctx:                       ctx,
		auth:                      &connect.ClientAuth{ByJwt: "test", InstanceId: connect.NewId(), AppVersion: "0.0.0"},
		platformTransportSettings: connect.DefaultPlatformTransportSettings(),
		platformTransportMonitor:  connect.NewMonitor(),
		migrateConnectTimeout:     time.Hour,
		migrateMaxScheduleDelay:   time.Hour,
	}
	provider.attachPlatformTransportStats(provider.platformTransportSettings)
	provider.platformTransport = newFakeMigratablePlatformTransport(provider.auth, true)
	replacement := newFakeMigratablePlatformTransport(provider.auth, true)
	built := make(chan *connect.PlatformTransportSettings, 1)
	provider.newPlatformTransport = func(
		auth *connect.ClientAuth,
		targetMode connect.TransportMode,
		settings *connect.PlatformTransportSettings,
	) migratablePlatformTransport {
		built <- settings
		return replacement
	}
	provider.requestPlatformTransportMigration(time.Now())
	select {
	case settings := <-built:
		if settings.H1ConnectionStats != &provider.h1ConnectionStats ||
			settings.H1PlusStats != &provider.h1PlusStats {
			t.Fatal("replacement generation does not share the provider H1 collectors")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("migration did not build a replacement transport")
	}
	for deadline := time.Now().Add(5 * time.Second); provider.migrating.Load() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if provider.migrating.Load() {
		t.Fatal("migration did not finish")
	}
}

// The accessor carries the connection counts, both oldest session times and
// the next retry time in unix milliseconds, and zero for unset times.
func TestProviderTransportDiagnosticsCarriesH1AgesAndRetry(t *testing.T) {
	webSocketOldest := time.UnixMilli(1_700_000_000_123)
	h1PlusOldest := time.UnixMilli(1_700_000_010_456)
	nextRetry := time.UnixMilli(1_700_000_020_789)
	diagnostics := newProviderTransportDiagnostics(
		connect.H1ConnectionStatsSnapshot{
			WebSocketConnectionCount: 3,
			H1PlusConnectionCount:    2,
			WebSocketOldest:          webSocketOldest,
			H1PlusOldest:             h1PlusOldest,
			NextRetry:                nextRetry,
		},
		connect.H1UpgradeObservation{Attempts: 1 << 40, Failures: 1 << 39, LastErrorClass: "tls"},
		connect.H1UpgradeObservation{Attempts: 5, Failures: 2, LastErrorClass: "timeout"},
		connect.PQECounts{},
	)
	if diagnostics.H1Connections == nil ||
		diagnostics.H1WebSocketUpgrade == nil ||
		diagnostics.H1PlusUpgrade == nil ||
		diagnostics.PQE == nil {
		t.Fatalf("running diagnostics = %+v, want non-nil snapshots", diagnostics)
	}
	connections := diagnostics.H1Connections
	if connections.WebSocketConnectionCount != 3 ||
		connections.H1PlusConnectionCount != 2 ||
		connections.WebSocketOldestUnixMilli != webSocketOldest.UnixMilli() ||
		connections.H1PlusOldestUnixMilli != h1PlusOldest.UnixMilli() ||
		connections.NextRetryUnixMilli != nextRetry.UnixMilli() {
		t.Fatalf("H1 connections = %+v", connections)
	}
	if *diagnostics.H1WebSocketUpgrade != (ProviderH1UpgradeObservation{Attempts: 1 << 40, Failures: 1 << 39, LastErrorClass: "tls"}) {
		t.Fatalf("H1 WebSocket upgrade = %+v", *diagnostics.H1WebSocketUpgrade)
	}
	if *diagnostics.H1PlusUpgrade != (ProviderH1UpgradeObservation{Attempts: 5, Failures: 2, LastErrorClass: "timeout"}) {
		t.Fatalf("H1 plus upgrade = %+v", *diagnostics.H1PlusUpgrade)
	}

	zero := newProviderTransportDiagnostics(
		connect.H1ConnectionStatsSnapshot{},
		connect.H1UpgradeObservation{},
		connect.H1UpgradeObservation{},
		connect.PQECounts{},
	)
	if zero.H1Connections.WebSocketOldestUnixMilli != 0 ||
		zero.H1Connections.H1PlusOldestUnixMilli != 0 ||
		zero.H1Connections.NextRetryUnixMilli != 0 {
		t.Fatalf("unset H1 times = %+v, want zero", zero.H1Connections)
	}
}

type fakeProviderPQESource struct {
	counts connect.PQECounts
}

func providerEncryptionManagerRegistered(manager providerPQECountsSource) bool {
	providerPQERegistry.mu.Lock()
	defer providerPQERegistry.mu.Unlock()
	for _, existing := range providerPQERegistry.managers {
		if existing.manager == manager {
			return true
		}
	}
	return false
}

func (self *fakeProviderPQESource) PQECounts() connect.PQECounts {
	counts := self.counts
	counts.Curves = append([]connect.CurveCount(nil), self.counts.Curves...)
	return counts
}

func assertProviderPQEDelta(t *testing.T, before, after, delta connect.PQECounts) {
	t.Helper()
	if after.ActivePQE-before.ActivePQE != delta.ActivePQE ||
		after.ActiveClas-before.ActiveClas != delta.ActiveClas ||
		after.PQELifetime-before.PQELifetime != delta.PQELifetime ||
		after.ClasLifetime-before.ClasLifetime != delta.ClasLifetime ||
		after.Attempts-before.Attempts != delta.Attempts ||
		after.Established-before.Established != delta.Established ||
		after.TLSFailed-before.TLSFailed != delta.TLSFailed ||
		after.Verified-before.Verified != delta.Verified ||
		after.IdentityFailed-before.IdentityFailed != delta.IdentityFailed {
		t.Fatalf("PQE from %+v to %+v, want delta %+v", before, after, delta)
	}
}

func providerCurveCount(counts connect.PQECounts, curve string) int64 {
	var total int64
	for _, entry := range counts.Curves {
		if entry.Curve == curve {
			total += entry.Count
		}
	}
	return total
}

// A nil receiver answers the zero diagnostics without panicking.
func TestProviderTransportDiagnosticsNilReceiverIsZero(t *testing.T) {
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("nil receiver panicked: %v", recovered)
		}
	}()
	var device *DeviceLocal
	diagnostics := device.GetProviderTransportDiagnostics()
	if diagnostics == nil || *diagnostics != (ProviderTransportDiagnostics{}) {
		t.Fatalf("nil receiver diagnostics = %+v, want zero", diagnostics)
	}
}

// Removing a manager clears its slot in the registry backing array so the
// retired manager graph is not retained.
func TestProviderTransportDiagnosticsRegistryClearsRetiredManagerSlot(t *testing.T) {
	managerA := &fakeProviderPQESource{}
	managerB := &fakeProviderPQESource{}
	registerProviderEncryptionManager(managerA)
	t.Cleanup(func() { unregisterProviderEncryptionManager(managerA) })
	registerProviderEncryptionManager(managerB)
	t.Cleanup(func() { unregisterProviderEncryptionManager(managerB) })
	unregisterProviderEncryptionManager(managerB)

	providerPQERegistry.mu.Lock()
	defer providerPQERegistry.mu.Unlock()
	for _, existing := range providerPQERegistry.managers[:cap(providerPQERegistry.managers)] {
		if existing.manager == managerB {
			t.Fatal("retired manager retained in vacated registry slot")
		}
	}
}

// Registering the same already-retired manager again must not count its
// historical totals twice, live or on the second retirement.
func TestProviderTransportDiagnosticsRepeatedRetiredManagerDoesNotDoubleCount(t *testing.T) {
	baseline := providerPQETotalCounts()
	manager := &fakeProviderPQESource{}
	registerProviderEncryptionManager(manager)
	t.Cleanup(func() { unregisterProviderEncryptionManager(manager) })
	counts := connect.PQECounts{
		ActivePQE:      2,
		ActiveClas:     1,
		PQELifetime:    5,
		ClasLifetime:   7,
		Attempts:       9,
		Established:    4,
		TLSFailed:      2,
		Verified:       6,
		IdentityFailed: 1,
		Curves: []connect.CurveCount{
			{Curve: "X25519MLKEM768", Count: 6},
		},
	}
	manager.counts = counts
	unregisterProviderEncryptionManager(manager)
	afterFirstRetire := providerPQETotalCounts()
	expected := connect.PQECounts{
		PQELifetime:    counts.PQELifetime,
		ClasLifetime:   counts.ClasLifetime,
		Attempts:       counts.Attempts,
		Established:    counts.Established,
		TLSFailed:      counts.TLSFailed,
		Verified:       counts.Verified,
		IdentityFailed: counts.IdentityFailed,
	}
	assertProviderPQEDelta(t, baseline, afterFirstRetire, expected)
	if got := providerCurveCount(afterFirstRetire, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 6 {
		t.Fatalf("X25519MLKEM768 delta = %d, want 6", got)
	}

	registerProviderEncryptionManager(manager)
	liveAgain := providerPQETotalCounts()
	liveExpected := expected
	liveExpected.ActivePQE = counts.ActivePQE
	liveExpected.ActiveClas = counts.ActiveClas
	assertProviderPQEDelta(t, baseline, liveAgain, liveExpected)
	if got := providerCurveCount(liveAgain, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 6 {
		t.Fatalf("live reloaded X25519MLKEM768 delta = %d, want 6", got)
	}

	unregisterProviderEncryptionManager(manager)
	afterSecondRetire := providerPQETotalCounts()
	assertProviderPQEDelta(t, baseline, afterSecondRetire, expected)
	if got := providerCurveCount(afterSecondRetire, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 6 {
		t.Fatalf("second retirement X25519MLKEM768 delta = %d, want 6", got)
	}
}

// A manager that already has lifetime counts when it is first registered
// contributes those counts, and a manager re-registered after retirement adds
// only the counts it gained while it was unregistered.
func TestProviderTransportDiagnosticsFirstRegistrationKeepsCounts(t *testing.T) {
	baseline := providerPQETotalCounts()
	manager := &fakeProviderPQESource{
		counts: connect.PQECounts{
			PQELifetime:    2,
			ClasLifetime:   1,
			Attempts:       3,
			Established:    2,
			TLSFailed:      1,
			Verified:       1,
			IdentityFailed: 0,
			Curves: []connect.CurveCount{
				{Curve: "X25519MLKEM768", Count: 2},
			},
		},
	}
	t.Cleanup(func() { unregisterProviderEncryptionManager(manager) })

	registerProviderEncryptionManager(manager)
	afterFirstRegister := providerPQETotalCounts()
	firstExpected := connect.PQECounts{
		PQELifetime:    2,
		ClasLifetime:   1,
		Attempts:       3,
		Established:    2,
		TLSFailed:      1,
		Verified:       1,
		IdentityFailed: 0,
	}
	assertProviderPQEDelta(t, baseline, afterFirstRegister, firstExpected)
	if got := providerCurveCount(afterFirstRegister, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 2 {
		t.Fatalf("first registration X25519MLKEM768 delta = %d, want 2", got)
	}

	manager.counts.Attempts = 5
	manager.counts.Curves[0].Count = 3
	afterLive := providerPQETotalCounts()
	liveExpected := firstExpected
	liveExpected.Attempts = 5
	assertProviderPQEDelta(t, baseline, afterLive, liveExpected)
	if got := providerCurveCount(afterLive, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 3 {
		t.Fatalf("live X25519MLKEM768 delta = %d, want 3", got)
	}

	unregisterProviderEncryptionManager(manager)
	afterRetire := providerPQETotalCounts()
	assertProviderPQEDelta(t, baseline, afterRetire, liveExpected)

	// Counts gained while retired must survive the re-registration.
	manager.counts.Attempts = 8
	manager.counts.Curves[0].Count = 5
	registerProviderEncryptionManager(manager)
	afterReregister := providerPQETotalCounts()
	reregisterExpected := liveExpected
	reregisterExpected.Attempts = 8
	assertProviderPQEDelta(t, baseline, afterReregister, reregisterExpected)
	if got := providerCurveCount(afterReregister, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 5 {
		t.Fatalf("re-registered X25519MLKEM768 delta = %d, want 5", got)
	}
}

// A second unregister of an already-retired manager is a no-op even when its
// counters advanced in the meantime, as after a late close join.
func TestProviderTransportDiagnosticsRepeatedUnregisterDoesNotDoubleCount(t *testing.T) {
	baseline := providerPQETotalCounts()
	manager := &fakeProviderPQESource{
		counts: connect.PQECounts{
			Attempts: 4,
			Curves: []connect.CurveCount{
				{Curve: "X25519MLKEM768", Count: 4},
			},
		},
	}
	registerProviderEncryptionManager(manager)
	t.Cleanup(func() { unregisterProviderEncryptionManager(manager) })
	unregisterProviderEncryptionManager(manager)
	afterRetire := providerPQETotalCounts()
	expected := connect.PQECounts{Attempts: 4}
	assertProviderPQEDelta(t, baseline, afterRetire, expected)

	manager.counts = connect.PQECounts{
		Attempts: 7,
		Curves: []connect.CurveCount{
			{Curve: "X25519MLKEM768", Count: 7},
		},
	}
	unregisterProviderEncryptionManager(manager)
	afterLate := providerPQETotalCounts()
	assertProviderPQEDelta(t, baseline, afterLate, expected)
	if got := providerCurveCount(afterLate, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 4 {
		t.Fatalf("late unregister X25519MLKEM768 delta = %d, want 4", got)
	}
}

// A close join that never returns still retires the manager after a bounded
// wait, and a later join completion does not retire it a second time.
func TestProviderTransportDiagnosticsManagerRetiresWhenCloseJoinStalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device, _ := testing_newBlockDevice(ctx, t, true)
	defer device.Close()
	device.stateLock.Lock()
	provider := device.provider
	device.stateLock.Unlock()
	if provider == nil || provider.client == nil {
		t.Fatal("device with AllowProvider has no provider client")
	}
	manager := provider.client.EncryptionSessionManager()
	if manager == nil {
		t.Fatal("provider client has no encryption session manager")
	}
	if !providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager was not registered")
	}

	provider.migrationWorkers.Add(1)
	released := false
	release := func() {
		if !released {
			released = true
			provider.migrationWorkers.Done()
		}
	}
	defer release()
	provider.pqeRetirementTimeout = 200 * time.Millisecond
	device.Close()
	if !providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager retired before the wait bound")
	}
	deadline := time.Now().Add(5 * time.Second)
	for providerEncryptionManagerRegistered(manager) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager stayed registered past the retirement wait bound")
	}
	release()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer closeCancel()
	if err := device.CloseAndWait(closeCtx); err != nil {
		t.Fatalf("device close join: %v", err)
	}
	if providerEncryptionManagerRegistered(manager) {
		t.Fatal("provider encryption manager registered after the close join")
	}
}

// PQE totals sum every live provider encryption manager, keep a retired
// manager's lifetime counts, and never drop when a manager is retired or
// replaced.
func TestProviderTransportDiagnosticsPQETotalsIncludeRetiredManagers(t *testing.T) {
	baseline := providerPQETotalCounts()
	managerA := &fakeProviderPQESource{}
	managerB := &fakeProviderPQESource{}
	registeredA := false
	registeredB := false
	t.Cleanup(func() {
		if registeredA {
			unregisterProviderEncryptionManager(managerA)
		}
		if registeredB {
			unregisterProviderEncryptionManager(managerB)
		}
	})

	registerProviderEncryptionManager(managerA)
	registeredA = true
	managerA.counts = connect.PQECounts{
		ActivePQE:      2,
		ActiveClas:     1,
		PQELifetime:    5,
		ClasLifetime:   7,
		Attempts:       9,
		Established:    4,
		TLSFailed:      2,
		Verified:       6,
		IdentityFailed: 1,
		Curves: []connect.CurveCount{
			{Curve: "X25519MLKEM768", Count: 6},
			{Curve: "X25519", Count: 2},
		},
	}
	afterA := providerPQETotalCounts()
	assertProviderPQEDelta(t, baseline, afterA, managerA.counts)
	if got := providerCurveCount(afterA, "X25519MLKEM768") - providerCurveCount(baseline, "X25519MLKEM768"); got != 6 {
		t.Fatalf("X25519MLKEM768 delta = %d, want 6", got)
	}

	device := &DeviceLocal{provider: &deviceLocalProvider{}}
	diagnostics := device.GetProviderTransportDiagnostics()
	if diagnostics.PQE.PQELifetime != afterA.PQELifetime ||
		diagnostics.PQE.ClasLifetime != afterA.ClasLifetime ||
		diagnostics.PQE.Attempts != afterA.Attempts ||
		diagnostics.PQE.Established != afterA.Established ||
		diagnostics.PQE.TLSFailed != afterA.TLSFailed ||
		diagnostics.PQE.Verified != afterA.Verified ||
		diagnostics.PQE.IdentityFailed != afterA.IdentityFailed ||
		diagnostics.PQE.ActivePQE != afterA.ActivePQE ||
		diagnostics.PQE.ActiveClas != afterA.ActiveClas {
		t.Fatalf("accessor PQE = %+v, want %+v", diagnostics.PQE, afterA)
	}
	if diagnostics.PQE.Curves == nil {
		t.Fatal("accessor PQE curves are nil while the provider runs")
	}
	foundCurve := false
	for i := 0; i < diagnostics.PQE.Curves.Len(); i += 1 {
		curve := diagnostics.PQE.Curves.Get(i)
		if curve == nil {
			t.Fatal("accessor PQE curve is nil")
		}
		if curve.Curve == "X25519MLKEM768" && curve.Count == providerCurveCount(afterA, "X25519MLKEM768") {
			foundCurve = true
		}
	}
	if !foundCurve {
		t.Fatal("accessor PQE curves did not include the live manager's curve count")
	}

	unregisterProviderEncryptionManager(managerA)
	registeredA = false
	afterRetireA := providerPQETotalCounts()
	for _, pair := range [][2]int64{
		{afterA.PQELifetime, afterRetireA.PQELifetime},
		{afterA.ClasLifetime, afterRetireA.ClasLifetime},
		{afterA.Attempts, afterRetireA.Attempts},
		{afterA.Established, afterRetireA.Established},
		{afterA.TLSFailed, afterRetireA.TLSFailed},
		{afterA.Verified, afterRetireA.Verified},
		{afterA.IdentityFailed, afterRetireA.IdentityFailed},
		{providerCurveCount(afterA, "X25519MLKEM768"), providerCurveCount(afterRetireA, "X25519MLKEM768")},
		{providerCurveCount(afterA, "X25519"), providerCurveCount(afterRetireA, "X25519")},
	} {
		if pair[1] < pair[0] {
			t.Fatalf("PQE totals decreased after retirement: %d < %d", pair[1], pair[0])
		}
	}
	retiredDelta := connect.PQECounts{
		PQELifetime:    managerA.counts.PQELifetime,
		ClasLifetime:   managerA.counts.ClasLifetime,
		Attempts:       managerA.counts.Attempts,
		Established:    managerA.counts.Established,
		TLSFailed:      managerA.counts.TLSFailed,
		Verified:       managerA.counts.Verified,
		IdentityFailed: managerA.counts.IdentityFailed,
	}
	assertProviderPQEDelta(t, baseline, afterRetireA, retiredDelta)
	if afterRetireA.ActivePQE != baseline.ActivePQE || afterRetireA.ActiveClas != baseline.ActiveClas {
		t.Fatalf("retired active sessions were carried over: %+v", afterRetireA)
	}

	registerProviderEncryptionManager(managerB)
	registeredB = true
	managerB.counts = connect.PQECounts{
		ActivePQE:    1,
		ActiveClas:   3,
		PQELifetime:  3,
		ClasLifetime: 4,
		Attempts:     5,
		Established:  1,
		TLSFailed:    1,
		Verified:     2,
		Curves: []connect.CurveCount{
			{Curve: "X25519MLKEM768", Count: 1},
		},
	}
	afterB := providerPQETotalCounts()
	totalDelta := retiredDelta
	totalDelta.PQELifetime += managerB.counts.PQELifetime
	totalDelta.ClasLifetime += managerB.counts.ClasLifetime
	totalDelta.Attempts += managerB.counts.Attempts
	totalDelta.Established += managerB.counts.Established
	totalDelta.TLSFailed += managerB.counts.TLSFailed
	totalDelta.Verified += managerB.counts.Verified
	totalDelta.IdentityFailed += managerB.counts.IdentityFailed
	totalDelta.ActivePQE = managerB.counts.ActivePQE
	totalDelta.ActiveClas = managerB.counts.ActiveClas
	assertProviderPQEDelta(t, baseline, afterB, totalDelta)
	if afterB.PQELifetime < afterRetireA.PQELifetime {
		t.Fatalf("PQE lifetime dropped after registering a replacement: %d < %d", afterB.PQELifetime, afterRetireA.PQELifetime)
	}

	unregisterProviderEncryptionManager(managerB)
	registeredB = false
	afterRetireB := providerPQETotalCounts()
	if afterRetireB.PQELifetime < afterB.PQELifetime ||
		afterRetireB.ClasLifetime < afterB.ClasLifetime ||
		afterRetireB.Attempts < afterB.Attempts ||
		afterRetireB.Established < afterB.Established ||
		afterRetireB.TLSFailed < afterB.TLSFailed ||
		afterRetireB.Verified < afterB.Verified ||
		afterRetireB.IdentityFailed < afterB.IdentityFailed {
		t.Fatalf("PQE lifetime totals decreased after retiring the replacement: %+v < %+v", afterRetireB, afterB)
	}
}

// Curve counts stay highest-first with a stable name order, and the accessor
// copies them into the gomobile-safe list.
func TestProviderTransportDiagnosticsCurveOrder(t *testing.T) {
	diagnostics := newProviderTransportDiagnostics(
		connect.H1ConnectionStatsSnapshot{},
		connect.H1UpgradeObservation{},
		connect.H1UpgradeObservation{},
		connect.PQECounts{
			Curves: []connect.CurveCount{
				{Curve: "X25519", Count: 2},
				{Curve: "X25519MLKEM768", Count: 7},
				{Curve: "P256", Count: 2},
			},
		},
	)
	curves := diagnostics.PQE.Curves
	if curves == nil || curves.Len() != 3 {
		t.Fatalf("curves = %v, want 3", curves)
	}
	want := []string{"X25519MLKEM768", "P256", "X25519"}
	for i, name := range want {
		if got := curves.Get(i); got == nil || got.Curve != name {
			t.Fatalf("curve[%d] = %+v, want %s", i, got, name)
		}
	}
}

// A device without a provider or after close answers the zero diagnostics
// without panicking, even while other managers are registered.
func TestProviderTransportDiagnosticsStoppedProviderZero(t *testing.T) {
	baseline := providerPQETotalCounts()
	manager := &fakeProviderPQESource{}
	registerProviderEncryptionManager(manager)
	manager.counts = connect.PQECounts{ActivePQE: 4, PQELifetime: 8, Attempts: 3}
	t.Cleanup(func() { unregisterProviderEncryptionManager(manager) })

	noProvider := &DeviceLocal{}
	if diagnostics := noProvider.GetProviderTransportDiagnostics(); *diagnostics != (ProviderTransportDiagnostics{}) {
		t.Fatalf("no-provider diagnostics = %+v, want zero", *diagnostics)
	} else if diagnostics.H1Connections != nil || diagnostics.H1WebSocketUpgrade != nil ||
		diagnostics.H1PlusUpgrade != nil || diagnostics.PQE != nil {
		t.Fatalf("zero diagnostics snapshots = %+v, want nil fields", diagnostics)
	}
	var nilCurves *ProviderPQECurveList
	if nilCurves.Len() != 0 || nilCurves.Get(0) != nil {
		t.Fatalf("nil diagnostics curves = %v, want an empty list", nilCurves)
	}

	provider := &deviceLocalProvider{}
	connect.RecordH1PlusSelection(&provider.h1PlusStats, 10*time.Millisecond, nil)
	running := &DeviceLocal{provider: provider}
	if diagnostics := running.GetProviderTransportDiagnostics(); diagnostics.H1PlusUpgrade.Attempts != 1 {
		t.Fatalf("running provider diagnostics did not read its H1 plus stats: %+v", diagnostics)
	}
	if diagnostics := running.GetProviderTransportDiagnostics(); diagnostics.PQE.PQELifetime == baseline.PQELifetime {
		t.Fatalf("running provider diagnostics did not read the PQE registry: %+v", diagnostics.PQE)
	}

	running.stateLock.Lock()
	running.closed = true
	running.stateLock.Unlock()
	if diagnostics := running.GetProviderTransportDiagnostics(); *diagnostics != (ProviderTransportDiagnostics{}) {
		t.Fatalf("closed provider diagnostics = %+v, want zero", *diagnostics)
	}

	stoppedProvider := &deviceLocalProvider{}
	connect.RecordH1PlusSelection(&stoppedProvider.h1PlusStats, 10*time.Millisecond, nil)
	stoppedProvider.stateLock.Lock()
	stoppedProvider.closed = true
	stoppedProvider.stateLock.Unlock()
	if diagnostics := (&DeviceLocal{provider: stoppedProvider}).GetProviderTransportDiagnostics(); *diagnostics != (ProviderTransportDiagnostics{}) {
		t.Fatalf("stopped provider diagnostics = %+v, want zero", *diagnostics)
	}
}

// Peers served without end to end encryption are kept when their manager
// retires, and reach the diagnostics snapshot.
func TestProviderTransportDiagnosticsKeepRetiredTLSOnlyPeers(t *testing.T) {
	baseline := providerPQETotalCounts().TLSOnlyLifetime
	manager := &fakeProviderPQESource{}
	registerProviderEncryptionManager(manager)
	manager.counts = connect.PQECounts{TLSOnlyLifetime: 3}
	device := &DeviceLocal{provider: &deviceLocalProvider{}}
	if got := device.GetProviderTransportDiagnostics().PQE.TLSOnlyLifetime - baseline; got != 3 {
		unregisterProviderEncryptionManager(manager)
		t.Fatalf("live TLS only peers = %d, want 3", got)
	}
	unregisterProviderEncryptionManager(manager)
	if got := device.GetProviderTransportDiagnostics().PQE.TLSOnlyLifetime - baseline; got != 3 {
		t.Fatalf("retired TLS only peers = %d, want 3", got)
	}
}

// The live TLS only peer count is read from running managers and is not kept
// after a manager retires.
func TestProviderTransportDiagnosticsReportLiveTLSOnlyPeers(t *testing.T) {
	manager := &fakeProviderPQESource{}
	registerProviderEncryptionManager(manager)
	manager.counts = connect.PQECounts{ActiveTLSOnly: 2}
	device := &DeviceLocal{provider: &deviceLocalProvider{}}
	if got := device.GetProviderTransportDiagnostics().PQE.ActiveTLSOnly; got != 2 {
		unregisterProviderEncryptionManager(manager)
		t.Fatalf("live TLS only peers = %d, want 2", got)
	}
	unregisterProviderEncryptionManager(manager)
	if got := device.GetProviderTransportDiagnostics().PQE.ActiveTLSOnly; got != 0 {
		t.Fatalf("retired live TLS only peers = %d, want 0", got)
	}
}
