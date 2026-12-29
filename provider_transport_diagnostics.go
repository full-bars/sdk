package sdk

import (
	"sort"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/connect"
)

// ProviderH1ConnectionSnapshot is the provider carrier's live H1 connection
// readout. The oldest session times and the next retry time are unix
// milliseconds, zero when the time is unset.
type ProviderH1ConnectionSnapshot struct {
	WebSocketConnectionCount int64
	H1PlusConnectionCount    int64
	WebSocketOldestUnixMilli int64
	H1PlusOldestUnixMilli    int64
	NextRetryUnixMilli       int64
}

// ProviderH1UpgradeObservation reports one H1 carrier's HTTP upgrade attempts,
// failures and the class of its last failure.
type ProviderH1UpgradeObservation struct {
	Attempts       int64
	Failures       int64
	LastErrorClass string
}

// ProviderPQECurve is one row of the provider's lifetime negotiated TLS curve
// histogram.
type ProviderPQECurve struct {
	Curve string
	Count int64
}

// ProviderPQECurveList is a gomobile-safe list of curve counts, highest count
// first.
type ProviderPQECurveList struct {
	exportedList[*ProviderPQECurve]
}

func NewProviderPQECurveList() *ProviderPQECurveList {
	return &ProviderPQECurveList{
		exportedList: *newExportedList[*ProviderPQECurve](),
	}
}

// Len reports the number of curve rows. A nil list is empty.
func (self *ProviderPQECurveList) Len() int {
	if self == nil {
		return 0
	}
	return self.exportedList.Len()
}

// Get returns one curve row, or nil when the index is out of range.
func (self *ProviderPQECurveList) Get(index int) *ProviderPQECurve {
	if self == nil || index < 0 || self.exportedList.Len() <= index {
		return nil
	}
	return self.exportedList.Get(index)
}

// ProviderPQECounts is the provider process's post-quantum and classical e2e
// session and handshake totals. The lifetime counts and curves include the
// managers retired earlier in the process, so they never decrease when a
// provider client is replaced.
type ProviderPQECounts struct {
	// ActivePQE and ActiveClas are the live post-quantum and classical e2e
	// session counts.
	ActivePQE  int64
	ActiveClas int64
	// ActiveTLSOnly counts peers being served now with no verified end to end
	// session. It counts peers, not sessions.
	ActiveTLSOnly int64
	// PQELifetime and ClasLifetime count post-quantum and classical (non-PQE)
	// sessions opened since the process started.
	PQELifetime  int64
	ClasLifetime int64
	// TLSOnlyLifetime counts peers that were served and never had a verified
	// end to end session. It counts peers, not sessions.
	TLSOnlyLifetime int64
	// Attempts counts started handshakes; Established counts completed TLS
	// handshakes; TLSFailed counts failed TLS handshakes.
	Attempts    int64
	Established int64
	TLSFailed   int64
	// Verified counts completed peer identity proofs; IdentityFailed counts
	// failed peer identity proofs.
	Verified       int64
	IdentityFailed int64
	// Curves is the lifetime negotiated curve histogram, highest count first.
	Curves *ProviderPQECurveList
}

// ProviderTransportDiagnostics is the provider carrier's live read-only
// diagnostics: the H1 connection snapshot, both H1 upgrade observations and the
// provider process's PQE counts. The snapshot pointers are non-nil while the
// provider runs; the zero value returned when it does not run has nil fields.
type ProviderTransportDiagnostics struct {
	H1Connections      *ProviderH1ConnectionSnapshot
	H1WebSocketUpgrade *ProviderH1UpgradeObservation
	H1PlusUpgrade      *ProviderH1UpgradeObservation
	PQE                *ProviderPQECounts
}

// providerPQECountsSource is one provider encryption session manager. The
// connect manager satisfies it; tests use a fake.
type providerPQECountsSource interface {
	PQECounts() connect.PQECounts
}

type providerPQERetiredCounts struct {
	pqeLifetime    int64
	clasLifetime   int64
	attempts       int64
	established    int64
	tlsFailed      int64
	verified       int64
	identityFailed int64
	tlsOnly        int64
	curves         map[string]int64
}

type providerPQEManagerEntry struct {
	manager  providerPQECountsSource
	baseline providerPQERetiredCounts
}

// providerPQERetiredManagerLimit bounds the retired-manager baseline history.
// Production managers are tracked weakly, so the history does not retain a
// retired provider client. Other implementations (test fakes) are tracked
// strongly up to this limit.
const providerPQERetiredManagerLimit = 16

// providerPQERegistry tracks every provider encryption session manager in this
// process. The provider accumulates handshake totals process-wide (as the
// 3.23-fix provider does): a replacement slot's manager retires into the
// monotonic counts below, so lifetime totals and the curve histogram do not
// drop when a provider client is replaced. Live gauges and windowed counts are
// summed from live managers only.
//
// A first registration contributes the manager's existing lifetime totals.
// A manager registered again after retirement starts from the totals folded
// into the retired counts when it retired, so updates between registrations
// are kept and the retired totals are never counted twice.
var providerPQERegistry = struct {
	mu                sync.Mutex
	managers          []providerPQEManagerEntry
	retired           providerPQERetiredCounts
	retiredManagers   map[weak.Pointer[connect.EncryptionSessionManager]]providerPQERetiredCounts
	retiredOther      map[providerPQECountsSource]providerPQERetiredCounts
	retiredOtherOrder []providerPQECountsSource
}{
	retired:         providerPQERetiredCounts{curves: map[string]int64{}},
	retiredManagers: map[weak.Pointer[connect.EncryptionSessionManager]]providerPQERetiredCounts{},
	retiredOther:    map[providerPQECountsSource]providerPQERetiredCounts{},
}

func providerPQELifetimeCounts(counts connect.PQECounts) providerPQERetiredCounts {
	retired := providerPQERetiredCounts{
		pqeLifetime:    counts.PQELifetime,
		clasLifetime:   counts.ClasLifetime,
		attempts:       counts.Attempts,
		established:    counts.Established,
		tlsFailed:      counts.TLSFailed,
		verified:       counts.Verified,
		identityFailed: counts.IdentityFailed,
		tlsOnly:        counts.TLSOnlyLifetime,
	}
	if 0 < len(counts.Curves) {
		retired.curves = make(map[string]int64, len(counts.Curves))
		for _, curve := range counts.Curves {
			retired.curves[curve.Curve] += curve.Count
		}
	}
	return retired
}

// providerPQECountsDelta returns the monotonic lifetime totals a live manager
// added since registration.
func providerPQECountsDelta(counts connect.PQECounts, baseline providerPQERetiredCounts) providerPQERetiredCounts {
	delta := providerPQERetiredCounts{
		pqeLifetime:    max(int64(0), counts.PQELifetime-baseline.pqeLifetime),
		clasLifetime:   max(int64(0), counts.ClasLifetime-baseline.clasLifetime),
		attempts:       max(int64(0), counts.Attempts-baseline.attempts),
		established:    max(int64(0), counts.Established-baseline.established),
		tlsFailed:      max(int64(0), counts.TLSFailed-baseline.tlsFailed),
		verified:       max(int64(0), counts.Verified-baseline.verified),
		identityFailed: max(int64(0), counts.IdentityFailed-baseline.identityFailed),
		tlsOnly:        max(int64(0), counts.TLSOnlyLifetime-baseline.tlsOnly),
	}
	for _, curve := range counts.Curves {
		count := curve.Count - baseline.curves[curve.Curve]
		if 0 < count {
			if delta.curves == nil {
				delta.curves = map[string]int64{}
			}
			delta.curves[curve.Curve] += count
		}
	}
	return delta
}

// takeProviderPQERetiredBaselineWithLock returns and removes the retired
// baseline for a manager registered again after retirement. The caller holds
// the registry lock.
func takeProviderPQERetiredBaselineWithLock(manager providerPQECountsSource) (providerPQERetiredCounts, bool) {
	if connectManager, ok := manager.(*connect.EncryptionSessionManager); ok {
		key := weak.Make(connectManager)
		baseline, found := providerPQERegistry.retiredManagers[key]
		if found {
			delete(providerPQERegistry.retiredManagers, key)
		}
		return baseline, found
	}
	baseline, found := providerPQERegistry.retiredOther[manager]
	if !found {
		return baseline, false
	}
	delete(providerPQERegistry.retiredOther, manager)
	for index, existing := range providerPQERegistry.retiredOtherOrder {
		if existing == manager {
			copy(providerPQERegistry.retiredOtherOrder[index:], providerPQERegistry.retiredOtherOrder[index+1:])
			lastIndex := len(providerPQERegistry.retiredOtherOrder) - 1
			providerPQERegistry.retiredOtherOrder[lastIndex] = nil
			providerPQERegistry.retiredOtherOrder = providerPQERegistry.retiredOtherOrder[:lastIndex]
			break
		}
	}
	return baseline, true
}

// recordProviderPQERetiredBaselineWithLock stores the lifetime counts folded
// into the retired totals when a manager retires, so a later registration of
// the same manager does not count them twice. The caller holds the registry
// lock.
func recordProviderPQERetiredBaselineWithLock(manager providerPQECountsSource, baseline providerPQERetiredCounts) {
	if connectManager, ok := manager.(*connect.EncryptionSessionManager); ok {
		if providerPQERetiredManagerLimit <= len(providerPQERegistry.retiredManagers) {
			for key := range providerPQERegistry.retiredManagers {
				if key.Value() == nil {
					delete(providerPQERegistry.retiredManagers, key)
				}
			}
			if providerPQERetiredManagerLimit <= len(providerPQERegistry.retiredManagers) {
				for key := range providerPQERegistry.retiredManagers {
					delete(providerPQERegistry.retiredManagers, key)
					break
				}
			}
		}
		providerPQERegistry.retiredManagers[weak.Make(connectManager)] = baseline
		return
	}
	if _, exists := providerPQERegistry.retiredOther[manager]; !exists {
		if providerPQERetiredManagerLimit <= len(providerPQERegistry.retiredOtherOrder) {
			oldest := providerPQERegistry.retiredOtherOrder[0]
			delete(providerPQERegistry.retiredOther, oldest)
			copy(providerPQERegistry.retiredOtherOrder, providerPQERegistry.retiredOtherOrder[1:])
			lastIndex := len(providerPQERegistry.retiredOtherOrder) - 1
			providerPQERegistry.retiredOtherOrder[lastIndex] = nil
			providerPQERegistry.retiredOtherOrder = providerPQERegistry.retiredOtherOrder[:lastIndex]
		}
		providerPQERegistry.retiredOtherOrder = append(providerPQERegistry.retiredOtherOrder, manager)
	}
	providerPQERegistry.retiredOther[manager] = baseline
}

func registerProviderEncryptionManager(manager providerPQECountsSource) {
	if manager == nil {
		return
	}
	providerPQERegistry.mu.Lock()
	defer providerPQERegistry.mu.Unlock()
	for _, existing := range providerPQERegistry.managers {
		if existing.manager == manager {
			return
		}
	}
	baseline, _ := takeProviderPQERetiredBaselineWithLock(manager)
	providerPQERegistry.managers = append(providerPQERegistry.managers, providerPQEManagerEntry{
		manager:  manager,
		baseline: baseline,
	})
}

func unregisterProviderEncryptionManager(manager providerPQECountsSource) {
	if manager == nil {
		return
	}
	providerPQERegistry.mu.Lock()
	defer providerPQERegistry.mu.Unlock()
	for index, existing := range providerPQERegistry.managers {
		if existing.manager == manager {
			counts := manager.PQECounts()
			retireProviderPQECountsWithLock(providerPQECountsDelta(counts, existing.baseline))
			recordProviderPQERetiredBaselineWithLock(manager, providerPQELifetimeCounts(counts))
			copy(providerPQERegistry.managers[index:], providerPQERegistry.managers[index+1:])
			lastIndex := len(providerPQERegistry.managers) - 1
			providerPQERegistry.managers[lastIndex] = providerPQEManagerEntry{}
			providerPQERegistry.managers = providerPQERegistry.managers[:lastIndex]
			return
		}
	}
}

// retireProviderPQECountsWithLock folds a departing manager's monotonic
// lifetime counts into the retired totals. The caller holds the registry lock.
func retireProviderPQECountsWithLock(delta providerPQERetiredCounts) {
	retired := &providerPQERegistry.retired
	retired.pqeLifetime += delta.pqeLifetime
	retired.clasLifetime += delta.clasLifetime
	retired.attempts += delta.attempts
	retired.established += delta.established
	retired.tlsFailed += delta.tlsFailed
	retired.verified += delta.verified
	retired.identityFailed += delta.identityFailed
	retired.tlsOnly += delta.tlsOnly
	if retired.curves == nil {
		retired.curves = map[string]int64{}
	}
	for curve, count := range delta.curves {
		retired.curves[curve] += count
	}
}

// providerPQETotalCounts sums PQECounts across every live provider encryption
// manager plus the retired totals. The registry lock is held while each live
// manager is read so a concurrent unregister cannot be counted twice.
func providerPQETotalCounts() connect.PQECounts {
	providerPQERegistry.mu.Lock()
	defer providerPQERegistry.mu.Unlock()

	retired := &providerPQERegistry.retired
	total := connect.PQECounts{
		PQELifetime:    retired.pqeLifetime,
		ClasLifetime:   retired.clasLifetime,
		Attempts:       retired.attempts,
		Established:    retired.established,
		TLSFailed:      retired.tlsFailed,
		Verified:       retired.verified,
		IdentityFailed: retired.identityFailed,

		TLSOnlyLifetime: retired.tlsOnly,
	}
	curveTotals := make(map[string]int64, len(retired.curves))
	for curve, count := range retired.curves {
		curveTotals[curve] += count
	}
	for _, entry := range providerPQERegistry.managers {
		counts := entry.manager.PQECounts()
		delta := providerPQECountsDelta(counts, entry.baseline)
		total.ActivePQE += counts.ActivePQE
		total.ActiveClas += counts.ActiveClas
		total.ActiveTLSOnly += counts.ActiveTLSOnly
		total.PQEHour += counts.PQEHour
		total.PQEDay += counts.PQEDay
		total.PQEWeek += counts.PQEWeek
		total.PQELifetime += delta.pqeLifetime
		total.ClasHour += counts.ClasHour
		total.ClasDay += counts.ClasDay
		total.ClasWeek += counts.ClasWeek
		total.ClasLifetime += delta.clasLifetime
		total.Attempts += delta.attempts
		total.Established += delta.established
		total.TLSFailed += delta.tlsFailed
		total.Verified += delta.verified
		total.IdentityFailed += delta.identityFailed
		total.TLSOnlyLifetime += delta.tlsOnly
		for curve, count := range delta.curves {
			curveTotals[curve] += count
		}
	}
	if 0 < len(curveTotals) {
		total.Curves = make([]connect.CurveCount, 0, len(curveTotals))
		for curve, count := range curveTotals {
			total.Curves = append(total.Curves, connect.CurveCount{Curve: curve, Count: count})
		}
		sort.Slice(total.Curves, func(i, j int) bool {
			if total.Curves[i].Count != total.Curves[j].Count {
				return total.Curves[i].Count > total.Curves[j].Count
			}
			return total.Curves[i].Curve < total.Curves[j].Curve
		})
	}
	return total
}

func unixMilliOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func newProviderPQECurveList(curves []connect.CurveCount) *ProviderPQECurveList {
	list := NewProviderPQECurveList()
	if 0 < len(curves) {
		sorted := append([]connect.CurveCount(nil), curves...)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Count != sorted[j].Count {
				return sorted[i].Count > sorted[j].Count
			}
			return sorted[i].Curve < sorted[j].Curve
		})
		for _, curve := range sorted {
			list.Add(&ProviderPQECurve{Curve: curve.Curve, Count: curve.Count})
		}
	}
	return list
}

func newProviderTransportDiagnostics(
	connections connect.H1ConnectionStatsSnapshot,
	webSocketUpgrade connect.H1UpgradeObservation,
	h1PlusUpgrade connect.H1UpgradeObservation,
	pqe connect.PQECounts,
) *ProviderTransportDiagnostics {
	return &ProviderTransportDiagnostics{
		H1Connections: &ProviderH1ConnectionSnapshot{
			WebSocketConnectionCount: connections.WebSocketConnectionCount,
			H1PlusConnectionCount:    connections.H1PlusConnectionCount,
			WebSocketOldestUnixMilli: unixMilliOrZero(connections.WebSocketOldest),
			H1PlusOldestUnixMilli:    unixMilliOrZero(connections.H1PlusOldest),
			NextRetryUnixMilli:       unixMilliOrZero(connections.NextRetry),
		},
		H1WebSocketUpgrade: &ProviderH1UpgradeObservation{
			Attempts:       int64(webSocketUpgrade.Attempts),
			Failures:       int64(webSocketUpgrade.Failures),
			LastErrorClass: webSocketUpgrade.LastErrorClass,
		},
		H1PlusUpgrade: &ProviderH1UpgradeObservation{
			Attempts:       int64(h1PlusUpgrade.Attempts),
			Failures:       int64(h1PlusUpgrade.Failures),
			LastErrorClass: h1PlusUpgrade.LastErrorClass,
		},
		PQE: &ProviderPQECounts{
			ActivePQE:      pqe.ActivePQE,
			ActiveClas:     pqe.ActiveClas,
			ActiveTLSOnly:  pqe.ActiveTLSOnly,
			PQELifetime:    pqe.PQELifetime,
			ClasLifetime:   pqe.ClasLifetime,
			Attempts:       pqe.Attempts,
			Established:    pqe.Established,
			TLSFailed:      pqe.TLSFailed,
			Verified:       pqe.Verified,
			IdentityFailed: pqe.IdentityFailed,
			Curves:         newProviderPQECurveList(pqe.Curves),

			TLSOnlyLifetime: pqe.TLSOnlyLifetime,
		},
	}
}

// attachPlatformTransportStats installs the provider's shared H1 connection
// gauges and H1 plus upgrade counters on one transport settings value.
func (self *deviceLocalProvider) attachPlatformTransportStats(settings *connect.PlatformTransportSettings) {
	if settings == nil {
		return
	}
	settings.H1ConnectionStats = &self.h1ConnectionStats
	settings.H1PlusStats = &self.h1PlusStats
}

func (self *deviceLocalProvider) providerTransportDiagnostics() *ProviderTransportDiagnostics {
	self.stateLock.Lock()
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		return &ProviderTransportDiagnostics{}
	}
	webSocketUpgrade, h1PlusUpgrade := self.h1PlusStats.UpgradeObservations()
	return newProviderTransportDiagnostics(
		self.h1ConnectionStats.Snapshot(),
		webSocketUpgrade,
		h1PlusUpgrade,
		providerPQETotalCounts(),
	)
}

// GetProviderTransportDiagnostics returns the provider carrier's live H1
// connection snapshot with connection ages and next retry, both H1 upgrade
// observations, and the process's PQE e2e session and handshake totals. The
// returned value is never nil and is the zero value while the provider is not
// running.
func (self *DeviceLocal) GetProviderTransportDiagnostics() *ProviderTransportDiagnostics {
	if self == nil {
		return &ProviderTransportDiagnostics{}
	}
	self.stateLock.Lock()
	provider := self.provider
	closed := self.closed
	self.stateLock.Unlock()
	if closed || provider == nil {
		return &ProviderTransportDiagnostics{}
	}
	return provider.providerTransportDiagnostics()
}
