//go:build !ios && !android && !js

package sdk

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

type tcpBlockedTestLogger struct {
	connect.Logger
	mu    sync.Mutex
	lines []string
}

func (l *tcpBlockedTestLogger) Infof(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

func (l *tcpBlockedTestLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.lines)
}

func (l *tcpBlockedTestLogger) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) == 0 {
		return ""
	}
	return l.lines[len(l.lines)-1]
}

// The tcp-blocked reminder says what is true for the current path: with the
// webrtc carrier offering the host it must not claim the host is not listed.
func TestTcpBlockedReminderWording(t *testing.T) {
	err := errors.New("listen tcp :443: bind: address already in use")
	next := time.Date(2026, 12, 29, 12, 34, 0, 0, time.UTC)

	webRtc := tcpBlockedReminderLine(true, 3, err, next)
	if !strings.Contains(webRtc, "offered over webrtc") || strings.Contains(webRtc, "not listed") {
		t.Fatalf("webrtc wording = %q", webRtc)
	}
	plain := tcpBlockedReminderLine(false, 3, err, next)
	if !strings.Contains(plain, "not listed") || !strings.Contains(plain, "12:34") {
		t.Fatalf("plain wording = %q", plain)
	}
}

// The reminder clock starts on the first failure on every path, so the first
// short retry does not print STILL BLOCKED; only after the 30 minute interval.
func TestRecordTcpBlockedStampsClockAndThrottles(t *testing.T) {
	log := &tcpBlockedTestLogger{Logger: connect.NewNoopLogger()}
	ele := &deviceLocalExtender{
		settings: &deviceLocalExtenderSettings{},
		log:      log,
	}
	err := errors.New("listen tcp :443: bind: address already in use")
	next := time.Now().Add(3 * time.Minute)

	ele.recordTcpBlocked(err, 1, next)
	if ele.lastTcpReminder.IsZero() || ele.tcpBlockedSince.IsZero() {
		t.Fatal("first tcp failure did not stamp the reminder clock")
	}
	if log.count() != 0 {
		t.Fatalf("first failure printed a reminder: %q", log.last())
	}
	ele.recordTcpBlocked(err, 2, next)
	if log.count() != 0 {
		t.Fatalf("early retry printed a reminder: %q", log.last())
	}

	ele.stateLock.Lock()
	ele.lastTcpReminder = time.Now().Add(-31 * time.Minute)
	ele.stateLock.Unlock()
	ele.recordTcpBlocked(err, 9, next)
	if log.count() != 1 || !strings.Contains(log.last(), "STILL BLOCKED") || !strings.Contains(log.last(), "9 retries") {
		t.Fatalf("reminder after interval = %q (count %d)", log.last(), log.count())
	}
}
