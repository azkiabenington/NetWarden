package traffic

import (
	"context"
	"testing"
	"time"

	"github.com/amdzy/NetWarden/internal/shaping"
)

type sequenceProvider struct {
	values [][]shaping.DeviceTrafficStats
	index  int
}

func (p *sequenceProvider) BandwidthTraffic(context.Context) ([]shaping.DeviceTrafficStats, error) {
	value := p.values[p.index]
	if p.index < len(p.values)-1 {
		p.index++
	}
	return value, nil
}

func TestMonitorDerivesRatesPeaksAndHistory(t *testing.T) {
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: "02:00:00:00:00:20", UploadBytes: 100, DownloadBytes: 200}},
		{{MAC: "02:00:00:00:00:20", UploadBytes: 1100, DownloadBytes: 2200}},
	}}
	monitor := NewMonitor(provider, time.Second, time.Hour)
	start := time.Now().UTC()
	monitor.StartSession("02:00:00:00:00:20", start)
	monitor.sample(context.Background(), start)
	monitor.sample(context.Background(), start.Add(time.Second))
	snapshot, err := monitor.Snapshot()
	if err != nil || len(snapshot) != 1 || snapshot[0].UploadBPS != 8_000 || snapshot[0].DownloadBPS != 16_000 ||
		snapshot[0].PeakDownloadBPS != 16_000 || len(snapshot[0].History) != 1 {
		t.Fatalf("snapshot=%#v err=%v", snapshot, err)
	}
}

func TestMonitorHandlesCounterResetWithoutUnderflow(t *testing.T) {
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: "02:00:00:00:00:20", UploadBytes: 1000}},
		{{MAC: "02:00:00:00:00:20", UploadBytes: 10}},
	}}
	monitor := NewMonitor(provider, time.Second, time.Hour)
	start := time.Now().UTC()
	monitor.StartSession("02:00:00:00:00:20", start)
	monitor.sample(context.Background(), start)
	monitor.sample(context.Background(), start.Add(time.Second))
	snapshot, _ := monitor.Snapshot()
	if snapshot[0].UploadBPS != 0 || snapshot[0].History[0].UploadBytes != 0 {
		t.Fatalf("counter reset underflowed: %#v", snapshot[0])
	}
}

func TestMonitorPersistsSessionsAndCompactedBuckets(t *testing.T) {
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: "02:00:00:00:00:20", UploadBytes: 100}},
		{{MAC: "02:00:00:00:00:20", UploadBytes: 700, DownloadBytes: 400}},
	}}
	monitor := NewMonitor(provider, time.Second, time.Hour)
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)
	monitor.StartSession("02:00:00:00:00:20", start)
	monitor.sample(context.Background(), start)
	monitor.sample(context.Background(), start.Add(time.Second))
	monitor.StopSession("02:00:00:00:00:20", start.Add(2*time.Second))
	state := monitor.State()
	if len(state.Sessions) != 1 || state.Sessions[0].UploadBytes != 600 || state.Sessions[0].DownloadBytes != 400 || len(state.Buckets) != 3 {
		t.Fatalf("unexpected persistent state: %#v", state)
	}
	restored := NewMonitor(provider, time.Second, time.Hour)
	restored.RestoreState(state, start.Add(time.Hour))
	if history := restored.History("02:00:00:00:00:20", start, "minute"); len(history) != 1 || history[0].UploadBytes != 600 {
		t.Fatalf("unexpected restored history: %#v", history)
	}
}

func TestMonitorAccumulatesUsageAcrossStopAndRestartSessions(t *testing.T) {
	mac := "02:00:00:00:00:20"
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: mac, UploadBytes: 100, DownloadBytes: 200}},
		{{MAC: mac, UploadBytes: 700, DownloadBytes: 1200}},
		{{MAC: mac, UploadBytes: 700, DownloadBytes: 1200}},
		{{MAC: mac, UploadBytes: 1000, DownloadBytes: 2000}},
	}}
	monitor := NewMonitor(provider, time.Second, time.Hour)
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)

	monitor.StartSession(mac, start)
	monitor.sample(context.Background(), start)
	monitor.sample(context.Background(), start.Add(time.Second))
	monitor.StopSession(mac, start.Add(2*time.Second))

	monitor.StartSession(mac, start.Add(3*time.Second))
	restarted, err := monitor.Snapshot()
	if err != nil || len(restarted) != 1 || restarted[0].UploadBytes != 600 || restarted[0].DownloadBytes != 1000 {
		t.Fatalf("StartSession reset cumulative usage: snapshot=%#v err=%v", restarted, err)
	}

	monitor.sample(context.Background(), start.Add(3*time.Second))
	monitor.sample(context.Background(), start.Add(4*time.Second))
	monitor.StopSession(mac, start.Add(5*time.Second))

	snapshot, err := monitor.Snapshot()
	if err != nil || len(snapshot) != 1 || snapshot[0].UploadBytes != 900 || snapshot[0].DownloadBytes != 1800 {
		t.Fatalf("cumulative usage across sessions = %#v err=%v, want up=900 down=1800", snapshot, err)
	}
	state := monitor.State()
	if len(state.Sessions) != 2 ||
		state.Sessions[0].UploadBytes != 600 || state.Sessions[0].DownloadBytes != 1000 ||
		state.Sessions[1].UploadBytes != 300 || state.Sessions[1].DownloadBytes != 800 {
		t.Fatalf("per-session bytes should not double-count prior sessions: %#v", state.Sessions)
	}
}

func TestMonitorRestoresCumulativeUsageAndPeaksAcrossRestart(t *testing.T) {
	mac := "02:00:00:00:00:20"
	firstProvider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: mac, UploadBytes: 0, DownloadBytes: 0}},
		{{MAC: mac, UploadBytes: 600, DownloadBytes: 1000}},
	}}
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)
	first := NewMonitor(firstProvider, time.Second, time.Hour)
	first.StartSession(mac, start)
	first.sample(context.Background(), start)
	first.sample(context.Background(), start.Add(time.Second))
	first.StopSession(mac, start.Add(2*time.Second))
	saved := first.State()

	secondProvider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: mac, UploadBytes: 0, DownloadBytes: 0}},
		{{MAC: mac, UploadBytes: 250, DownloadBytes: 500}},
	}}
	second := NewMonitor(secondProvider, time.Second, time.Hour)
	second.RestoreState(saved, start.Add(10*time.Minute))

	beforeSession, err := second.Snapshot()
	if err != nil || len(beforeSession) != 1 ||
		beforeSession[0].UploadBytes != 600 || beforeSession[0].DownloadBytes != 1000 ||
		beforeSession[0].UploadBPS != 0 || beforeSession[0].DownloadBPS != 0 ||
		beforeSession[0].PeakDownloadBPS != 8000 {
		t.Fatalf("restored snapshot before session = %#v err=%v", beforeSession, err)
	}

	second.StartSession(mac, start.Add(11*time.Minute))
	second.sample(context.Background(), start.Add(11*time.Minute))
	second.sample(context.Background(), start.Add(11*time.Minute+time.Second))
	second.StopSession(mac, start.Add(11*time.Minute+2*time.Second))

	afterSession, err := second.Snapshot()
	if err != nil || len(afterSession) != 1 || afterSession[0].UploadBytes != 850 || afterSession[0].DownloadBytes != 1500 {
		t.Fatalf("restored + new session snapshot = %#v err=%v, want up=850 down=1500", afterSession, err)
	}

	third := NewMonitor(nil, time.Second, time.Hour)
	third.RestoreState(second.State(), start.Add(20*time.Minute))
	afterSecondRestart, err := third.Snapshot()
	if err != nil || len(afterSecondRestart) != 1 || afterSecondRestart[0].UploadBytes != 850 || afterSecondRestart[0].DownloadBytes != 1500 {
		t.Fatalf("second restart snapshot = %#v err=%v, want up=850 down=1500", afterSecondRestart, err)
	}
}

func TestMonitorPersistsActiveSessionBytesBeforeStop(t *testing.T) {
	mac := "02:00:00:00:00:20"
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: mac, UploadBytes: 100, DownloadBytes: 200}},
		{{MAC: mac, UploadBytes: 700, DownloadBytes: 600}},
	}}
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)
	monitor := NewMonitor(provider, time.Second, time.Hour)
	monitor.StartSession(mac, start)
	monitor.sample(context.Background(), start)
	monitor.sample(context.Background(), start.Add(time.Second))

	state := monitor.State()
	if len(state.Sessions) != 1 || state.Sessions[0].UploadBytes != 600 || state.Sessions[0].DownloadBytes != 400 {
		t.Fatalf("active session bytes not updated before stop: %#v", state.Sessions)
	}
}

func TestMonitorRestoresFromBucketsWhenLegacySessionWasZero(t *testing.T) {
	mac := "02:00:00:00:00:20"
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)
	legacy := State{
		Sessions: []Session{{ID: "legacy-1", MAC: mac, StartedAt: start}},
		Buckets: []Bucket{
			{MAC: mac, Granularity: "minute", Start: start, UploadBytes: 500, DownloadBytes: 1200, PeakUploadBPS: 4000, PeakDownloadBPS: 9600},
			{MAC: mac, Granularity: "hour", Start: start, UploadBytes: 500, DownloadBytes: 1200, PeakUploadBPS: 4000, PeakDownloadBPS: 9600},
			{MAC: mac, Granularity: "day", Start: start.Truncate(24 * time.Hour), UploadBytes: 500, DownloadBytes: 1200, PeakUploadBPS: 4000, PeakDownloadBPS: 9600},
		},
	}
	monitor := NewMonitor(nil, time.Second, time.Hour)
	monitor.RestoreState(legacy, start.Add(time.Hour))
	snapshot, err := monitor.Snapshot()
	if err != nil || len(snapshot) != 1 ||
		snapshot[0].UploadBytes != 500 || snapshot[0].DownloadBytes != 1200 ||
		snapshot[0].PeakUploadBPS != 4000 || snapshot[0].PeakDownloadBPS != 9600 {
		t.Fatalf("legacy bucket fallback failed: snapshot=%#v err=%v", snapshot, err)
	}
}

func TestSnapshotsFromStateDoesNotDoubleCountSessionsOrGranularities(t *testing.T) {
	mac := "02:00:00:00:00:20"
	start := time.Date(2026, 7, 31, 10, 0, 0, 0, time.UTC)
	state := State{
		Sessions: []Session{
			{ID: "s1", MAC: mac, StartedAt: start, EndedAt: start.Add(time.Minute), UploadBytes: 400, DownloadBytes: 1000},
			{ID: "s2", MAC: mac, StartedAt: start.Add(2 * time.Minute), EndedAt: start.Add(3 * time.Minute), UploadBytes: 300, DownloadBytes: 500},
		},
		Buckets: []Bucket{
			{MAC: mac, Granularity: "minute", Start: start, UploadBytes: 400, DownloadBytes: 1000, PeakUploadBPS: 3200, PeakDownloadBPS: 8000},
			{MAC: mac, Granularity: "minute", Start: start.Add(2 * time.Minute), UploadBytes: 300, DownloadBytes: 500, PeakUploadBPS: 2400, PeakDownloadBPS: 4000},
			{MAC: mac, Granularity: "hour", Start: start, UploadBytes: 700, DownloadBytes: 1500, PeakUploadBPS: 3200, PeakDownloadBPS: 8000},
			{MAC: mac, Granularity: "day", Start: start.Truncate(24 * time.Hour), UploadBytes: 700, DownloadBytes: 1500, PeakUploadBPS: 3200, PeakDownloadBPS: 8000},
		},
	}
	snapshots := SnapshotsFromState(state)
	if len(snapshots) != 1 ||
		snapshots[0].UploadBytes != 700 || snapshots[0].DownloadBytes != 1500 ||
		snapshots[0].UploadBPS != 0 || snapshots[0].DownloadBPS != 0 ||
		snapshots[0].PeakUploadBPS != 3200 || snapshots[0].PeakDownloadBPS != 8000 {
		t.Fatalf("snapshots from state = %#v", snapshots)
	}
}

func TestSamplingFailureKeepsTotalsUntilRecovery(t *testing.T) {
	const mac = "02:00:00:00:00:20"
	provider := &sequenceProvider{values: [][]shaping.DeviceTrafficStats{
		{{MAC: mac}},
		{{MAC: mac, UploadBytes: 100, DownloadBytes: 200}},
		{{MAC: mac, UploadBytes: 150, DownloadBytes: 300}},
	}}
	m := NewMonitor(provider, time.Second, time.Hour)
	at := time.Now().UTC()
	m.StartSession(mac, at)
	m.sample(context.Background(), at)
	m.sample(context.Background(), at.Add(time.Second))
	m.provider = failedSampler{}
	m.sample(context.Background(), at.Add(2*time.Second))
	got, err := m.Snapshot()
	if err == nil || len(got) != 1 || got[0].UploadBytes != 100 || got[0].DownloadBytes != 200 || got[0].UploadBPS != 0 || got[0].DownloadBPS != 0 {
		t.Fatalf("failed sample: %+v, %v", got, err)
	}
	m.provider = provider
	m.sample(context.Background(), at.Add(3*time.Second))
	got, err = m.Snapshot()
	if err != nil || len(got) != 1 || got[0].UploadBytes != 150 || got[0].DownloadBytes != 300 {
		t.Fatalf("recovery: %+v, %v", got, err)
	}
}

type failedSampler struct{}

func (failedSampler) BandwidthTraffic(context.Context) ([]shaping.DeviceTrafficStats, error) {
	return nil, context.DeadlineExceeded
}
