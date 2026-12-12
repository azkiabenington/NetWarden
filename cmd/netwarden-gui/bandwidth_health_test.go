package main

import (
	"testing"
	"time"

	coreapp "github.com/amdzy/NetWarden/internal/app"
	appconfig "github.com/amdzy/NetWarden/internal/config"
	"github.com/amdzy/NetWarden/internal/history"
	"github.com/amdzy/NetWarden/internal/shaping"
	trafficmetrics "github.com/amdzy/NetWarden/internal/traffic"
)

func TestBandwidthHealthTransitionsUseRecentDeltas(t *testing.T) {
	app := NewGUIApp()
	started := time.Date(2026, 7, 31, 12, 0, 0, 0, time.UTC)

	clean := app.recordBandwidthHealth(started, coreapp.BandwidthHealth{})
	if clean.unhealthy || clean.queueDrops != 0 || clean.sendErrors != 0 || clean.seconds != 0 {
		t.Fatalf("initial sample = %#v", clean)
	}

	degraded := app.recordBandwidthHealth(started.Add(5*time.Second), coreapp.BandwidthHealth{
		Forwarder: shaping.ForwarderStats{QueueDrops: 7, SendErrors: 1},
	})
	if !degraded.unhealthy || degraded.queueDrops != 7 || degraded.sendErrors != 1 || degraded.seconds != 5 {
		t.Fatalf("degraded sample = %#v", degraded)
	}

	recovered := app.recordBandwidthHealth(started.Add(10*time.Second), coreapp.BandwidthHealth{
		Forwarder: shaping.ForwarderStats{QueueDrops: 7, SendErrors: 1},
	})
	if recovered.unhealthy || recovered.queueDrops != 0 || recovered.sendErrors != 0 || recovered.seconds != 5 {
		t.Fatalf("recovered sample = %#v", recovered)
	}
}

func TestCounterDeltaHandlesRuntimeReset(t *testing.T) {
	if got := counterDelta(3, 10); got != 3 {
		t.Fatalf("counter delta after reset = %d, want 3", got)
	}
}

func TestBandwidthMeasurementsFallsBackToPersistedHistoryWhenStopped(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	t.Setenv("HOME", configDir)

	configPath, err := appconfig.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 31, 12, 0, 0, 0, time.UTC)
	mac := "02:00:00:00:00:20"
	if err := history.NewStore(configPath + ".history.json").Save(history.Snapshot{
		Traffic: trafficmetrics.State{
			Sessions: []trafficmetrics.Session{
				{ID: "s1", MAC: mac, StartedAt: now.Add(-2 * time.Hour), EndedAt: now.Add(-time.Hour), UploadBytes: 400, DownloadBytes: 1200},
				{ID: "s2", MAC: mac, StartedAt: now.Add(-30 * time.Minute), EndedAt: now, UploadBytes: 600, DownloadBytes: 800},
			},
			Buckets: []trafficmetrics.Bucket{
				{MAC: mac, Granularity: "day", Start: now.Truncate(24 * time.Hour), UploadBytes: 1000, DownloadBytes: 2000, PeakUploadBPS: 8000, PeakDownloadBPS: 16000},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	app := NewGUIApp()
	measurements, err := app.BandwidthMeasurements()
	if err != nil {
		t.Fatalf("BandwidthMeasurements() returned error when stopped: %v", err)
	}
	if len(measurements) != 1 ||
		measurements[0].MAC != mac ||
		measurements[0].UploadBytes != 1000 || measurements[0].DownloadBytes != 2000 ||
		measurements[0].UploadBPS != 0 || measurements[0].DownloadBPS != 0 ||
		measurements[0].PeakUploadBPS != 8000 || measurements[0].PeakDownloadBPS != 16000 {
		t.Fatalf("persisted measurements = %#v", measurements)
	}
}
