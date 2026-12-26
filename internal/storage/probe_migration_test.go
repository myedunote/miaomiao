package storage

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestCFSMProbeMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	oldConfig := strings.ReplaceAll(strings.ReplaceAll(probeConfigSchema, ",'cfsm'", ""), "    app_password TEXT NOT NULL DEFAULT '',\n", "")
	oldServers := strings.ReplaceAll(probeServersSchema, ",'max'", "")
	_, err = db.Exec(oldConfig + oldServers + `
INSERT INTO probe_configs (id, probe_type, address) VALUES (1, 'komari', 'https://old.example');
INSERT INTO probe_servers (id, config_id, server_id, name, traffic_method, monthly_traffic_bytes, position)
VALUES (17, 1, 'old-uuid', 'server', 'down', 123456, 3);`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	repo, err := NewTrafficRepository(path + "?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	cfg, err := repo.GetProbeConfig(ctx)
	if err != nil || cfg.ProbeType != "komari" || cfg.Address != "https://old.example" || cfg.AppPassword != "" || len(cfg.Servers) != 1 {
		t.Fatalf("lost old config: %+v %v", cfg, err)
	}
	s := cfg.Servers[0]
	if s.ID != 17 || s.ServerID != "old-uuid" || s.Name != "server" || s.TrafficMethod != "down" || s.Position != 3 || s.MonthlyTrafficBytes != 123456 {
		t.Fatalf("lost old server: %+v", s)
	}
	cfg.ProbeType, cfg.AppPassword = ProbeTypeCFSM, "read-only-test-password"
	cfg.Servers[0].TrafficMethod = TrafficMethodMax
	if _, err := repo.UpsertProbeConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := repo.migrateProbeTables(); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetProbeConfig(ctx)
	if err != nil || got.ProbeType != ProbeTypeCFSM || got.AppPassword != cfg.AppPassword || len(got.Servers) != 1 || got.Servers[0].TrafficMethod != TrafficMethodMax {
		t.Fatalf("second migration did not preserve CFSM config: %v", err)
	}
}
