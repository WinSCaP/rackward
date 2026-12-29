package api

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/collector/snmp"
	"github.com/Bestbow35/rackward/internal/correlate"
	"github.com/Bestbow35/rackward/internal/diff"
	"github.com/Bestbow35/rackward/internal/home"
	"github.com/Bestbow35/rackward/internal/store"
)

// TestHomeArubaCluster: the recorded cluster, from its SNMP read-out to one
// card on Home (decision 0176).
func TestHomeArubaCluster(t *testing.T) {
	ctx := context.Background()
	raw, err := collector.ReadRaw("../../testdata/snmp/aruba-instant-8.13")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snmp.Parse("aruba-01", raw)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now()
	next, evs := diff.Diff(nil, correlate.Correlate([]*collector.Snapshot{snap}), diff.Options{Now: now, GoneAfter: 2})
	if _, err := st.SaveCycle(ctx, next, evs, []store.Run{{Collector: "aruba-01", Started: now, Finished: now, OK: true},
		{Collector: "sw-01", Started: now, Finished: now, Error: "timeout"}}); err != nil {
		t.Fatal(err)
	}
	srv := apiServer(t, Deps{Data: st, Auth: AuthConfig{Mode: AuthNone}, Home: HomeSetup{
		Sources: func(context.Context) ([]home.SourceRef, error) {
			return []home.SourceRef{{Name: "aruba-01", Kind: "snmp", URL: "10.0.0.30:161"}, {Name: "sw-01", Kind: "snmp", URL: "10.0.0.2"}}, nil
		},
	}})
	resp, body := do(t, nil, "GET", srv.URL+"/api/home", "")
	if resp.StatusCode != 200 {
		t.Fatalf("home: %d %s", resp.StatusCode, body)
	}
	h := decode[HomeDTO](t, body)
	if len(h.Tiles) != 1 {
		t.Fatalf("%d cards, want the cluster's alone: %+v", len(h.Tiles), h.Tiles)
	}
	c := h.Tiles[0]
	if c.Key != "source:aruba-01" || c.Name != "Aruba Instant" || c.URL != "https://10.0.0.30:4343/" || c.Status != "up" || c.Icon == "" {
		t.Errorf("card: %+v", c)
	}
	got := ""
	for _, f := range c.Facts {
		got += fmt.Sprintf("%s=%.10v %v; ", f.Label, f.Value, f.Main)
	}
	const want = "min uptime=2101758 true; max CPU=2 true; max RAM=52.31097608 true; clients=26 true; " +
		"access points up=3 / 3 false; version=10.250.0.5 false; "
	if got != want {
		t.Errorf("figures:\n%s\nwant\n%s", got, want)
	}
	if len(h.Attention) != 0 { // another SNMP source that fails isn't Home's to tell, as before
		t.Errorf("attention: %+v", h.Attention)
	}
}
