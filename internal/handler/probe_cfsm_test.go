package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCFSMProbeLifecycle(t *testing.T) {
	const password = "read-only-test-password"
	const response = `{"servers":[
		{"id":"a","name":"A","traffic_limit":"10","traffic_calc_type":"ul","net_rx_monthly":1,"net_tx_monthly":"2147483648"},
		{"id":"b","name":"B","traffic_limit":10,"traffic_calc_type":"dl","net_rx_monthly":"1073741824","net_tx_monthly":9},
		{"id":"c","name":"C","traffic_limit":"1TB","traffic_calc_type":"max","net_rx_monthly":3221225472,"net_tx_monthly":2147483648},
		{"id":"d","name":"","traffic_limit":"2GB","traffic_calc_type":"total","net_rx_monthly":1073741824,"net_tx_monthly":2147483648}
	]}`
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/api/servers" || r.Method != "GET" || r.Header.Get("X-App-Password") != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(response))
	}))
	defer panel.Close()
	repo := newProxyCompleteTestRepo(t)
	admin := NewProbeConfigHandler(repo)
	sync := NewProbeSyncHandler(repo)
	input := map[string]any{"probe_type": "cfsm", "address": panel.URL + "/prefix/", "app_password": password}
	call := func(h http.Handler, method string, code int) []byte {
		t.Helper()
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/", bytes.NewReader(data)))
		if w.Code != code || strings.Contains(w.Body.String(), password) {
			t.Fatalf("unexpected %s response: %d %s", method, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	var synced probeSyncResponse
	if err := json.Unmarshal(call(sync, "POST", 200), &synced); err != nil || len(synced.Servers) != 4 {
		t.Fatalf("sync: %+v %v", synced, err)
	}
	for i, method := range []string{"up", "down", "max", "both"} {
		if synced.Servers[i].TrafficMethod != method {
			t.Errorf("method %d: %s", i, synced.Servers[i].TrafficMethod)
		}
	}
	if synced.Servers[3].Name != "d" || synced.Servers[2].MonthlyTrafficGB != 1024 {
		t.Fatalf("sync mapping: %+v", synced)
	}
	input["servers"] = synced.Servers
	call(admin, "PUT", 200)
	delete(input, "app_password")
	if !strings.Contains(string(call(admin, "GET", 200)), `"has_app_password":true`) {
		t.Fatal("missing password status")
	}
	input["address"] = panel.URL + "/prefix/api/servers"
	call(sync, "POST", 200)
	call(admin, "PUT", 200)
	ctx := context.Background()
	h := NewTrafficSummaryHandler(repo)
	const gb = 1 << 30
	limit, left, used, err := h.fetchTotals(ctx, "", nil)
	if err != nil || limit != 1046*gb || used != 8*gb || left != 1038*gb {
		t.Fatalf("total: %d %d %d %v", limit, left, used, err)
	}
	_, _, used, err = h.fetchTotals(ctx, "", map[string]struct{}{"C": {}})
	if err != nil || used != 3*gb {
		t.Fatalf("bound name: %d %v", used, err)
	}
	_, _, used, err = h.fetchTotalsByServerIDs(ctx, []string{"b", "c"})
	if err != nil || used != 4*gb {
		t.Fatalf("server IDs: %d %v", used, err)
	}
	_, total, byServer, _, err := h.FetchTrafficSummaryForNotify(ctx)
	if err != nil || total != 8 || len(byServer) != 4 || byServer[2].UsedGB != 3 || byServer[3].UsedGB != 2 {
		t.Fatalf("notify: %v %v %v", total, byServer, err)
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-App-Password") != "" {
			t.Error("password forwarded to a different endpoint")
		}
		w.Write([]byte(`{"servers":[]}`))
	}))
	defer other.Close()
	input["address"] = other.URL
	call(sync, "POST", 200)
	input["address"] = panel.URL + "/prefix/"
	input["app_password"] = ""
	call(admin, "PUT", 200)
	delete(input, "app_password")
	call(sync, "POST", 502)
}

func TestCFSMEndpointAndErrors(t *testing.T) {
	for _, path := range []string{"", "/", "/api", "/api/servers/"} {
		if endpoint, err := cfsmEndpoint("https://panel.example" + path); err != nil || endpoint != "https://panel.example/api/servers" {
			t.Errorf("%q: %s %v", path, endpoint, err)
		}
	}
	for _, address := range []string{"https://user:pw@panel.example", "file:///path", "https://panel.example?app_password=secret"} {
		if _, err := cfsmEndpoint(address); err == nil {
			t.Errorf("accepted %s", address)
		}
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, "<html>frontend</html>"}, {200, `{"error":"unauthorized"}`}, {403, "private"}, {302, ""},
	} {
		panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/servers" {
				t.Error("followed redirect")
				return
			}
			w.Header().Set("Location", "/other")
			w.WriteHeader(tc.status)
			w.Write([]byte(tc.body))
		}))
		_, err := fetchCFSM(context.Background(), panel.Client(), panel.URL, "read-only-test-password")
		panel.Close()
		if err == nil {
			t.Errorf("accepted invalid reply: %v", tc)
		}
	}
}
