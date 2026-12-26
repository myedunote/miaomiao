package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestImageManagedUpdates(t *testing.T) {
	t.Setenv("MMW_IMAGE_MANAGED", "1")
	info, err := checkLatestVersion()
	if err != nil || !info.ImageManaged || info.HasUpdate || info.DownloadURL != "" {
		t.Fatalf("unexpected image update info: %+v, %v", info, err)
	}
	for _, tc := range []struct {
		handler http.Handler
		method  string
		status  int
	}{
		{NewUpdateApplyHandler(), http.MethodPost, http.StatusBadRequest},
		{NewUpdateApplySSEHandler(), http.MethodGet, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		tc.handler.ServeHTTP(rec, httptest.NewRequest(tc.method, "/", nil))
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), "重建容器") {
			t.Errorf("unexpected update response: %d %s", rec.Code, rec.Body.String())
		}
	}
}
