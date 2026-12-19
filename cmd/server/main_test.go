package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestShareEntryRoutes(t *testing.T) {
	for _, mode := range []struct{enabled, members bool}{{true,true},{true,false},{false,false}} {
        enabled := mode.enabled
		mux := http.NewServeMux()
		legacy := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }
		var member http.HandlerFunc
        if mode.members { member = func(w http.ResponseWriter,r *http.Request){ w.WriteHeader(http.StatusOK) } }
        registerShareEntryRoutes(mux, legacy, enabled, member)
		// Preserve the old form submission and previously issued token routes.
		mux.HandleFunc("POST /share", legacy)
		mux.HandleFunc("GET /c/{token}", legacy)
		mux.HandleFunc("GET /t/{tag}", legacy)
		wantEntry := http.StatusTemporaryRedirect
		wantRoot := http.StatusTemporaryRedirect
        wantLegacy:=http.StatusNoContent
        if mode.members { wantEntry=http.StatusOK; wantRoot=http.StatusOK; wantLegacy=http.StatusTemporaryRedirect }
		if !enabled {
			wantEntry = http.StatusNoContent
			wantRoot = http.StatusNotFound
		}
		for _, tc := range []struct{
			method, path string
			want int
		}{
			{"GET", "/share", wantEntry},
			{"GET", "/", wantRoot},
			{"GET", "/legacy/share", wantLegacy},
			{"POST", "/share", http.StatusNoContent},
			{"GET", "/c/existing-code", http.StatusNoContent},
			{"GET", "/t/existing-tag", http.StatusNoContent},
			{"GET", "/unknown", http.StatusNotFound},
		} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			if w.Code != tc.want {
				t.Errorf("enabled=%t %s %s: got %d, want %d", enabled, tc.method, tc.path, w.Code, tc.want)
			}
			target := "/trust"
            if mode.members { target = "/share?view=share" }
            if tc.want == http.StatusTemporaryRedirect && w.Header().Get("Location") != target {
                t.Errorf("%s: got redirect %q, want %q", tc.path, w.Header().Get("Location"), target)
			}
		}
	}
}
