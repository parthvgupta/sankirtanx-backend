package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const fixtureBearer = "Bearer synthetic-staff-session"

func profileHandler(t *testing.T, private *httptest.Server) http.Handler {
	t.Helper()
	v, err := newValidator(private.URL, strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.client.CloseIdleConnections)
	return v
}

func staffRequest(t *testing.T, public http.Handler, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	if bearer != "" {
		r.Header.Set("Authorization", bearer)
	}
	r.Header.Set("X-Internal-Key", "untrusted")
	r.Header.Set("X-Role-Id", "999")
	r.Header.Set("X-Location-Id", "999")
	r.Header.Set("Cookie", "role=999")
	w := httptest.NewRecorder()
	public.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("profile response allows storage")
	}
	return w
}

func TestProfileUsesCurrentIdentity(t *testing.T) {
	var calls atomic.Int32
	private := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/internal/session/validate" {
			t.Error("unexpected private route")
		}
		if r.Header.Get("Authorization") != fixtureBearer || r.Header.Get("X-Internal-Key") != strings.Repeat("k", 32) {
			t.Error("private request credentials were missing or replaced")
		}
		for _, key := range []string{"Cookie", "X-Role-Id", "X-Location-Id"} {
			if r.Header.Get(key) != "" {
				t.Errorf("forwarded untrusted %s", key)
			}
		}
		if calls.Add(1) > 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"staffId":"staff-a","roleId":2,"locationId":3}`)
	}))
	defer private.Close()
	public := profileHandler(t, private)
	if got := staffRequest(t, public, "").Code; got != http.StatusUnauthorized || calls.Load() != 0 {
		t.Fatalf("missing bearer status %d, private calls %d", got, calls.Load())
	}
	w := staffRequest(t, public, fixtureBearer)
	var got profile
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != (profile{"staff-a", 2, 3}) {
		t.Fatal("public assignment did not match the validator")
	}
	w = staffRequest(t, public, fixtureBearer)
	if w.Code != http.StatusUnauthorized || calls.Load() != 2 || strings.Contains(w.Body.String(), "staff-a") {
		t.Fatal("revoked staff session retained access")
	}
}

func TestProfileValidatorFailures(t *testing.T) {
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("private validation followed a redirect")
	}))
	defer redirectTarget.Close()
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"private access denied", http.StatusForbidden, ""},
		{"service unavailable", http.StatusServiceUnavailable, ""},
		{"unreachable", 0, ""},
		{"redirect", http.StatusTemporaryRedirect, ""},
		{"malformed JSON", http.StatusOK, "{"},
		{"incomplete assignment", http.StatusOK, `{"staffId":"staff-a","roleId":1}`},
		{"oversized reply", http.StatusOK, strings.Repeat(" ", 2049) + `{"staffId":"staff-a","roleId":2,"locationId":3}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			private := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", redirectTarget.URL)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer private.Close()
			public := profileHandler(t, private)
			if tc.status == 0 {
				private.Close()
			}
			w := staffRequest(t, public, fixtureBearer)
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "staff-a") {
				t.Fatalf("failed validation returned status %d or disclosed a profile", w.Code)
			}
		})
	}
}
