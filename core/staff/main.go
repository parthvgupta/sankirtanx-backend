// The staff service can read the current assignment for a presented session.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	encore "sdk.encore.dev/v2"
)

type profile struct {
	StaffID    string `json:"staffId"`
	RoleID     int32  `json:"roleId"`
	LocationID int32  `json:"locationId"`
}

type validator struct {
	endpoint   string
	serviceKey string
	client     *http.Client
}

func newValidator(origin, key string) (*validator, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid IDENTITY_VALIDATOR_ORIGIN")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("private identity traffic requires TLS outside loopback")
	}
	if len(key) < 32 || strings.ContainsAny(key, " \t\r\n") {
		return nil, errors.New("invalid IDENTITY_INTERNAL_KEY")
	}
	return &validator{origin + "/internal/session/validate", key, &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{MaxConnsPerHost: 32, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (v *validator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/auth/me" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	header := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 || len(token) == 0 || len(token) > 512 || strings.ContainsAny(token, " \r\n\t,") {
		http.Error(w, "sign-in required", http.StatusUnauthorized)
		return
	}
	p, status := v.lookup(r.Context(), header)
	if status != http.StatusOK {
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}

func (v *validator) lookup(ctx context.Context, authorization string) (profile, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, nil)
	if err != nil {
		return profile{}, http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("X-Internal-Key", v.serviceKey)
	res, err := v.client.Do(req)
	if err != nil {
		return profile{}, http.StatusServiceUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return profile{}, http.StatusUnauthorized
	}
	if res.StatusCode != http.StatusOK {
		return profile{}, http.StatusServiceUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 2049))
	var p profile
	if err != nil || len(body) > 2048 || json.Unmarshal(body, &p) != nil || p.StaffID == "" || p.RoleID <= 0 || p.LocationID <= 0 {
		return profile{}, http.StatusServiceUnavailable
	}
	return p, http.StatusOK
}

func main() {
	v, err := newValidator(os.Getenv("IDENTITY_VALIDATOR_ORIGIN"), os.Getenv("IDENTITY_INTERNAL_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	err = encore.Run(v, encore.WithoutTracing(), encore.WithServer(func(s *http.Server) {
		s.ReadHeaderTimeout = 5 * time.Second
		s.WriteTimeout = 6 * time.Second
		s.IdleTimeout = 30 * time.Second
		s.MaxHeaderBytes = 16 << 10
	}))
	if err != nil {
		log.Fatal(err)
	}
}
