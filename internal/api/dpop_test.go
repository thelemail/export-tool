package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelemail/trust/dpop"
)

type proofServer struct {
	t     *testing.T
	mu    sync.Mutex
	nonce string
	jkt   string
	now   func() time.Time
	jtis  []string
	seen  []string
}

func (s *proofServer) verify(w http.ResponseWriter, r *http.Request, nonce bool) (dpop.Proof, bool) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := dpop.FromHeader(r.Header.Values("DPoP"))
	if err != nil {
		s.t.Errorf("%s %s: %v", r.Method, r.URL.Path, err)
		w.WriteHeader(http.StatusBadRequest)
		return dpop.Proof{}, false
	}
	token := ""
	if auth := r.Header.Get("Authorization"); auth != "" {
		_, token, _ = strings.Cut(auth, " ")
	}
	expect := dpop.Expect{
		Method:      r.Method,
		URI:         "http://" + r.Host + r.URL.Path,
		Window:      time.Minute,
		Skew:        30 * time.Second,
		AccessToken: token,
		JKT:         s.jkt,
	}
	if s.now != nil {
		expect.Now = s.now()
	}
	if nonce {
		current := s.nonce
		expect.Nonce = func(n string) bool { return n == current }
	}
	p, err := dpop.Validate(raw, expect)
	if errors.Is(err, dpop.ErrNonce) {
		s.jtis = append(s.jtis, unverifiedJTI(s.t, raw))
		s.seen = append(s.seen, r.URL.Path+" nonce")
		w.Header().Set("DPoP-Nonce", s.nonce)
		w.Header().Set("WWW-Authenticate", `DPoP algs="ES256", error="use_dpop_nonce", error_description="nonce required"`)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"use_dpop_nonce","message":"nonce required"}}`))
		return dpop.Proof{}, false
	}
	if err != nil {
		s.t.Errorf("%s %s: %v", r.Method, r.URL.Path, err)
		w.WriteHeader(http.StatusUnauthorized)
		return dpop.Proof{}, false
	}
	if p.Claims.HTU != expect.URI {
		s.t.Errorf("htu %q, want %q", p.Claims.HTU, expect.URI)
	}
	if (token == "") != (p.Claims.ATH == "") {
		s.t.Errorf("%s: ath %q with token %q", r.URL.Path, p.Claims.ATH, token)
	}
	s.jtis = append(s.jtis, p.Claims.JTI)
	s.seen = append(s.seen, r.URL.Path)
	w.Header().Set("DPoP-Nonce", s.nonce)
	return p, true
}

func unverifiedJTI(t *testing.T, proof string) string {
	parts := strings.Split(proof, ".")
	var c dpop.Claims
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err == nil {
		err = json.Unmarshal(raw, &c)
	}
	if err != nil || c.JTI == "" {
		t.Errorf("proof without jti: %v", err)
	}
	return c.JTI
}

func (s *proofServer) bind(jkt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jkt = jkt
}

func (s *proofServer) rotate(nonce string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonce = nonce
}

func (s *proofServer) unique() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[string]bool{}
	for _, jti := range s.jtis {
		if set[jti] {
			return false
		}
		set[jti] = true
	}
	return true
}

func TestProofsFollowLoginRefreshAndResourceCalls(t *testing.T) {
	s := &proofServer{t: t, nonce: "first"}
	var resourceCalls int
	var loginJTIs []string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/login/complete", func(w http.ResponseWriter, r *http.Request) {
		var body LoginCompleteRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ChallengeID != "challenge" {
			t.Errorf("login body %+v, %v", body, err)
		}
		p, ok := s.verify(w, r, true)
		loginJTIs = append(loginJTIs, p.Claims.JTI)
		if !ok {
			return
		}
		s.bind(p.JKT)
		_ = json.NewEncoder(w).Encode(LoginSessionGrant{AccountID: "account", AccessToken: "initial", TokenType: "DPoP", ExpiresInSeconds: 3600})
	})
	mux.HandleFunc("/v1/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.verify(w, r, true); !ok {
			return
		}
		_ = json.NewEncoder(w).Encode(LoginSessionGrant{AccountID: "account", AccessToken: "renewed", TokenType: "DPoP", ExpiresInSeconds: 3600})
	})
	mux.HandleFunc("/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") {
			t.Errorf("authorization %q", r.Header.Get("Authorization"))
		}
		p, ok := s.verify(w, r, false)
		if !ok {
			return
		}
		resourceCalls++
		if want := []string{"", "first", "second"}[resourceCalls]; p.Claims.HTM != http.MethodGet || p.Claims.Nonce != want {
			t.Errorf("claims %+v, want nonce %q", p.Claims, want)
		}
		if resourceCalls == 1 {
			s.rotate("second")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := testClient(srv)
	g, err := c.LoginComplete(t.Context(), "challenge", []byte("ke3"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(loginJTIs) != 2 || loginJTIs[0] != "" || loginJTIs[1] == "" || len(s.jtis) != 2 || s.jtis[0] == s.jtis[1] {
		t.Fatalf("login proofs %q", loginJTIs)
	}
	c.Adopt(g)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/v1/messages?page=2#top", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
	want := []string{
		"/v1/auth/login/complete nonce", "/v1/auth/login/complete",
		"/v1/messages",
		"/v1/auth/refresh nonce", "/v1/auth/refresh",
		"/v1/messages",
	}
	if !slices.Equal(s.seen, want) {
		t.Fatalf("requests %q", s.seen)
	}
	if !s.unique() {
		t.Fatalf("reused jti %q", s.jtis)
	}
}

func TestBearerGrantKeepsBearerScheme(t *testing.T) {
	s := &proofServer{t: t}
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if _, ok := s.verify(w, r, false); ok {
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	for _, tokenType := range []string{"Bearer", ""} {
		c := testClient(srv)
		c.Adopt(LoginSessionGrant{AccountID: "account", AccessToken: "plain", TokenType: tokenType, ExpiresInSeconds: 3600})
		if err := c.do(t.Context(), http.MethodPost, "/v1/me", nil, nil); err != nil {
			t.Fatal(err)
		}
		if auth != "Bearer plain" {
			t.Fatalf("token type %q sent %q", tokenType, auth)
		}
	}
}

func TestNonceRetryHappensOnce(t *testing.T) {
	s := &proofServer{t: t}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		s.rotate("n" + strings.Repeat("x", calls))
		s.verify(w, r, true)
	}))
	defer srv.Close()
	c := testClient(srv)
	_, err := c.LoginComplete(t.Context(), "challenge", nil, "")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest || he.Code != useDPoPNonce || calls != 2 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	if !s.unique() {
		t.Fatalf("reused jti %q", s.jtis)
	}
}

func TestProofTimeFollowsServerClock(t *testing.T) {
	ahead := 10 * time.Minute
	s := &proofServer{t: t, now: func() time.Time { return time.Now().Add(ahead) }}
	var iat int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(ahead).UTC().Format(http.TimeFormat))
		if r.URL.Path == "/v1/auth/opaque/params" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if p, ok := s.verify(w, r, false); ok {
			iat = p.Claims.IAT
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	c := testClient(srv)
	if err := c.do(t.Context(), http.MethodGet, "/v1/auth/opaque/params", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.do(t.Context(), http.MethodGet, "/v1/me", nil, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Unix(iat, 0).Sub(time.Now().Add(ahead)); d > 5*time.Second || d < -5*time.Second {
		t.Fatalf("iat off by %v", d)
	}
}

func TestOneKeyPerClient(t *testing.T) {
	s := &proofServer{t: t}
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := s.verify(w, r, false); ok {
			keys = append(keys, p.JKT)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	a, b := testClient(srv), testClient(srv)
	for _, c := range []*Client{a, a, b} {
		if err := c.do(t.Context(), http.MethodGet, "/v1/me", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if keys[0] != keys[1] || keys[0] == keys[2] {
		t.Fatalf("thumbprints %q", keys)
	}
}
