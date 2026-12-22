package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thelemail/trust/dpop"
)

const (
	schemeDPoP     = "DPoP"
	schemeBearer   = "Bearer"
	nonceHeader    = "DPoP-Nonce"
	useDPoPNonce   = "use_dpop_nonce"
	tolerableSkew  = 30 * time.Second
	nonceBodyLimit = 64 << 10
)

func (c *Client) proof(req *http.Request) (string, error) {
	if c.key == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", err
		}
		c.key = key
	}
	return dpop.Sign(c.key, dpop.Request{
		Method:      strings.ToUpper(req.Method),
		URI:         target(req.URL),
		AccessToken: c.token,
		Nonce:       c.nonces[origin(req.URL)],
		Now:         time.Now().Add(c.skew),
	})
}

func (c *Client) observe(u *url.URL, resp *http.Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if nonce := resp.Header.Get(nonceHeader); nonce != "" {
		if c.nonces == nil {
			c.nonces = map[string]string{}
		}
		c.nonces[origin(u)] = nonce
	}
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		skew := time.Until(date)
		if skew > tolerableSkew || skew < -tolerableSkew {
			c.skew = skew
		} else {
			c.skew = 0
		}
	}
}

func origin(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func target(u *url.URL) string {
	t := *u
	t.RawQuery, t.ForceQuery, t.Fragment, t.RawFragment = "", false, "", ""
	return t.String()
}

func tokenScheme(tokenType string) string {
	if strings.EqualFold(tokenType, schemeDPoP) {
		return schemeDPoP
	}
	return schemeBearer
}

func nonceRequired(resp *http.Response) bool {
	if resp.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if strings.Contains(v, `error="`+useDPoPNonce+`"`) {
			return true
		}
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, nonceBodyLimit))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(raw, &env) == nil && env.Error.Code == useDPoPNonce
}
