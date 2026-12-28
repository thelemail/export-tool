package cryptopolicy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thelemail/trust/policy"
)

const (
	filesPath    = "/v1/crypto/policy/files/"
	fetchTimeout = 15 * time.Second
)

var (
	ErrStale   = errors.New("could not check the Thelemail security settings; the export continues with the last ones it verified")
	ErrNewRoot = errors.New("this version trusts a new security root; if you downloaded it from an official source, run it once with --trust-new-root")
)

type Checker struct {
	Base   string
	File   string
	Anchor policy.Anchor
	Client *http.Client
	Clock  func() time.Time
}

func DefaultFile() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "thelemail-export", "policy.json"), nil
}

func Check(ctx context.Context, base string, trustNewRoot bool) error {
	anchor, err := policy.ProductionAnchor()
	if policy.Unavailable(err) {
		return nil
	}
	if err != nil {
		return err
	}
	file, err := DefaultFile()
	if err != nil {
		return err
	}
	c := Checker{Base: base, File: file, Anchor: anchor, Client: &http.Client{Timeout: fetchTimeout}, Clock: time.Now}
	return c.Check(ctx, trustNewRoot)
}

func (c Checker) Check(ctx context.Context, trustNewRoot bool) error {
	if err := os.MkdirAll(filepath.Dir(c.File), 0o700); err != nil {
		return err
	}
	store, err := c.open(trustNewRoot)
	if err != nil {
		return err
	}
	if err := c.refresh(ctx, store); err != nil {
		if ctx.Err() == nil && store.Status().Level == policy.LevelCurrent && !refused(err) {
			return nil
		}
		return fmt.Errorf("%w (%w)", ErrStale, err)
	}
	return nil
}

func (c Checker) open(trustNewRoot bool) (*policy.Store, error) {
	store, err := policy.OpenStore(c.File, c.Anchor, nil, c.Clock)
	var failure *policy.Failure
	if !errors.As(err, &failure) || failure.Code != policy.CodeTrustReset {
		return store, err
	}
	if !trustNewRoot {
		return nil, fmt.Errorf("%w (%w)", ErrNewRoot, err)
	}
	if err := policy.Reset(c.File); err != nil {
		return nil, err
	}
	return policy.OpenStore(c.File, c.Anchor, nil, c.Clock)
}

func (c Checker) refresh(ctx context.Context, store *policy.Store) error {
	next, err := store.Begin()
	for err == nil && next != nil {
		var body []byte
		var found bool
		body, found, err = c.fetch(ctx, next)
		switch {
		case err != nil:
			return err
		case found:
			next, err = store.Receive(next.Path, body)
		default:
			next, err = store.NotFound(next.Path)
		}
	}
	return err
}

func (c Checker) fetch(ctx context.Context, want *policy.Request) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+filesPath+want.Path, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(want.MaxBytes)+1))
		return body, true, err
	case http.StatusNotFound:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("policy server answered %d", resp.StatusCode)
	}
}

func refused(err error) bool {
	var failure *policy.Failure
	return errors.As(err, &failure)
}
