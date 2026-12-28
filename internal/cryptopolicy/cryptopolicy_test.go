package cryptopolicy

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelemail/trust/policy"
)

type vectors struct {
	Anchors map[string]policy.Anchor     `json:"anchors"`
	Files   map[string]map[string][]byte `json:"files"`
	Updates []struct {
		Name  string `json:"name"`
		Steps []step `json:"steps"`
	} `json:"updates"`
}

type step struct {
	Files   string        `json:"files"`
	Anchor  string        `json:"anchor"`
	NowUnix int64         `json:"nowUnix"`
	Lost    bool          `json:"lost"`
	Reset   bool          `json:"reset"`
	Expect  string        `json:"expect"`
	Marks   *policy.Marks `json:"marks"`
}

func load(t *testing.T) vectors {
	t.Helper()
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/thelemail/trust").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "interop", "vectors", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Updates) < 30 {
		t.Fatalf("%d update cases", len(v.Updates))
	}
	return v
}

func serve(t *testing.T, files map[string][]byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if files == nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		body, ok := files[strings.TrimPrefix(r.URL.Path, filesPath)]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (v vectors) checker(t *testing.T, s step, file string, files map[string][]byte) Checker {
	t.Helper()
	anchor, ok := v.Anchors[s.Anchor]
	if !ok {
		t.Fatalf("no anchor %q", s.Anchor)
	}
	return Checker{
		Base: serve(t, files), File: file, Anchor: anchor, Client: http.DefaultClient,
		Clock: func() time.Time { return time.Unix(s.NowUnix, 0) },
	}
}

func code(err error) string {
	var failure *policy.Failure
	if errors.As(err, &failure) {
		return failure.Code
	}
	return ""
}

func marks(t *testing.T, file string) policy.Marks {
	t.Helper()
	var held struct {
		Marks policy.Marks `json:"marks"`
	}
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return held.Marks
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &held); err != nil {
		t.Fatal(err)
	}
	return held.Marks
}

func TestSharedPolicyUpdates(t *testing.T) {
	t.Cleanup(policy.Uninstall)
	v := load(t)
	for _, c := range v.Updates {
		t.Run(c.Name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "state", "policy.json")
			for i, s := range c.Steps {
				if s.Lost {
					t.Skip("the command line tool keeps its versions only in the state file")
				}
				err := v.checker(t, s, file, v.Files[s.Files]).Check(t.Context(), s.Reset)
				if got := code(err); got != s.Expect || (s.Expect == "" && err != nil) {
					t.Fatalf("step %d: %v, want %q", i, err, s.Expect)
				}
				if s.Marks != nil && marks(t, file) != *s.Marks {
					t.Fatalf("step %d: marks %+v, want %+v", i, marks(t, file), *s.Marks)
				}
			}
		})
	}
}

func TestUnreachableServerWarnsOnlyWhenStale(t *testing.T) {
	t.Cleanup(policy.Uninstall)
	v := load(t)
	s := v.Updates[0].Steps[0]
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := v.checker(t, s, file, nil).Check(t.Context(), false); !errors.Is(err, ErrStale) {
		t.Fatalf("first run offline: %v", err)
	}
	if err := v.checker(t, s, file, v.Files[s.Files]).Check(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := v.checker(t, s, file, nil).Check(t.Context(), false); err != nil {
		t.Fatalf("offline with a current policy: %v", err)
	}
	s.NowUnix += int64((policy.TimestampLifetime + time.Hour).Seconds())
	if err := v.checker(t, s, file, nil).Check(t.Context(), false); !errors.Is(err, ErrStale) {
		t.Fatalf("offline with a stale policy: %v", err)
	}
}

func TestNewRootNeedsTheFlag(t *testing.T) {
	t.Cleanup(policy.Uninstall)
	v := load(t)
	for _, c := range v.Updates {
		if c.Name != "another root of trust needs an explicit reset" {
			continue
		}
		file := filepath.Join(t.TempDir(), "policy.json")
		first, next := c.Steps[0], c.Steps[1]
		if err := v.checker(t, first, file, v.Files[first.Files]).Check(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		if err := v.checker(t, next, file, v.Files[next.Files]).Check(t.Context(), false); !errors.Is(err, ErrNewRoot) {
			t.Fatalf("got %v", err)
		}
		if err := v.checker(t, next, file, v.Files[next.Files]).Check(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("the reset case is missing")
}
