package export

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/thelemail/trust/pgp"
	"github.com/thelemail/trust/vault"

	"github.com/thelemail/export-tool/internal/api"
)

const keysDir = "private-keys"

var fingerprintPattern = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

type AccountKey struct {
	Scope               string
	Version             int
	Fingerprint         string
	Algorithm           string
	Current             bool
	ActivatedAt         *time.Time
	RetiredAt           *time.Time
	EncryptedPrivateKey string
	Fingerprints        []string
	UnlockError         string
}

func (k AccountKey) file() string {
	if k.Scope == pgp.KeyScopeInternalPQ {
		return fmt.Sprintf("%s/%s-%d-%s.asc", keysDir, k.Scope, k.Version, k.Fingerprint)
	}
	return fmt.Sprintf("%s/%d-%s.asc", keysDir, k.Version, k.Fingerprint)
}

type scopedVersion struct {
	scope   string
	version int
}

func (k AccountKey) id() scopedVersion { return scopedVersion{k.Scope, k.Version} }

func UnlockAccountKeys(store *vault.Store, accountID string, resp api.AccountKeysResponse, open func(vault.KeySet) error) (*Vault, []AccountKey, error) {
	keys, err := checkKeyList(resp)
	if err != nil {
		return nil, nil, err
	}
	sets := map[string]*vault.KeySet{pgp.KeyScopeExternal: {}}
	var current *AccountKey
	for i := range keys {
		k := &keys[i]
		set := sets[k.Scope]
		if set == nil {
			set = &vault.KeySet{}
			sets[k.Scope] = set
		}
		if k.Current {
			if k.Scope == pgp.KeyScopeExternal {
				current = k
			}
			set.Encrypted, set.KeyVersion = k.EncryptedPrivateKey, k.Version
			continue
		}
		set.History = append(set.History, vault.HistoryKey{KeyVersion: k.Version, EncryptedPrivateKey: k.EncryptedPrivateKey})
	}
	set := *sets[pgp.KeyScopeExternal]
	set.InternalPQ = sets[pgp.KeyScopeInternalPQ]
	if err := open(set); err != nil {
		return nil, nil, fmt.Errorf("unlock current key %s: %w", current.Fingerprint, err)
	}
	results, err := store.KeyResults(accountID)
	if err != nil {
		return nil, nil, err
	}
	byVersion := make(map[scopedVersion]vault.KeyResult, len(results))
	for _, r := range results {
		scope := r.Scope
		if scope == "" {
			scope = pgp.KeyScopeExternal
		}
		byVersion[scopedVersion{scope, r.KeyVersion}] = r
	}
	for i := range keys {
		k := &keys[i]
		res, ok := byVersion[k.id()]
		if res.Fingerprint != "" && res.Fingerprint != k.Fingerprint {
			store.Lock(accountID)
			return nil, nil, fmt.Errorf("%s key version %d is listed as %s but the key is %s", k.Scope, k.Version, k.Fingerprint, res.Fingerprint)
		}
		k.Fingerprints = res.Fingerprints
		if len(k.Fingerprints) == 0 {
			k.Fingerprints = publicFingerprints(resp.Keys[i], k.Fingerprint)
		}
		switch {
		case res.Err != nil:
			k.UnlockError = res.Err.Error()
		case !ok && k.Scope == pgp.KeyScopeInternalPQ:
			k.UnlockError = "the post-quantum key could not be unlocked"
		}
	}
	return NewVault(store, accountID), keys, nil
}

func checkKeyList(resp api.AccountKeysResponse) ([]AccountKey, error) {
	if len(resp.Keys) == 0 {
		return nil, errors.New("key list: the server returned no keys")
	}
	currents := map[string]int{pgp.KeyScopeExternal: resp.CurrentVersion}
	if resp.CurrentPqVersion != nil {
		currents[pgp.KeyScopeInternalPQ] = *resp.CurrentPqVersion
	}
	for scope, v := range currents {
		if v < 1 {
			return nil, fmt.Errorf("key list: invalid %s current version %d", scope, v)
		}
	}
	seen := map[scopedVersion]bool{}
	seenFp := map[string]bool{}
	current := map[string]int{}
	keys := make([]AccountKey, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		fp := k.KeyFingerprint
		scope := k.Scope
		if scope == "" {
			scope = pgp.KeyScopeExternal
		}
		top, known := currents[scope]
		id := scopedVersion{scope, k.KeyVersion}
		switch {
		case !known:
			return nil, fmt.Errorf("key list: unexpected key scope %q", k.Scope)
		case k.KeyVersion < 1 || k.KeyVersion > top:
			return nil, fmt.Errorf("key list: invalid %s key version %d", scope, k.KeyVersion)
		case seen[id]:
			return nil, fmt.Errorf("key list: %s key version %d is listed twice", scope, k.KeyVersion)
		case !fingerprintPattern.MatchString(fp):
			return nil, fmt.Errorf("key list: %s key version %d has an invalid fingerprint", scope, k.KeyVersion)
		case seenFp[fp]:
			return nil, fmt.Errorf("key list: fingerprint %s is listed twice", fp)
		case k.IsCurrent != (k.KeyVersion == top):
			return nil, fmt.Errorf("key list: %s key version %d disagrees with current version %d", scope, k.KeyVersion, top)
		}
		seen[id] = true
		seenFp[fp] = true
		if k.IsCurrent {
			current[scope]++
		}
		keys = append(keys, AccountKey{
			Scope:               scope,
			Version:             k.KeyVersion,
			Fingerprint:         fp,
			Algorithm:           k.KeyAlgorithm,
			Current:             k.IsCurrent,
			ActivatedAt:         k.ActivatedAt,
			RetiredAt:           k.RetiredAt,
			EncryptedPrivateKey: k.EncryptedPrivateKey,
		})
	}
	for scope, top := range currents {
		if current[scope] != 1 {
			return nil, fmt.Errorf("key list: %s current version %d is missing", scope, top)
		}
		for v := 1; v <= top; v++ {
			if !seen[scopedVersion{scope, v}] {
				return nil, fmt.Errorf("key list: %s key version %d is missing", scope, v)
			}
		}
	}
	return keys, nil
}

func publicFingerprints(k api.AccountKey, primary string) []string {
	if k.PublicKeyArmored != "" {
		if key, err := pgp.ParseKey(k.PublicKeyArmored); err == nil && !key.IsPrivate() && key.Fingerprint() == primary {
			return key.Fingerprints()
		}
	}
	return []string{primary}
}

func (e *Exporter) keyFor(fingerprint []byte) (AccountKey, bool) {
	fp := hex.EncodeToString(fingerprint)
	for _, k := range e.Keys {
		for _, candidate := range k.Fingerprints {
			if candidate == fp {
				return k, true
			}
		}
	}
	return AccountKey{}, false
}

func (e *Exporter) explainDecrypt(fingerprint []byte, err error) error {
	if len(fingerprint) == 0 {
		return err
	}
	k, ok := e.keyFor(fingerprint)
	if !ok {
		return fmt.Errorf("encrypted to key %s, which is not in this account's key history: %w", hex.EncodeToString(fingerprint), err)
	}
	if k.UnlockError != "" {
		return fmt.Errorf("encrypted to key version %d (%s), which could not be unlocked: %w", k.Version, k.Fingerprint, err)
	}
	return err
}

type keyManifestEntry struct {
	Scope       string     `json:"scope"`
	Version     int        `json:"version"`
	Fingerprint string     `json:"fingerprint"`
	Algorithm   string     `json:"algorithm,omitempty"`
	Current     bool       `json:"current"`
	ActivatedAt *time.Time `json:"activatedAt,omitempty"`
	RetiredAt   *time.Time `json:"retiredAt,omitempty"`
	File        string     `json:"file,omitempty"`
	Unlocked    bool       `json:"unlocked"`
	Error       string     `json:"error,omitempty"`
}

type keyManifest struct {
	CurrentVersion   int                `json:"currentVersion"`
	CurrentPqVersion int                `json:"currentPqVersion,omitempty"`
	Keys             []keyManifestEntry `json:"keys"`
}

func (e *Exporter) keyManifest() keyManifest {
	m := keyManifest{Keys: []keyManifestEntry{}}
	keys := append([]AccountKey(nil), e.Keys...)
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Scope != keys[j].Scope {
			return keys[i].Scope < keys[j].Scope
		}
		return keys[i].Version > keys[j].Version
	})
	for _, k := range keys {
		switch {
		case k.Current && k.Scope == pgp.KeyScopeInternalPQ:
			m.CurrentPqVersion = k.Version
		case k.Current:
			m.CurrentVersion = k.Version
		}
		entry := keyManifestEntry{
			Scope:       k.Scope,
			Version:     k.Version,
			Fingerprint: k.Fingerprint,
			Algorithm:   k.Algorithm,
			Current:     k.Current,
			ActivatedAt: k.ActivatedAt,
			RetiredAt:   k.RetiredAt,
			Unlocked:    k.UnlockError == "",
			Error:       k.UnlockError,
		}
		if k.EncryptedPrivateKey != "" {
			entry.File = k.file()
		}
		m.Keys = append(m.Keys, entry)
	}
	return m
}

func (e *Exporter) writeKeyMaterial() error {
	if len(e.Keys) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(e.OutDir, keysDir), 0o700); err != nil {
		return err
	}
	for _, k := range e.Keys {
		if k.EncryptedPrivateKey == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(e.OutDir, filepath.FromSlash(k.file())), []byte(k.EncryptedPrivateKey), 0o600); err != nil {
			return err
		}
		if k.Current && k.Scope == pgp.KeyScopeExternal {
			if err := os.WriteFile(filepath.Join(e.OutDir, "private-key-encrypted.asc"), []byte(k.EncryptedPrivateKey), 0o600); err != nil {
				return err
			}
		}
	}
	raw, err := json.MarshalIndent(e.keyManifest(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(e.OutDir, "keys.json"), append(raw, '\n'), 0o600)
}

func (e *Exporter) keyWarnings() []keyManifestEntry {
	out := []keyManifestEntry{}
	for _, entry := range e.keyManifest().Keys {
		if entry.Error != "" {
			out = append(out, entry)
		}
	}
	return out
}

const keysChanged = "your keys changed during the export, run the same command again and it will start over with the new keys"

func (e *Exporter) keySet() string {
	keys := append([]AccountKey(nil), e.Keys...)
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Scope != keys[j].Scope {
			return keys[i].Scope < keys[j].Scope
		}
		return keys[i].Version < keys[j].Version
	})
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s:%d:%s\n", k.Scope, k.Version, k.Fingerprint)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Exporter) recheckKeys(ctx context.Context) string {
	resp, err := e.Client.ListMyKeys(ctx)
	if err != nil {
		return fmt.Sprintf("could not check your keys again, run it again: %v", err)
	}
	fresh, err := checkKeyList(resp)
	if err != nil {
		return err.Error()
	}
	if len(fresh) != len(e.Keys) {
		return keysChanged
	}
	exported := map[scopedVersion]string{}
	for _, k := range e.Keys {
		exported[k.id()] = k.Fingerprint
	}
	for _, k := range fresh {
		if fp, ok := exported[k.id()]; !ok || fp != k.Fingerprint {
			return keysChanged
		}
	}
	return ""
}
