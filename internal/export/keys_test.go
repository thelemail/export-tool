package export

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelemail/trust/opaque"
	"github.com/thelemail/trust/pgp"
	"github.com/thelemail/trust/profile"
	"github.com/thelemail/trust/vault"

	"github.com/thelemail/export-tool/internal/api"
)

const vaultPassphrase = "vault-passphrase"

type keyKind int

const (
	v6Key keyKind = iota
	v4KeyFirst
	v4KeySecond
	pqKey
)

type accountKeyFixture struct {
	key     *pgp.Key
	private string
	public  string
}

func (k accountKeyFixture) fingerprint() string {
	return k.key.Fingerprint()
}

func (k accountKeyFixture) fingerprintBytes() []byte {
	return k.key.Entity.PrimaryKey.Fingerprint
}

func (k accountKeyFixture) encrypt(t *testing.T, plaintext string) []byte {
	t.Helper()
	return encryptTo(t, k.key, []byte(plaintext))
}

func newAccountKey(t *testing.T, kind keyKind, passphrase string) accountKeyFixture {
	t.Helper()
	var key *pgp.Key
	switch kind {
	case v4KeyFirst, v4KeySecond:
		name := map[keyKind]string{v4KeyFirst: "v4-key-first.asc", v4KeySecond: "v4-key-second.asc"}[kind]
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		key, err = pgp.ParseKey(string(raw))
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
	default:
		id := profile.MailClassicV1
		if kind == pqKey {
			id = profile.MailPQV1
		}
		var err error
		key, err = pgp.Generate(id, "Me", "me@thelemail.test", time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
	}
	if err := key.Lock([]byte(passphrase)); err != nil {
		t.Fatalf("lock key: %v", err)
	}
	private, err := key.ArmorPrivate()
	if err != nil {
		t.Fatalf("armor private: %v", err)
	}
	public, err := key.ArmorPublic()
	if err != nil {
		t.Fatalf("armor public: %v", err)
	}
	check, err := pgp.ParseKey(private)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if err := check.Unlock([]byte(passphrase)); err != nil {
		t.Fatalf("fixture does not unlock: %v", err)
	}
	reread, err := pgp.ParseKey(public)
	if err != nil {
		t.Fatalf("reread public: %v", err)
	}
	return accountKeyFixture{key: reread, private: private, public: public}
}

func unlockWithPassphrase(resp api.AccountKeysResponse, passphrase string) (*Vault, []AccountKey, error) {
	store := vault.NewStore(opaque.NewStore())
	return UnlockAccountKeys(store, testAccountID, resp, func(set vault.KeySet) error {
		return store.OpenKeys(testAccountID, set, []byte(passphrase), nil)
	})
}

func listed(version int, current bool, k accountKeyFixture) api.AccountKey {
	activated := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(version) * 24 * time.Hour)
	key := api.AccountKey{
		KeyVersion:          version,
		KeyFingerprint:      k.fingerprint(),
		KeyAlgorithm:        "openpgp-curve25519-v6",
		PublicKeyArmored:    k.public,
		EncryptedPrivateKey: k.private,
		IsCurrent:           current,
		ActivatedAt:         &activated,
	}
	if k.key.Version() == 4 {
		key.KeyAlgorithm = "openpgp-ed25519"
	}
	if !current {
		retired := activated.Add(24 * time.Hour)
		key.RetiredAt = &retired
	}
	return key
}

type keyHistory struct {
	v4, v6, current accountKeyFixture
	resp            api.AccountKeysResponse
}

func newKeyHistory(t *testing.T) keyHistory {
	t.Helper()
	h := keyHistory{
		v4:      newAccountKey(t, v4KeyFirst, vaultPassphrase),
		v6:      newAccountKey(t, v6Key, vaultPassphrase),
		current: newAccountKey(t, v6Key, vaultPassphrase),
	}
	h.resp = api.AccountKeysResponse{
		CurrentVersion: 3,
		Keys: []api.AccountKey{
			listed(3, true, h.current),
			listed(1, false, h.v4),
			listed(2, false, h.v6),
		},
	}
	return h
}

func TestUnlockAccountKeysOpensV4AndV6History(t *testing.T) {
	h := newKeyHistory(t)

	vault, keys, err := unlockWithPassphrase(h.resp, vaultPassphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if len(keys) != 3 {
		t.Fatalf("keys = %d", len(keys))
	}
	for _, k := range keys {
		if k.UnlockError != "" {
			t.Fatalf("key %d: %s", k.Version, k.UnlockError)
		}
		if len(k.Fingerprints) < 2 || k.Fingerprints[0] != k.Fingerprint {
			t.Fatalf("key %d fingerprints = %v", k.Version, k.Fingerprints)
		}
	}
	for name, k := range map[string]accountKeyFixture{"v4": h.v4, "v6": h.v6, "current": h.current} {
		plain, err := vault.Decrypt(k.encrypt(t, "mail for "+name))
		if err != nil {
			t.Fatalf("decrypt %s: %v", name, err)
		}
		if string(plain) != "mail for "+name {
			t.Fatalf("plain = %q", plain)
		}
	}
}

func TestUnlockAccountKeysFailsWhenTheCurrentKeyDoesNotUnlock(t *testing.T) {
	h := newKeyHistory(t)
	h.current = newAccountKey(t, v6Key, "someone else")
	h.resp.Keys[0] = listed(3, true, h.current)

	_, _, err := unlockWithPassphrase(h.resp, vaultPassphrase)
	if err == nil || !strings.Contains(err.Error(), "unlock current key") {
		t.Fatalf("err = %v", err)
	}
}

func TestUnlockAccountKeysReportsHistoryKeysThatDoNotUnlock(t *testing.T) {
	h := newKeyHistory(t)
	stranger := newAccountKey(t, v4KeySecond, "someone else")
	h.resp.Keys[1] = listed(1, false, stranger)
	h.resp.Keys[2].EncryptedPrivateKey = "not a key"

	vault, keys, err := unlockWithPassphrase(h.resp, vaultPassphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	byVersion := map[int]AccountKey{}
	for _, k := range keys {
		byVersion[k.Version] = k
	}
	if byVersion[3].UnlockError != "" {
		t.Fatalf("current: %s", byVersion[3].UnlockError)
	}
	if byVersion[1].UnlockError == "" || byVersion[2].UnlockError == "" {
		t.Fatalf("history errors = %q, %q", byVersion[1].UnlockError, byVersion[2].UnlockError)
	}
	if len(byVersion[2].Fingerprints) < 2 {
		t.Fatalf("unreadable key lost its subkey fingerprints: %v", byVersion[2].Fingerprints)
	}
	if _, err := vault.Decrypt(h.current.encrypt(t, "x")); err != nil {
		t.Fatalf("current key no longer decrypts: %v", err)
	}
}

func TestUnlockAccountKeysRejectsAnInconsistentList(t *testing.T) {
	h := newKeyHistory(t)
	cases := map[string]struct {
		mutate func(r *api.AccountKeysResponse)
		want   string
	}{
		"empty":                 {func(r *api.AccountKeysResponse) { r.Keys = nil }, "returned no keys"},
		"current version zero":  {func(r *api.AccountKeysResponse) { r.CurrentVersion = 0 }, "invalid external current version 0"},
		"key version zero":      {func(r *api.AccountKeysResponse) { r.Keys[1].KeyVersion = 0 }, "invalid external key version 0"},
		"no current":            {func(r *api.AccountKeysResponse) { r.Keys[0].IsCurrent = false }, "key version 3 disagrees with current version 3"},
		"two current":           {func(r *api.AccountKeysResponse) { r.Keys[2].IsCurrent = true }, "key version 2 disagrees with current version 3"},
		"current missing":       {func(r *api.AccountKeysResponse) { r.CurrentVersion = 4; r.Keys[0].IsCurrent = false }, "current version 4 is missing"},
		"version above":         {func(r *api.AccountKeysResponse) { r.Keys[1].KeyVersion = 4 }, "invalid external key version 4"},
		"duplicate version":     {func(r *api.AccountKeysResponse) { r.Keys[1].KeyVersion = 2 }, "key version 2 is listed twice"},
		"duplicate key":         {func(r *api.AccountKeysResponse) { r.Keys[1].KeyFingerprint = r.Keys[2].KeyFingerprint }, "is listed twice"},
		"path in fingerprint":   {func(r *api.AccountKeysResponse) { r.Keys[1].KeyFingerprint = "../../" + strings.Repeat("a", 34) }, "key version 1 has an invalid fingerprint"},
		"uppercase fingerprint": {func(r *api.AccountKeysResponse) { r.Keys[1].KeyFingerprint = strings.ToUpper(r.Keys[1].KeyFingerprint) }, "key version 1 has an invalid fingerprint"},
		"wrong fingerprint":     {func(r *api.AccountKeysResponse) { r.Keys[1].KeyFingerprint = strings.Repeat("a", 40) }, "key version 1 is listed as " + strings.Repeat("a", 40)},
		"gap":                   {func(r *api.AccountKeysResponse) { r.Keys = append(r.Keys[:2:2], r.Keys[3:]...) }, "key version 2 is missing"},
		"wrong current":         {func(r *api.AccountKeysResponse) { r.Keys[0].KeyFingerprint = strings.Repeat("b", 64) }, "key version 3 is listed as " + strings.Repeat("b", 64)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resp := api.AccountKeysResponse{CurrentVersion: h.resp.CurrentVersion, Keys: append([]api.AccountKey(nil), h.resp.Keys...)}
			tc.mutate(&resp)
			_, _, err := unlockWithPassphrase(resp, vaultPassphrase)
			if err == nil {
				t.Fatalf("expected an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestUnlockAccountKeysReportsAHistoryKeyWithNoPrivateKey(t *testing.T) {
	h := newKeyHistory(t)
	h.resp.Keys[2].EncryptedPrivateKey = ""

	_, keys, err := unlockWithPassphrase(h.resp, vaultPassphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	var missing AccountKey
	for _, k := range keys {
		if k.Version == 2 {
			missing = k
		}
	}
	if missing.UnlockError == "" {
		t.Fatalf("version 2 = %+v, want an unlock error", missing)
	}
	warnings := (&Exporter{Keys: keys}).keyWarnings()
	if len(warnings) != 1 || warnings[0].Version != 2 || warnings[0].Unlocked || warnings[0].Error == "" || warnings[0].File != "" {
		t.Fatalf("key warnings = %+v", warnings)
	}
}

func historyExporter(t *testing.T, f *fakeAPI, resp api.AccountKeysResponse, dir string) *Exporter {
	t.Helper()
	vault, keys, err := unlockWithPassphrase(resp, vaultPassphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	client := api.New(f.srv.URL, "http://localhost")
	client.MaxAttempts = 2
	client.Backoff = time.Millisecond
	client.SetSession("token", "account")
	f.mu.Lock()
	f.keys = resp
	f.mu.Unlock()
	return &Exporter{Client: client, Vault: vault, OutDir: dir, Session: "sess-1", Keys: keys}
}

func mailBody(subject string) string {
	return "From: Alice <alice@example.com>\r\n" +
		"To: me@thelemail.com\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Tue, 04 Mar 2026 10:11:12 +0000\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		subject + " body\r\n"
}

func TestRunExportsEveryKeyAndDecryptsBothGenerations(t *testing.T) {
	h := newKeyHistory(t)
	f := newFakeAPI(t)
	f.put("body-v4", h.v4.encrypt(t, mailBody("Before rotation")))
	f.put("body-v6", h.v6.encrypt(t, mailBody("Between rotations")))
	f.put("body-now", h.current.encrypt(t, mailBody("After rotation")))
	f.add("inbox", []fakeMessage{
		{id: "m1", bodyKey: "body-v4", bodyKeyFP: h.v4.fingerprintBytes()},
		{id: "m2", bodyKey: "body-v6", bodyKeyFP: h.v6.fingerprintBytes()},
		{id: "m3", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()},
	})
	dir := t.TempDir()

	if err := historyExporter(t, f, h.resp, dir).Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}

	mbox := readFile(t, filepath.Join(dir, "inbox.mbox"))
	for _, subject := range []string{"Before rotation", "Between rotations", "After rotation"} {
		if !strings.Contains(mbox, subject+" body") {
			t.Fatalf("mbox is missing %q", subject)
		}
	}

	if got := readFile(t, filepath.Join(dir, "private-key-encrypted.asc")); got != normalize(h.current.private) {
		t.Fatal("private-key-encrypted.asc is not the current key")
	}
	for version, k := range map[int]accountKeyFixture{1: h.v4, 2: h.v6, 3: h.current} {
		path := filepath.Join(dir, "private-keys", strconv.Itoa(version)+"-"+k.fingerprint()+".asc")
		if got := readFile(t, path); got != normalize(k.private) {
			t.Fatalf("%s does not hold key version %d", path, version)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v", path, st.Mode().Perm())
		}
	}

	var manifest keyManifest
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(dir, "keys.json"))), &manifest); err != nil {
		t.Fatalf("decode keys.json: %v", err)
	}
	if manifest.CurrentVersion != 3 || len(manifest.Keys) != 3 {
		t.Fatalf("manifest = %+v", manifest)
	}
	for i, want := range []accountKeyFixture{h.current, h.v6, h.v4} {
		entry := manifest.Keys[i]
		if entry.Version != 3-i || entry.Fingerprint != want.fingerprint() || entry.Current != (i == 0) || !entry.Unlocked {
			t.Fatalf("manifest entry %d = %+v", i, entry)
		}
		if entry.File != "private-keys/"+strconv.Itoa(entry.Version)+"-"+want.fingerprint()+".asc" {
			t.Fatalf("manifest file = %q", entry.File)
		}
		if (entry.RetiredAt == nil) != entry.Current {
			t.Fatalf("manifest entry %d retiredAt = %v", i, entry.RetiredAt)
		}
	}
	if len(manifest.Keys[2].Fingerprint) != 40 || len(manifest.Keys[0].Fingerprint) != 64 {
		t.Fatalf("fingerprints = %s, %s", manifest.Keys[2].Fingerprint, manifest.Keys[0].Fingerprint)
	}

	r := readReport(t, dir)
	if !r.Complete || len(r.KeyWarnings) != 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestRunReportsMailEncryptedToKeysItCannotUse(t *testing.T) {
	h := newKeyHistory(t)
	locked := newAccountKey(t, v4KeySecond, "lost passphrase")
	h.resp.Keys[1] = listed(1, false, locked)
	stranger := newAccountKey(t, v6Key, vaultPassphrase)

	f := newFakeAPI(t)
	f.put("body-locked", locked.encrypt(t, mailBody("Old")))
	f.put("body-stranger", stranger.encrypt(t, mailBody("Elsewhere")))
	f.put("body-now", h.current.encrypt(t, mailBody("Now")))
	f.put("att-stranger", stranger.encrypt(t, "frame"))
	f.add("inbox", []fakeMessage{
		{id: "m1", bodyKey: "body-locked", bodyKeyFP: locked.fingerprintBytes()},
		{id: "m2", bodyKey: "body-stranger", bodyKeyFP: stranger.fingerprintBytes()},
		{
			id:        "m3",
			bodyKey:   "body-now",
			bodyKeyFP: h.current.fingerprintBytes(),
			attachments: []fakeAttachment{{
				id: "a1", key: "att-stranger", keyFP: stranger.fingerprintBytes(),
			}},
		},
	})
	dir := t.TempDir()

	err := historyExporter(t, f, h.resp, dir).Run(context.Background())
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err = %v", err)
	}

	mbox := readFile(t, filepath.Join(dir, "inbox.mbox"))
	if countEntries(mbox) != 1 || !strings.Contains(mbox, "Now body") {
		t.Fatalf("mbox = %q", mbox)
	}

	r := readReport(t, dir)
	reasons := map[string]string{}
	for _, l := range r.Lost {
		reasons[l.MessageID+"/"+l.Stage] = l.Error
	}
	if !strings.Contains(reasons["m1/body"], "key version 1 ("+locked.fingerprint()+"), which could not be unlocked") {
		t.Fatalf("m1 reason = %q", reasons["m1/body"])
	}
	notInHistory := "encrypted to key " + stranger.fingerprint() + ", which is not in this account's key history"
	if !strings.Contains(reasons["m2/body"], notInHistory) {
		t.Fatalf("m2 reason = %q", reasons["m2/body"])
	}
	if !strings.Contains(reasons["m3/attachment"], notInHistory) {
		t.Fatalf("m3 reason = %q", reasons["m3/attachment"])
	}
	if len(r.KeyWarnings) != 1 || r.KeyWarnings[0].Version != 1 || r.KeyWarnings[0].Unlocked || r.KeyWarnings[0].Error == "" {
		t.Fatalf("key warnings = %+v", r.KeyWarnings)
	}
	if got := readFile(t, filepath.Join(dir, "private-keys", "1-"+locked.fingerprint()+".asc")); got != normalize(locked.private) {
		t.Fatal("a key that did not unlock was not written out")
	}
}

func TestRunKeepsTheSessionOpenWhenAnOldKeyDoesNotUnlock(t *testing.T) {
	h := newKeyHistory(t)
	locked := newAccountKey(t, v4KeySecond, "lost passphrase")
	h.resp.Keys[1] = listed(1, false, locked)

	f := newFakeAPI(t)
	f.put("body-now", h.current.encrypt(t, mailBody("Now")))
	f.add("inbox", []fakeMessage{{id: "m1", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()}})
	dir := t.TempDir()

	err := historyExporter(t, f, h.resp, dir).Run(context.Background())
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("err = %v", err)
	}
	if f.completed {
		t.Fatal("the export session was closed with a key that did not unlock")
	}
	r := readReport(t, dir)
	if r.Complete || len(r.Lost) != 0 || len(r.Pending) != 0 {
		t.Fatalf("report = %+v", r)
	}
	if len(r.KeyWarnings) != 1 || r.KeyWarnings[0].Version != 1 || r.KeyWarnings[0].Unlocked {
		t.Fatalf("key warnings = %+v", r.KeyWarnings)
	}
	if got := readFile(t, filepath.Join(dir, "private-keys", "1-"+locked.fingerprint()+".asc")); got != normalize(locked.private) {
		t.Fatal("the locked key was not written out")
	}
}

func TestRunKeepsTheSessionOpenWhenTheKeysChangeDuringTheExport(t *testing.T) {
	cases := map[string]struct {
		change func(t *testing.T, f *fakeAPI, h keyHistory)
		want   string
	}{
		"rotated": {func(t *testing.T, f *fakeAPI, h keyHistory) {
			next := newAccountKey(t, v6Key, vaultPassphrase)
			retired := listed(3, false, h.current)
			f.keys = api.AccountKeysResponse{CurrentVersion: 4, Keys: []api.AccountKey{listed(4, true, next), retired, h.resp.Keys[1], h.resp.Keys[2]}}
		}, keysChanged},
		"replaced": {func(t *testing.T, f *fakeAPI, h keyHistory) {
			other := listed(1, false, newAccountKey(t, v4KeySecond, vaultPassphrase))
			f.keys = api.AccountKeysResponse{CurrentVersion: 3, Keys: []api.AccountKey{h.resp.Keys[0], other, h.resp.Keys[2]}}
		}, keysChanged},
		"invalid": {func(t *testing.T, f *fakeAPI, h keyHistory) {
			f.keys = api.AccountKeysResponse{CurrentVersion: 3, Keys: []api.AccountKey{h.resp.Keys[0], h.resp.Keys[1]}}
		}, "key version 2 is missing"},
		"unreachable": {func(t *testing.T, f *fakeAPI, h keyHistory) {
			f.keysStatus = http.StatusForbidden
		}, "could not check your keys again"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newKeyHistory(t)
			f := newFakeAPI(t)
			f.put("body-now", h.current.encrypt(t, mailBody("Now")))
			f.add("inbox", []fakeMessage{{id: "m1", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()}})
			dir := t.TempDir()
			e := historyExporter(t, f, h.resp, dir)
			f.mu.Lock()
			tc.change(t, f, h)
			f.mu.Unlock()

			err := e.Run(context.Background())
			if !errors.Is(err, ErrIncomplete) {
				t.Fatalf("err = %v", err)
			}
			if f.completed {
				t.Fatal("the export session was closed although the keys changed")
			}
			r := readReport(t, dir)
			if r.Complete || !strings.Contains(r.KeyCheck, tc.want) {
				t.Fatalf("report = %+v, want keyCheck containing %q", r, tc.want)
			}
		})
	}
}

func TestRunClosesTheSessionWhenTheKeysAreUnchanged(t *testing.T) {
	h := newKeyHistory(t)
	f := newFakeAPI(t)
	f.put("body-now", h.current.encrypt(t, mailBody("Now")))
	f.add("inbox", []fakeMessage{{id: "m1", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()}})
	dir := t.TempDir()

	if err := historyExporter(t, f, h.resp, dir).Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !f.completed {
		t.Fatal("the export session was not closed")
	}
	if r := readReport(t, dir); !r.Complete || r.KeyCheck != "" {
		t.Fatalf("report = %+v", r)
	}
}

func TestRunStartsOverInTheSameFolderAfterTheKeysChange(t *testing.T) {
	h := newKeyHistory(t)
	next := newAccountKey(t, v6Key, vaultPassphrase)
	rotated := api.AccountKeysResponse{CurrentVersion: 4, Keys: []api.AccountKey{
		listed(4, true, next), listed(3, false, h.current), h.resp.Keys[1], h.resp.Keys[2],
	}}

	f := newFakeAPI(t)
	f.put("body-now", h.current.encrypt(t, mailBody("Before")))
	f.put("body-next", next.encrypt(t, mailBody("After")))
	f.add("inbox", []fakeMessage{
		{id: "m1", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()},
		{id: "m2", bodyKey: "body-next", bodyKeyFP: next.fingerprintBytes()},
	})
	dir := t.TempDir()

	e := historyExporter(t, f, h.resp, dir)
	f.mu.Lock()
	f.keys = rotated
	f.mu.Unlock()
	if err := e.Run(context.Background()); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("first run err = %v", err)
	}
	if r := readReport(t, dir); r.KeyCheck != keysChanged || len(r.Lost) != 1 || r.Lost[0].MessageID != "m2" {
		t.Fatalf("first report = %+v", r)
	}

	if err := historyExporter(t, f, rotated, dir).Run(context.Background()); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if !f.completed {
		t.Fatal("the export session was not closed after the re-run")
	}
	r := readReport(t, dir)
	if !r.Complete || len(r.Lost) != 0 || r.KeyCheck != "" {
		t.Fatalf("second report = %+v", r)
	}
	if len(r.Folders) == 0 || r.Folders[0].Name != "inbox" || r.Folders[0].Messages != 2 {
		t.Fatalf("folders = %+v", r.Folders)
	}
	mbox := readFile(t, filepath.Join(dir, "inbox.mbox"))
	if countEntries(mbox) != 2 || !strings.Contains(mbox, "Before body") || !strings.Contains(mbox, "After body") {
		t.Fatalf("mbox = %q", mbox)
	}
}

func TestRunDropsFoldersThatAreGoneWhenItStartsOver(t *testing.T) {
	h := newKeyHistory(t)
	f := newFakeAPI(t)
	f.put("body-now", h.current.encrypt(t, mailBody("Now")))
	f.add("inbox", []fakeMessage{{id: "m1", bodyKey: "body-now", bodyKeyFP: h.current.fingerprintBytes()}})
	dir := t.TempDir()

	stale := `{"keySet":"stale","done":{"inbox":true,"f-gone":true},"offsets":{"inbox":40,"f-gone":40},"totals":{"inbox":{"messages":1}}}`
	if err := os.WriteFile(filepath.Join(dir, ".export-checkpoint.json"), []byte(stale), 0o600); err != nil {
		t.Fatalf("seed checkpoint: %v", err)
	}
	for _, name := range []string{"inbox", "f-gone"} {
		if err := os.WriteFile(filepath.Join(dir, name+".mbox"), []byte("From a@b Tue Mar  4 10:11:12 2026\nold\n\n"), 0o600); err != nil {
			t.Fatalf("seed mbox: %v", err)
		}
	}

	if err := historyExporter(t, f, h.resp, dir).Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f-gone.mbox")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale folder survived: %v", err)
	}
	mbox := readFile(t, filepath.Join(dir, "inbox.mbox"))
	if strings.Contains(mbox, "\nold\n") || countEntries(mbox) != 1 {
		t.Fatalf("mbox = %q", mbox)
	}
	if r := readReport(t, dir); !r.Complete || r.Folders[0].Messages != 1 {
		t.Fatalf("report = %+v", r)
	}
}

func pqListed(version int, current bool, k accountKeyFixture) api.AccountKey {
	key := listed(version, current, k)
	key.Scope = pgp.KeyScopeInternalPQ
	key.KeyAlgorithm = "openpgp-mldsa65-mlkem768-v6"
	return key
}

func TestUnlockAccountKeysOpensBothKeyScopes(t *testing.T) {
	h := newKeyHistory(t)
	pqOld := newAccountKey(t, pqKey, vaultPassphrase)
	pqCurrent := newAccountKey(t, pqKey, vaultPassphrase)
	two := 2
	h.resp.CurrentPqVersion = &two
	h.resp.Keys = append(h.resp.Keys, pqListed(2, true, pqCurrent), pqListed(1, false, pqOld))

	vault, keys, err := unlockWithPassphrase(h.resp, vaultPassphrase)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if len(keys) != 5 {
		t.Fatalf("keys = %d", len(keys))
	}
	for _, k := range keys {
		if k.UnlockError != "" {
			t.Fatalf("%s key %d: %s", k.Scope, k.Version, k.UnlockError)
		}
	}
	for name, k := range map[string]accountKeyFixture{"pq current": pqCurrent, "pq old": pqOld, "external": h.current} {
		plain, err := vault.Decrypt(k.encrypt(t, "mail for "+name))
		if err != nil {
			t.Fatalf("decrypt %s: %v", name, err)
		}
		if string(plain) != "mail for "+name {
			t.Fatalf("plain = %q", plain)
		}
	}

	e := &Exporter{OutDir: t.TempDir(), Keys: keys}
	if err := e.writeKeyMaterial(); err != nil {
		t.Fatal(err)
	}
	m := e.keyManifest()
	if m.CurrentVersion != 3 || m.CurrentPqVersion != 2 || len(m.Keys) != 5 {
		t.Fatalf("manifest = %+v", m)
	}
	for _, entry := range m.Keys {
		raw, err := os.ReadFile(filepath.Join(e.OutDir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatalf("%s key %d: %v", entry.Scope, entry.Version, err)
		}
		k, err := pgp.ParseKey(string(raw))
		if err != nil || k.Fingerprint() != entry.Fingerprint {
			t.Fatalf("%s key %d file holds the wrong key", entry.Scope, entry.Version)
		}
	}
	current, err := os.ReadFile(filepath.Join(e.OutDir, "private-key-encrypted.asc"))
	if err != nil || string(current) != h.current.private {
		t.Fatalf("private-key-encrypted.asc is not the current external key")
	}
}

func TestUnlockAccountKeysRejectsAnInconsistentPQList(t *testing.T) {
	h := newKeyHistory(t)
	pq := newAccountKey(t, pqKey, vaultPassphrase)
	one := 1
	cases := map[string]struct {
		mutate func(r *api.AccountKeysResponse)
		want   string
	}{
		"pq without current version": {func(r *api.AccountKeysResponse) { r.CurrentPqVersion = nil }, `unexpected key scope "internal-pq"`},
		"pq current missing":         {func(r *api.AccountKeysResponse) { two := 2; r.CurrentPqVersion = &two }, "internal-pq key version 1 disagrees with current version 2"},
		"unknown scope":              {func(r *api.AccountKeysResponse) { r.Keys[3].Scope = "internal" }, `unexpected key scope "internal"`},
		"pq listed twice":            {func(r *api.AccountKeysResponse) { r.Keys = append(r.Keys, r.Keys[3]) }, "internal-pq key version 1 is listed twice"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resp := api.AccountKeysResponse{CurrentVersion: 3, CurrentPqVersion: &one, Keys: append(append([]api.AccountKey(nil), h.resp.Keys...), pqListed(1, true, pq))}
			tc.mutate(&resp)
			_, _, err := unlockWithPassphrase(resp, vaultPassphrase)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
