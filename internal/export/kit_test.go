package export

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/thelemail/go-crypto/openpgp"

	"github.com/thelemail/trust/attframe"
	"github.com/thelemail/trust/pgp"
	"github.com/thelemail/trust/profile"
	"github.com/thelemail/trust/recoverykit"
	"github.com/thelemail/trust/recoverykit/recoverykittest"
)

const testKitPassphrase = "a passphrase for tests"

func openTestKit(t *testing.T) (*recoverykit.Contents, *pgp.Key, *pgp.Key) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	mail, err := pgp.Generate(profile.MailClassicV1, "Calloway", "calloway@thelemail.test", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	pq, err := pgp.Generate(profile.MailPQV1, "Calloway", "calloway@thelemail.test", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	authority, err := recoverykittest.Authority(rand.Reader, now)
	if err != nil {
		t.Fatal(err)
	}
	amk := make([]byte, 32)
	if _, err := rand.Read(amk); err != nil {
		t.Fatal(err)
	}
	account := recoverykittest.Account{
		ID: uuid.New(), AMK: amk, Mail: []*openpgp.Entity{mail.Entity}, PQ: []*openpgp.Entity{pq.Entity},
		Authority: authority, Revision: 1, Now: now, Rand: rand.Reader,
	}
	sources, err := account.Sources()
	if err != nil {
		t.Fatal(err)
	}
	pkg, phrase, err := recoverykit.Create(recoverykit.CreateInput{AMK: amk, Origin: "https://thelemail.test", Sources: sources, Now: now, Rand: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	contents, err := recoverykit.Open(pkg, phrase)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(contents.Clear)
	return contents, publicOnly(t, mail), publicOnly(t, pq)
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func kitReportOf(t *testing.T, out string) kitReport {
	t.Helper()
	var r kitReport
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, kitReportFile))), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOpenKitSavesLockedKeysAndDecryptsFiles(t *testing.T) {
	contents, mail, pq := openTestKit(t)
	dir := t.TempDir()
	source, out := filepath.Join(dir, "mail"), filepath.Join(dir, "out")
	message := "Subject: hello\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
	armored, err := pgp.ArmorMessage(encryptTo(t, mail, []byte("Content-Type: text/plain\r\n\r\ninner\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	mime := "Subject: outside\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n" + armored + "\r\n--b--\r\n"
	frame, err := attframe.Build(attframe.Header{Version: 1, Filename: "../plan.pdf", ContentType: "application/pdf", Disposition: attframe.DispositionAttachment}, []byte("pdf"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(source, "one.eml.pgp"), encryptTo(t, mail, []byte(message)))
	write(t, filepath.Join(source, "sub", "two.eml"), encryptTo(t, pq, []byte(message)))
	write(t, filepath.Join(source, "three.eml"), []byte(mime))
	write(t, filepath.Join(source, "four"), encryptTo(t, mail, frame))
	write(t, filepath.Join(source, "notes.txt"), []byte("plain"))

	opener := &KitOpener{Contents: contents, OutDir: out, Output: io.Discard, Now: time.Now}
	if err := opener.Run(testKitPassphrase, source); err != nil {
		t.Fatal(err)
	}

	if got := read(t, filepath.Join(out, "decrypted", "one.eml")); got != message {
		t.Errorf("one.eml = %q", got)
	}
	if got := read(t, filepath.Join(out, "decrypted", "sub", "two.eml")); got != message {
		t.Errorf("two.eml = %q", got)
	}
	if got := read(t, filepath.Join(out, "decrypted", "three.eml")); !strings.Contains(got, "Subject: outside") || !strings.Contains(got, "inner") {
		t.Errorf("three.eml = %q", got)
	}
	if got := read(t, filepath.Join(out, "decrypted", "four-.._plan.pdf")); got != "pdf" {
		t.Errorf("attachment = %q", got)
	}
	r := kitReportOf(t, out)
	if !r.Complete || len(r.Decrypted) != 4 || len(r.NotEncrypted) != 1 || len(r.Failed) != 0 {
		t.Errorf("report = %+v", r)
	}
	if len(r.Keys) != 2 || r.CapturedAt != contents.Manifest.CapturedAt {
		t.Errorf("report keys = %+v, captured %s", r.Keys, r.CapturedAt)
	}
	for _, k := range r.Keys {
		key, err := pgp.ParseKey(read(t, filepath.Join(out, k.File)))
		if err != nil {
			t.Fatal(err)
		}
		if key.Unlocked() {
			t.Errorf("%s was written unlocked", k.File)
		}
		if err := key.Unlock([]byte(testKitPassphrase)); err != nil {
			t.Errorf("unlock %s: %v", k.File, err)
		}
	}
}

func TestOpenKitReportsEveryFileItCannotDecrypt(t *testing.T) {
	contents, mail, _ := openTestKit(t)
	stranger := newTestKey(t)
	dir := t.TempDir()
	source, out := filepath.Join(dir, "mail"), filepath.Join(dir, "out")
	damaged := encryptTo(t, mail, []byte("damaged"))
	damaged[len(damaged)-1] ^= 1
	write(t, filepath.Join(source, "damaged.pgp"), damaged)
	write(t, filepath.Join(source, "stranger.pgp"), stranger.encrypt(t, []byte("not ours")))
	write(t, filepath.Join(source, "quoted.txt"), []byte("see below\n"+stranger.encryptArmored(t, []byte("x"))))
	write(t, filepath.Join(source, "good.pgp"), encryptTo(t, mail, []byte("good")))

	if err := os.Symlink(filepath.Join(source, "good.pgp"), filepath.Join(source, "link.pgp")); err != nil {
		t.Fatal(err)
	}

	opener := &KitOpener{Contents: contents, OutDir: out, Output: io.Discard, Now: time.Now}
	if err := opener.Run(testKitPassphrase, source); !errors.Is(err, ErrKitIncomplete) {
		t.Fatalf("err = %v", err)
	}
	r := kitReportOf(t, out)
	if r.Complete || len(r.Failed) != 4 || len(r.Decrypted) != 1 {
		t.Errorf("report = %+v", r)
	}
	if got := read(t, filepath.Join(out, "decrypted", "good")); got != "good" {
		t.Errorf("good = %q", got)
	}
}

func TestOpenKitRefusesToMixWithExistingFiles(t *testing.T) {
	contents, _, _ := openTestKit(t)
	out := t.TempDir()
	write(t, filepath.Join(out, "mine.txt"), []byte("keep"))
	opener := &KitOpener{Contents: contents, OutDir: out, Output: io.Discard, Now: time.Now}
	if err := opener.Run(testKitPassphrase, ""); !errors.Is(err, ErrOutNotEmpty) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenKitSkipsItsOwnOutputInsideTheSource(t *testing.T) {
	contents, mail, _ := openTestKit(t)
	source := t.TempDir()
	write(t, filepath.Join(source, "a.asc"), encryptTo(t, mail, []byte("first")))
	write(t, filepath.Join(source, "a.pgp"), encryptTo(t, mail, []byte("second")))
	out := filepath.Join(source, "out")
	opener := &KitOpener{Contents: contents, OutDir: out, Output: io.Discard, Now: time.Now}
	if err := opener.Run(testKitPassphrase, source); err != nil {
		t.Fatal(err)
	}
	r := kitReportOf(t, out)
	if len(r.Decrypted) != 2 || len(r.NotEncrypted) != 0 {
		t.Errorf("report = %+v", r)
	}
	if first, second := read(t, filepath.Join(out, "decrypted", "a")), read(t, filepath.Join(out, "decrypted", "a-2")); first != "first" || second != "second" {
		t.Errorf("a = %q, a-2 = %q", first, second)
	}
}
