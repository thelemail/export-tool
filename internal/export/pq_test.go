package export

import (
	"bytes"
	"testing"

	"github.com/thelemail/trust/profile"
)

func TestExportOpensPostQuantumMail(t *testing.T) {
	k := newTestKeyFor(t, profile.MailPQV1)
	plaintext := []byte("Subject: hello\r\n\r\npost-quantum body\r\n")
	got, err := k.vault.Decrypt(k.encrypt(t, plaintext))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted %q", got)
	}
}
