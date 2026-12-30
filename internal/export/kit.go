package export

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thelemail/trust"
	"github.com/thelemail/trust/attframe"
	"github.com/thelemail/trust/pgp"
	"github.com/thelemail/trust/recoverykit"
	"github.com/thelemail/trust/tlog"
)

const (
	kitReportFile   = "kit-report.json"
	decryptedDir    = "decrypted"
	attachmentMagic = "TMA1"
	maxNameBytes    = 200
)

var (
	ErrKitIncomplete = errors.New("some files could not be decrypted")
	ErrOutNotEmpty   = errors.New("the output directory must be new or empty")

	errNotRegular  = errors.New("not a regular file; links are not followed")
	errInlineArmor = errors.New("the file has an encrypted block inside other text; save that block to its own file")
)

type KitOpener struct {
	Contents *recoverykit.Contents
	OutDir   string
	Output   io.Writer
	Now      func() time.Time

	keys []*pgp.Key
}

type kitKey struct {
	Purpose     string `json:"purpose"`
	KeyEpoch    int64  `json:"keyEpoch"`
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
}

type kitFile struct {
	File   string `json:"file"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

type kitReport struct {
	GeneratedAt      time.Time `json:"generatedAt"`
	Complete         bool      `json:"complete"`
	KitID            string    `json:"kitId"`
	AccountID        string    `json:"accountId"`
	SnapshotRevision int64     `json:"snapshotRevision"`
	StateRevision    int64     `json:"stateRevision"`
	CapturedAt       string    `json:"capturedAt"`
	PublicLog        string    `json:"publicLog"`
	Keys             []kitKey  `json:"keys"`
	Decrypted        []kitFile `json:"decrypted"`
	Failed           []kitFile `json:"failed"`
	NotEncrypted     []string  `json:"notEncrypted"`
}

func ReadKitFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, recoverykit.MaxPackageBytes+1))
}

func (o *KitOpener) Run(passphrase, source string) error {
	locked, err := o.Contents.LockKeys(passphrase)
	if err != nil {
		return err
	}
	if o.keys, err = o.Contents.PrivateKeys(); err != nil {
		return err
	}
	if source != "" {
		if source, err = filepath.Abs(source); err != nil {
			return err
		}
		if _, err := os.Stat(source); err != nil {
			return err
		}
	}
	if err := o.prepareOut(); err != nil {
		return err
	}
	r := kitReport{
		GeneratedAt: o.Now().UTC(), KitID: o.Contents.Header.KitID, AccountID: o.Contents.Header.AccountID,
		SnapshotRevision: o.Contents.Manifest.SnapshotRevision, StateRevision: o.Contents.Head.StateRevision, CapturedAt: o.Contents.Manifest.CapturedAt,
		PublicLog: o.Contents.CheckEvidence(trust.Active(), tlog.Active()),
		Keys:      []kitKey{}, Decrypted: []kitFile{}, Failed: []kitFile{}, NotEncrypted: []string{},
	}
	for _, k := range locked {
		name := filepath.Join(keysDir, k.Name)
		if err := os.WriteFile(filepath.Join(o.OutDir, name), []byte(k.Armored), 0o600); err != nil {
			return err
		}
		r.Keys = append(r.Keys, kitKey{Purpose: k.Purpose, KeyEpoch: k.KeyEpoch, Fingerprint: k.Fingerprint, File: filepath.ToSlash(name)})
	}
	if source != "" {
		if err := o.decryptAll(source, &r); err != nil {
			return err
		}
	}
	r.Complete = len(r.Failed) == 0
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.OutDir, kitReportFile), append(raw, '\n'), 0o600); err != nil {
		return err
	}
	o.print(r, source != "")
	if !r.Complete {
		return ErrKitIncomplete
	}
	return nil
}

func (o *KitOpener) prepareOut() error {
	entries, err := os.ReadDir(o.OutDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(entries) > 0 {
		return ErrOutNotEmpty
	}
	return os.MkdirAll(filepath.Join(o.OutDir, keysDir), 0o700)
}

func (o *KitOpener) print(r kitReport, decrypted bool) {
	_, _ = fmt.Fprintf(o.Output, "Private keys saved to %[2]s, locked with your passphrase: %[1]d\n", len(r.Keys), filepath.Join(o.OutDir, keysDir))
	_, _ = fmt.Fprintf(o.Output, "This kit was made at %s. Keys created after that are not in it.\n", r.CapturedAt)
	if !decrypted {
		return
	}
	_, _ = fmt.Fprintf(o.Output, "Files decrypted into %[2]s: %[1]d\nFiles left alone because they were not encrypted: %[3]d\n", len(r.Decrypted), filepath.Join(o.OutDir, decryptedDir), len(r.NotEncrypted))
	for _, f := range r.Failed {
		_, _ = fmt.Fprintf(o.Output, "  could not decrypt %s: %s\n", f.File, f.Error)
	}
}

func (o *KitOpener) decryptAll(source string, r *kitReport) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	base, start := source, "."
	if !info.IsDir() {
		base, start = filepath.Split(source)
	}
	in, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenRoot(o.OutDir)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	outInfo, err := out.Stat(".")
	if err != nil {
		return err
	}
	return fs.WalkDir(in.FS(), start, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return r.fail(name, err)
		}
		if d.IsDir() {
			if info, err := d.Info(); err == nil && os.SameFile(info, outInfo) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return r.fail(name, errNotRegular)
		}
		raw, err := in.ReadFile(name)
		if err != nil {
			return r.fail(name, err)
		}
		plain, suffix, encrypted, err := o.decryptFile(raw)
		if err != nil {
			return r.fail(name, err)
		}
		if !encrypted {
			r.NotEncrypted = append(r.NotEncrypted, name)
			return nil
		}
		written, err := save(out, name, suffix, plain)
		if err != nil {
			return err
		}
		r.Decrypted = append(r.Decrypted, kitFile{File: name, Output: written})
		return nil
	})
}

func (r *kitReport) fail(name string, err error) error {
	r.Failed = append(r.Failed, kitFile{File: name, Error: err.Error()})
	return nil
}

func (o *KitOpener) decryptFile(raw []byte) (plain []byte, suffix string, encrypted bool, err error) {
	text := string(raw)
	switch {
	case bytes.HasPrefix(bytes.TrimSpace(raw), []byte(pgpBegin)) || looksLikeMessage(raw):
		if plain, err = o.open(raw); err != nil {
			return nil, "", true, err
		}
	case isPgpEncryptedMime(text):
		plain = raw
	case strings.Contains(text, pgpBegin):
		return nil, "", true, errInlineArmor
	default:
		return nil, "", false, nil
	}
	if bytes.HasPrefix(plain, []byte(attachmentMagic)) {
		header, payload, err := attframe.Parse(plain)
		if err != nil {
			return nil, "", true, err
		}
		return payload, "-" + safeName(header.Filename), true, nil
	}
	inner := unwrapPgpMime(o, string(plain))
	if isPgpEncryptedMime(inner) {
		_, err := o.DecryptExternal([]byte(extractPgpArmor(inner)))
		if err == nil {
			err = errors.New("too many layers of encryption")
		}
		return nil, "", true, err
	}
	return []byte(inner), "", true, nil
}

func (o *KitOpener) open(raw []byte) ([]byte, error) {
	out, err := pgp.Open(pgp.Storage, o.keys, raw, nil)
	if err == nil {
		return out.Data, nil
	}
	if plain, externalErr := o.DecryptExternal(raw); externalErr == nil {
		return plain, nil
	}
	return nil, err
}

func (o *KitOpener) DecryptExternal(raw []byte) ([]byte, error) {
	out, err := pgp.Open(pgp.External, o.keys, raw, nil)
	return out.Data, err
}

func save(out *os.Root, source, suffix string, plain []byte) (string, error) {
	dir, name := path.Split(source)
	for _, ext := range []string{".asc", ".pgp", ".gpg"} {
		if stem, ok := strings.CutSuffix(name, ext); ok && stem != "" {
			name = stem
			break
		}
	}
	name += suffix
	dir = path.Join(decryptedDir, dir)
	if err := out.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	ext := path.Ext(name)
	for n := 1; ; n++ {
		candidate := name
		if n > 1 {
			candidate = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, ext), n, ext)
		}
		target := path.Join(dir, candidate)
		f, err := out.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(plain)
		return target, errors.Join(err, f.Close())
	}
}

func looksLikeMessage(raw []byte) bool {
	if len(raw) < 3 || raw[0]&0x80 == 0 {
		return false
	}
	const encryptedKey, marker = 1, 10
	tag := raw[0] & 0x3f
	version := raw[2]
	if raw[0]&0x40 == 0 {
		tag >>= 2
		if raw[0]&3 == 1 && len(raw) > 3 {
			version = raw[3]
		}
	} else if raw[1] >= 192 && raw[1] < 224 && len(raw) > 3 {
		version = raw[3]
	}
	switch tag {
	case encryptedKey:
		return version == 3 || version == 6
	case marker:
		return bytes.Equal(raw[2:min(5, len(raw))], []byte("PGP"))
	}
	return false
}

func safeName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`/\:*?"<>|`, r) || unicode.Is(unicode.Bidi_Control, r) {
			return '_'
		}
		return r
	}, name)
	for len(name) > maxNameBytes {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	if strings.Trim(name, ". _") == "" {
		return "attachment"
	}
	return name
}
