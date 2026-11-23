package interop

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

type signature struct {
	Name      string
	Vkey      string
	KeyID     uint32 `json:"key_id"`
	PublicKey string `json:"public_key_hex"`
	Signature string `json:"signature_hex"`
	Line      string `json:"signature_line"`
	Message   string
	Timestamp uint64
}

func TestRustNoteVector(t *testing.T) {
	b, err := os.ReadFile("../../sdk/vectors/note.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Note         string
		Text         string    `json:"note_text"`
		Log          signature `json:"log_signature"`
		Cosignatures []signature
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	log, err := note.NewVerifier(f.Log.Vkey)
	if err != nil {
		t.Fatal(err)
	}
	verifiers := []note.Verifier{log}
	check := func(t *testing.T, s signature, v note.Verifier) {
		t.Helper()
		if v.Name() != s.Name || v.KeyHash() != s.KeyID {
			t.Fatal("name/key ID mismatch")
		}
		raw, err := hex.DecodeString(s.Signature)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Verify([]byte(f.Text), raw) {
			t.Fatal("signature rejected")
		}
		key, err := hex.DecodeString(s.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.SplitN(s.Vkey, "+", 3)
		wire, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || !strings.EqualFold(hex.EncodeToString(wire[1:]), s.PublicKey) {
			t.Fatal("vkey public key mismatch")
		}
		line, err := base64.StdEncoding.DecodeString(strings.Fields(s.Line)[2])
		if err != nil || binary.BigEndian.Uint32(line[:4]) != s.KeyID || hex.EncodeToString(line[4:]) != s.Signature {
			t.Fatal("signature line mismatch")
		}
		if s.Message != "" {
			if binary.BigEndian.Uint64(raw[:8]) != s.Timestamp || !ed25519.Verify(key, []byte(s.Message), raw[8:]) {
				t.Fatal("message/timestamp mismatch")
			}
		}
		bad := append([]byte(nil), raw...)
		bad[len(bad)-1] ^= 1
		if v.Verify([]byte(f.Text), bad) {
			t.Fatal("corrupt signature accepted")
		}
		if v.Verify([]byte(strings.Replace(f.Text, "\n5\n", "\n6\n", 1)), raw) {
			t.Fatal("changed tree size accepted")
		}
		if v.Verify([]byte(f.Text), raw[:len(raw)-1]) {
			t.Fatal("truncated signature accepted")
		}
		if s.Message != "" {
			bad = append([]byte(nil), raw...)
			bad[7] ^= 1
			if v.Verify([]byte(f.Text), bad) {
				t.Fatal("changed timestamp accepted")
			}
		}
	}
	t.Run("log", func(t *testing.T) { check(t, f.Log, log) })
	for _, s := range f.Cosignatures {
		v, err := torchwood.NewCosignatureVerifier(s.Vkey)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(s.Name, func(t *testing.T) { check(t, s, v) })
		verifiers = append(verifiers, v)
	}
	n, err := note.Open([]byte(f.Note), note.VerifierList(verifiers...))
	if err != nil {
		t.Fatal(err)
	}
	if n.Text != f.Text || len(n.Sigs) != 4 || len(n.UnverifiedSigs) != 0 {
		t.Fatal("unexpected parsed note")
	}
	// sumdb/note deliberately preserves signatures from unknown witnesses.
	n, err = note.Open([]byte(f.Note), note.VerifierList(log))
	if err != nil || len(n.Sigs) != 1 || len(n.UnverifiedSigs) != 3 {
		t.Fatal("unknown signature behavior changed")
	}
	for name, bad := range map[string]string{
		"changed body":          strings.Replace(f.Note, "\n5\n", "\n6\n", 1),
		"missing separator":     strings.Replace(f.Note, "\n\n", "\n", 1),
		"missing final newline": strings.TrimSuffix(f.Note, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := note.Open([]byte(bad), note.VerifierList(verifiers...)); err == nil {
				t.Fatal("malformed/tampered note accepted")
			}
		})
	}
	t.Log("verified log + 3 C2SP cosignatures, vkeys/key IDs/lines/messages; rejected body/signature/timestamp/truncation/framing mutations")
}
