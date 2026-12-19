package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testIdentity(t *testing.T) *deviceIdentity {
	t.Helper()
	d, e := loadIdentity(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func TestIdentityPersistenceAndCorruption(t *testing.T) {
	dir := t.TempDir()
	a, e := loadIdentity(dir)
	if e != nil {
		t.Fatal(e)
	}
	b, e := loadIdentity(dir)
	if e != nil || a.recipient() != b.recipient() {
		t.Fatal("identity changed")
	}
	if len(a.hwid) != 32 || !strings.HasPrefix(a.recipient(), "VLP3:") {
		t.Fatal("wrong wire format")
	}
	os.WriteFile(filepath.Join(dir, "recipient-key.pem"), []byte("broken"), 0600)
	if _, e = loadIdentity(dir); e == nil {
		t.Fatal("silently replaced corrupt key")
	}
}
func TestActivationBindingAndWindow(t *testing.T) {
	d := testIdentity(t)
	owner, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Unix(1800000000, 0)
	sign := func(id string, step int64) string {
		payload := fmt.Sprintf("VLA1.%s.%d", id, step)
		hash := sha256.Sum256([]byte(payload))
		sig, _ := ecdsa.SignASN1(rand.Reader, owner, hash[:])
		return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	for _, offset := range []int64{-2, -1, 0, 1, 2} {
		token := sign(d.fingerprint, now.Unix()/30+offset)
		if d.verifyActivation(token, true, now, &owner.PublicKey) != (offset >= -1 && offset <= 1) {
			t.Fatalf("fresh window %d", offset)
		}
		if !d.verifyActivation(token, false, now, &owner.PublicKey) {
			t.Fatal("persisted activation expired")
		}
	}
	if d.verifyActivation(sign("different", now.Unix()/30), true, now, &owner.PublicKey) {
		t.Fatal("accepted wrong recipient")
	}
	token := sign(d.fingerprint, now.Unix()/30)
	if d.verifyActivation(token, true, now, activationOwner()) {
		t.Fatal("accepted wrong signer")
	}
	if d.verifyActivation(token[:len(token)-3], true, now, &owner.PublicKey) {
		t.Fatal("accepted truncated signature")
	}
}

// Test-only encoder for Android's mixed-hash OAEP parameters.
func maskSHA1(seed []byte, n int) []byte {
	var out []byte
	for i := uint32(0); len(out) < n; i++ {
		h := sha1.New()
		h.Write(seed)
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], i)
		h.Write(c[:])
		out = append(out, h.Sum(nil)...)
	}
	return out[:n]
}
func wrapAndroid(d *deviceIdentity, key []byte) []byte {
	label := sha256.Sum256(nil)
	db := make([]byte, 223)
	copy(db, label[:])
	db[len(db)-len(key)-1] = 1
	copy(db[len(db)-len(key):], key)
	seed := make([]byte, 32)
	rand.Read(seed)
	mask := maskSHA1(seed, len(db))
	for i := range db {
		db[i] ^= mask[i]
	}
	mask = maskSHA1(db, len(seed))
	for i := range seed {
		seed[i] ^= mask[i]
	}
	em := append(append([]byte{0}, seed...), db...)
	m := new(big.Int).SetBytes(em)
	m.Exp(m, big.NewInt(int64(d.key.E)), d.key.N)
	return m.FillBytes(make([]byte, 256))
}
func lockedFixture(d *deviceIdentity, v byte) []byte {
	return lockedFixtureText(d, v, []byte("synthetic profile"))
}
func lockedFixtureText(d *deviceIdentity, v byte, plain []byte) []byte {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	key := make([]byte, 32)
	rand.Read(key)
	head := append([]byte("VLDP"), v)
	var aad []byte
	if v == 2 {
		head = append(head, []byte(d.hwid)...)
		hash := sha256.Sum256([]byte(d.hwid))
		copy(key, hash[:])
	} else {
		hash := sha256.Sum256(d.public)
		head = append(head, hash[:]...)
		head = append(head, wrapAndroid(d, key)...)
	}
	head = append(head, nonce...)
	if v == 3 {
		aad = head
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	return append(head, gcm.Seal(nil, nonce, plain, aad)...)
}
func TestLockedImportNeverReturnsSecrets(t *testing.T) {
	a := &app{dir: t.TempDir(), identity: testIdentity(t)}
	link := []byte("vless://11111111-1111-4111-8111-111111111111@private.example:443?security=tls&sni=private.example&type=ws&snispoofEnabled=1&enableMux=1&muxType=2#mylink")
	b := lockedFixtureText(a.identity, 3, link)
	r := httptest.NewRequest("POST", "/api/import/locked", bytes.NewReader(b))
	w := httptest.NewRecorder()
	a.lockedImportAPI(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var result map[string]string
	json.Unmarshal(w.Body.Bytes(), &result)
	if strings.Contains(w.Body.String(), "private.example") || strings.Contains(w.Body.String(), "11111111") {
		t.Fatal("decrypted credentials exposed")
	}
	for _, method := range []string{"GET", "POST"} {
		w = httptest.NewRecorder()
		a.library(w, httptest.NewRequest(method, "/api/library/"+result["id"], nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "private.example") {
			t.Fatal("library exposed locked config")
		}
	}
	w = httptest.NewRecorder()
	a.profile(w, httptest.NewRequest("GET", "/api/profile", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), "private.example") || !strings.Contains(w.Body.String(), "locked_import") {
		t.Fatal("active profile exposed locked config")
	}
	stored, e := os.ReadFile(filepath.Join(a.dir, "profile.json"))
	if e != nil || !bytes.Contains(stored, []byte("private.example")) {
		t.Fatal("selected runtime config missing")
	}
}
func TestLockedProfileCompatibilityAndTampering(t *testing.T) {
	d := testIdentity(t)
	other := testIdentity(t)
	for _, v := range []byte{2, 3} {
		b := lockedFixture(d, v)
		cleartext, e := d.decryptProfile(b)
		if e != nil || string(cleartext) != "synthetic profile" {
			t.Fatalf("version %d: %v", v, e)
		}
		if _, e = other.decryptProfile(b); e == nil {
			t.Fatal("wrong device accepted")
		}
		b[len(b)-1] ^= 1
		if _, e = d.decryptProfile(b); e == nil {
			t.Fatal("tampering accepted")
		}
	}
	for _, b := range [][]byte{nil, []byte("VLDP"), []byte("VLDP\x01"), []byte("VLDP\x03"), []byte("VLDP\x09")} {
		if _, e := d.decryptProfile(b); e == nil {
			t.Fatal("malformed profile accepted")
		}
	}
}
func TestFirstUseGate(t *testing.T) {
	a := &app{dir: t.TempDir(), token: "test", login: testLogin("test"), host: "localhost", identity: testIdentity(t)}
	for _, path := range []string{"/api/profile", "/api/library", "/api/start", "/api/startup", "/api/import/locked"} {
		r := httptest.NewRequest("POST", "http://localhost"+path, nil)
		r.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s was not gated: %d", path, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "http://localhost/api/identity", nil)
	r.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "PRIVATE KEY") {
		t.Fatal("invalid public identity response")
	}
}
func TestIndependentAndroidCryptoFixture(t *testing.T) {
	dir := os.Getenv("VLOAD_CRYPTO_FIXTURE")
	if dir == "" {
		t.Skip("run scripts/android_crypto_interop.py for independent Python fixtures")
	}
	d, e := loadIdentity(dir)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"v2", "v3"} {
		b, e := os.ReadFile(filepath.Join(dir, v+".vload"))
		if e != nil {
			t.Fatal(e)
		}
		clear, e := d.decryptProfile(b)
		if e != nil || string(clear) != "independent synthetic profile" {
			t.Fatal("independent decryption failed", v, e)
		}
	}
	pub, e := os.ReadFile(filepath.Join(dir, "owner.der"))
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.ParsePKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	token, e := os.ReadFile(filepath.Join(dir, "activation.txt"))
	if e != nil {
		t.Fatal(e)
	}
	if !d.verifyActivation(string(token), true, time.Now(), key.(*ecdsa.PublicKey)) {
		t.Fatal("independent activation signature failed")
	}
}
