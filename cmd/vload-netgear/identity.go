package main

// Wire formats match Android SecurityIdentity, Activation and LockedProfileCrypto.
// Router keys are filesystem protected; this is not Android Keystore attestation.
import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const ownerPublic = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJkjHhI+jwPXY3kjcMZ42JW8OTg5bpP12cxjN0V31b1n2lfASgyFjH2NPyt+nXSncApoFBtgnrMnRFKEEYmBYCw=="
const lockedLimit = 8 * 1024 * 1024

type deviceIdentity struct {
	key               *rsa.PrivateKey
	public            []byte
	fingerprint, hwid string
}

func loadIdentity(dir string) (*deviceIdentity, error) {
	path := filepath.Join(dir, "recipient-key.pem")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			return nil, e
		}
		data = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		// An existing incomplete/corrupt key is never silently replaced.
		if err = privateNewIdentity(path, data); err != nil && !os.IsExist(err) {
			return nil, err
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 {
		return nil, errors.New("invalid device identity")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid device identity")
	}
	if key.N.BitLen() != 2048 || key.E != 65537 {
		return nil, errors.New("invalid device identity")
	}
	if err = key.Validate(); err != nil {
		return nil, errors.New("invalid device identity")
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(pub)
	// A stable installation ID until a verified hardware serial source is available.
	// Do not call this a physical HWID in the UI.
	return &deviceIdentity{key: key, public: pub, fingerprint: base64.RawURLEncoding.EncodeToString(digest[:]), hwid: strings.ToUpper(hex.EncodeToString(digest[:16]))}, nil
}
func privateNewIdentity(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-identity-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	// Link publishes the complete key atomically and never replaces an existing key.
	return os.Link(f.Name(), path)
}
func privateAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".identity-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func (d *deviceIdentity) recipient() string {
	return "VLP3:" + base64.RawURLEncoding.EncodeToString(d.public)
}
func (d *deviceIdentity) request() string { return "VLR1." + d.fingerprint }
func (d *deviceIdentity) verifyActivation(token string, fresh bool, now time.Time, owner *ecdsa.PublicKey) bool {
	if len(token) >= 1024 {
		return false
	}
	p := strings.Split(strings.TrimSpace(token), ".")
	if len(p) != 4 || p[0] != "VLA1" || p[1] != d.fingerprint {
		return false
	}
	step, err := strconv.ParseInt(p[2], 10, 64)
	if err != nil || step < 0 {
		return false
	}
	current := now.Unix() / 30
	if fresh && (step < current-1 || step > current+1) {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[3])
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(strings.Join(p[:3], ".")))
	return ecdsa.VerifyASN1(owner, digest[:], sig)
}
func activationOwner() *ecdsa.PublicKey {
	der, _ := base64.StdEncoding.DecodeString(ownerPublic)
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		panic("invalid compiled activation public key")
	}
	return key.(*ecdsa.PublicKey)
}
func (d *deviceIdentity) active(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "activation.v1"))
	return err == nil && d.verifyActivation(string(b), false, time.Now(), activationOwner())
}
func (d *deviceIdentity) accept(dir, token string) error {
	if !d.verifyActivation(token, true, time.Now(), activationOwner()) {
		return errors.New("invalid or expired activation code; check both clocks and request a fresh code for this router")
	}
	return privateAtomic(filepath.Join(dir, "activation.v1"), []byte(strings.TrimSpace(token)))
}
func openGCM(key, nonce, encrypted, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, encrypted, aad)
}
func (d *deviceIdentity) decryptProfile(data []byte) ([]byte, error) {
	if len(data) < 5 || string(data[:4]) != "VLDP" {
		return nil, errors.New("not a locked profile")
	}
	switch data[4] {
	case 1:
		return nil, errors.New("older HWID format requires re-export")
	case 2:
		if len(data) < 65 || len(data) > lockedLimit+65 {
			return nil, errors.New("invalid HWID-locked profile")
		}
		hwid := strings.ToUpper(string(data[5:37]))
		if subtle.ConstantTimeCompare([]byte(hwid), []byte(d.hwid)) != 1 {
			return nil, errors.New("profile belongs to another device; re-export for this router")
		}
		key := sha256.Sum256([]byte(hwid))
		defer clear(key[:])
		result, err := openGCM(key[:], data[37:49], data[49:], nil)
		if err != nil {
			return nil, errors.New("damaged HWID-locked profile")
		}
		return result, nil
	case 3:
		const header = 305
		if len(data) < header+16 || len(data) > lockedLimit+header+16 {
			return nil, errors.New("invalid locked-profile format")
		}
		digest := sha256.Sum256(d.public)
		if subtle.ConstantTimeCompare(data[5:37], digest[:]) != 1 {
			return nil, errors.New("profile belongs to another recipient; re-export for this router")
		}
		// Android uses SHA-256 OAEP with MGF1-SHA1 (not MGF1-SHA256).
		key, err := d.key.Decrypt(rand.Reader, data[37:293], &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1})
		if err != nil {
			return nil, errors.New("damaged locked profile")
		}
		defer clear(key)
		if len(key) != 32 {
			return nil, errors.New("invalid wrapped key")
		}
		result, err := openGCM(key, data[293:305], data[305:], data[:305])
		if err != nil {
			return nil, errors.New("damaged locked profile")
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unsupported locked-profile version %d", data[4])
	}
}
