package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func deviceTLS(dir string, ip net.IP) (string, string, error) {
	dest := filepath.Join(dir, "management-tls")
	cert, key := filepath.Join(dest, "server.crt"), filepath.Join(dest, "server.key")
	if _, e := os.Lstat(dest); os.IsNotExist(e) {
		tmp, err := os.MkdirTemp(dir, ".tls-")
		if err != nil {
			return "", "", err
		}
		defer os.RemoveAll(tmp)
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return "", "", err
		}
		t := &x509.Certificate{SerialNumber: serial, NotBefore: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2049, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{ip}}
		der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if err != nil {
			return "", "", err
		}
		priv, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return "", "", err
		}
		for name, b := range map[string]*pem.Block{"server.key": {Type: "EC PRIVATE KEY", Bytes: priv}, "server.crt": {Type: "CERTIFICATE", Bytes: der}} {
			if err = os.WriteFile(filepath.Join(tmp, name), pem.EncodeToMemory(b), 0600); err != nil {
				return "", "", err
			}
		}
		if err = os.Rename(tmp, dest); err != nil {
			return "", "", err
		}
	}
	_, err := tls.LoadX509KeyPair(cert, key)
	return cert, key, err
}
