package pemio

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/youmark/pkcs8"
)

// ReadRSAPrivateKeyPEM reads either:
// - "RSA PRIVATE KEY" (PKCS#1, unencrypted)
// - "PRIVATE KEY" (PKCS#8, unencrypted)
// - "ENCRYPTED PRIVATE KEY" (PKCS#8, encrypted)
func ReadRSAPrivateKeyPEM(path string, passphraseFn func() ([]byte, error)) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("invalid key PEM: %s", path)
	}

	switch block.Type {
	case "RSA PRIVATE KEY":
		// PKCS#1
		return x509.ParsePKCS1PrivateKey(block.Bytes)

	case "PRIVATE KEY":
		// PKCS#8
		kAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		k, ok := kAny.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not RSA")
		}
		return k, nil

	case "ENCRYPTED PRIVATE KEY":
		// Encrypted PKCS#8
		pass, err := passphraseFn()
		if err != nil {
			return nil, err
		}
		if len(pass) == 0 {
			return nil, errors.New("encrypted key but no passphrase provided")
		}

		kAny, err := pkcs8.ParsePKCS8PrivateKey(block.Bytes, pass)
		if err != nil {
			return nil, err
		}
		k, ok := kAny.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not RSA")
		}
		return k, nil

	default:
		return nil, fmt.Errorf("unsupported PEM block type %q in %s", block.Type, path)
	}
}

// WriteRSAPrivateKeyPEM writes the key as PKCS#8.
// If passphrase is non-empty, it writes "ENCRYPTED PRIVATE KEY" (Encrypted PKCS#8).
// If passphrase is empty, it writes "PRIVATE KEY" (unencrypted PKCS#8).
func WriteRSAPrivateKeyPEM(path string, key *rsa.PrivateKey, passphrase []byte) error {
	der, err := pkcs8.MarshalPrivateKey(key, passphrase, pkcs8.DefaultOpts)
	if err != nil {
		return err
	}

	blockType := "PRIVATE KEY"
	if len(passphrase) > 0 {
		blockType = "ENCRYPTED PRIVATE KEY"
	}

	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
		Type:  blockType,
		Bytes: der,
	}), 0600)
}

func ReadCertPEM(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid cert PEM: %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func WriteCertPEM(path string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
}

func WriteFullChainPEM(path string, leafDER []byte, caDER []byte) error {
	var sb strings.Builder
	sb.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	sb.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return os.WriteFile(path, []byte(sb.String()), 0644)
}
