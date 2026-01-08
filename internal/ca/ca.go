package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"path/filepath"
	"time"

	"github.com/evaneliasyoung/tlsforge/internal/config"
	"github.com/evaneliasyoung/tlsforge/internal/cryptoext"
	"github.com/evaneliasyoung/tlsforge/internal/pemio"
	"github.com/evaneliasyoung/tlsforge/internal/ui"
	"github.com/evaneliasyoung/tlsforge/internal/util"
)

func EnsureCA(cfg *config.Config) (*x509.Certificate, *rsa.PrivateKey, error) {
	caCertPath := filepath.Join(cfg.OutDir, cfg.CA.CertPath)
	caKeyPath := filepath.Join(cfg.OutDir, cfg.CA.KeyPath)

	if util.FileExists(caCertPath) && util.FileExists(caKeyPath) {
		cert, err := pemio.ReadCertPEM(caCertPath)
		if err != nil {
			return nil, nil, err
		}
		key, err := pemio.ReadRSAPrivateKeyPEM(caKeyPath, ui.ResolveCAPassphrase)
		if err != nil {
			return nil, nil, err
		}
		return cert, key, nil
	}

	passphrase, err := ui.ResolveCAPassphrase()
	if err != nil {
		return nil, nil, err
	}

	key, err := rsa.GenerateKey(rand.Reader, cfg.CA.RSABits)
	if err != nil {
		return nil, nil, err
	}

	serial, err := cryptoext.RandomSerial()
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().Add(-5 * time.Minute)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               cryptoext.ToPKIXName(cfg.CA.Subject),
		NotBefore:             now,
		NotAfter:              now.AddDate(0, 0, cfg.CA.Days),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          cryptoext.SubjectKeyID(&key.PublicKey),
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}

	if err := pemio.WriteCertPEM(caCertPath, der); err != nil {
		return nil, nil, err
	}
	if err := pemio.WriteRSAPrivateKeyPEM(caKeyPath, key, passphrase); err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}
