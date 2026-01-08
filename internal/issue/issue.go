package issue

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"time"

	"github.com/evaneliasyoung/tlsforge/internal/config"
	"github.com/evaneliasyoung/tlsforge/internal/cryptoext"
	"github.com/evaneliasyoung/tlsforge/internal/pemio"
	"github.com/evaneliasyoung/tlsforge/internal/util"
)

func IssueOne(cfg *config.Config, profileKey string, p config.Profile, caCert *x509.Certificate, caKey *rsa.PrivateKey) error {
	if p.RSABits == 0 {
		p.RSABits = 4096
	}
	if p.Days == 0 {
		p.Days = 365
	}

	dnsNames := util.CleanStrings(p.SANDNS)
	ipAddrs, err := util.ParseIPs(p.SANIP)
	if err != nil {
		return err
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, p.RSABits)
	if err != nil {
		return err
	}

	serial, err := cryptoext.RandomSerial()
	if err != nil {
		return err
	}

	ekus := ProfileEKUs(p)

	now := time.Now().Add(-5 * time.Minute)
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      cryptoext.ToPKIXName(p.Subject),
		NotBefore:    now,
		NotAfter:     now.AddDate(0, 0, p.Days),

		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,

		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           ekus,
		SubjectKeyId:          cryptoext.SubjectKeyID(&leafKey.PublicKey),
		AuthorityKeyId:        caCert.SubjectKeyId,
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}

	outCert := filepath.Join(cfg.OutDir, fmt.Sprintf("%s-cert.pem", profileKey))
	outKey := filepath.Join(cfg.OutDir, fmt.Sprintf("%s-key.pem", profileKey))
	outFull := filepath.Join(cfg.OutDir, fmt.Sprintf("%s-fullchain.pem", profileKey))

	if err := pemio.WriteCertPEM(outCert, der); err != nil {
		return err
	}
	if err := pemio.WriteRSAPrivateKeyPEM(outKey, leafKey, nil); err != nil {
		return err
	}
	if err := pemio.WriteFullChainPEM(outFull, der, caCert.Raw); err != nil {
		return err
	}

	return nil
}

func ProfileEKUs(p config.Profile) []x509.ExtKeyUsage {
	var ekus []x509.ExtKeyUsage
	if p.EKUServerAuth {
		ekus = append(ekus, x509.ExtKeyUsageServerAuth)
	}
	if p.EKUClientAuth {
		ekus = append(ekus, x509.ExtKeyUsageClientAuth)
	}
	if len(ekus) == 0 {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} // default
	}
	return ekus
}
