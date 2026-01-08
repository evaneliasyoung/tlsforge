package cryptoext

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"

	"github.com/evaneliasyoung/tlsforge/internal/config"
)

func ToPKIXName(s config.Subject) pkix.Name {
	var name pkix.Name
	if s.CN != nil && strings.TrimSpace(*s.CN) != "" {
		name.CommonName = strings.TrimSpace(*s.CN)
	}
	if s.O != nil && strings.TrimSpace(*s.O) != "" {
		name.Organization = []string{strings.TrimSpace(*s.O)}
	}
	if s.OU != nil && strings.TrimSpace(*s.OU) != "" {
		name.OrganizationalUnit = []string{strings.TrimSpace(*s.OU)}
	}
	return name
}

func SubjectKeyID(pub any) []byte {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(spki)
	return sum[:]
}

func RandomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
