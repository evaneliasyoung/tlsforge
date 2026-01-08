package config

import (
	"encoding/json"
	"os"
)

type Subject struct {
	CN *string `json:"CN,omitempty"`
	O  *string `json:"O,omitempty"`
	OU *string `json:"OU,omitempty"`
}

type CAConfig struct {
	CertPath string  `json:"certPath"`
	KeyPath  string  `json:"keyPath"`
	RSABits  int     `json:"rsaBits"`
	Days     int     `json:"days"`
	Subject  Subject `json:"subject"`
}

type Profile struct {
	RSABits int     `json:"rsaBits"`
	Days    int     `json:"days"`
	Subject Subject `json:"subject"`

	SANDNS []string `json:"sanDNS"`
	SANIP  []string `json:"sanIP"`

	// EKU controls (maps to OpenSSL: extendedKeyUsage = serverAuth/clientAuth)
	EKUServerAuth bool `json:"ekuServerAuth"`
	EKUClientAuth bool `json:"ekuClientAuth"`
}

type Config struct {
	OutDir   string             `json:"outDir"`
	CA       CAConfig           `json:"ca"`
	Profiles map[string]Profile `json:"profiles"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.CA.RSABits == 0 {
		c.CA.RSABits = 4096
	}
	if c.CA.Days == 0 {
		c.CA.Days = 3650
	}
	if c.CA.CertPath == "" {
		c.CA.CertPath = "ca.pem"
	}
	if c.CA.KeyPath == "" {
		c.CA.KeyPath = "ca-key.pem"
	}
	return &c, nil
}
