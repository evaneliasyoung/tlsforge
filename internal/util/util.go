package util

import (
	"fmt"
	"net"
	"os"
	"strings"
)

func ParseIPs(xs []string) ([]net.IP, error) {
	var out []net.IP
	for _, s := range xs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP in SAN: %q", s)
		}
		out = append(out, ip)
	}
	return out, nil
}

func CleanStrings(xs []string) []string {
	var out []string
	for _, s := range xs {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func EnsureDir(dir string) error {
	return os.MkdirAll(dir, 0755)
}

func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
