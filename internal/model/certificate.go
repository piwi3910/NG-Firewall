package model

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
)

var armor = regexp.MustCompile(`-----(BEGIN|END) CERTIFICATE-----`)

// Certificate reads a certificate from PEM or plain base64, with or without
// line breaks. It returns the bytes in base64.
func Certificate(s string) (string, error) {
	b64 := strings.Join(strings.Fields(armor.ReplaceAllString(s, "")), "")
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) == 0 {
		return "", errors.New("this is not a certificate")
	}
	_, err = x509.ParseCertificate(der)
	return b64, err
}
