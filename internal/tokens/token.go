package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

const EncodedLength = 52

type Hash [sha256.Size]byte

func Generate() (string, Hash, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Hash{}, err
	}
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
	return token, Sum(token), nil
}

func Sum(token string) Hash { return sha256.Sum256([]byte(token)) }

func Valid(token string) bool {
	if len(token) != EncodedLength {
		return false
	}
	for _, c := range token {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	_, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(token))
	return err == nil
}

func FromHost(host, domain string) (string, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	suffix := "." + domain
	if !strings.HasSuffix(host, suffix) {
		return "", errors.New("host is outside public domain")
	}
	token := strings.TrimSuffix(host, suffix)
	if strings.Contains(token, ".") || !Valid(token) {
		return "", errors.New("invalid capability host")
	}
	return token, nil
}
