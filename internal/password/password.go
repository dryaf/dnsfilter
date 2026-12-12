// Package password handles the fixed Argon2id profile used by the VPN admin UI.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const prefix = "$argon2id$v=19$m=65536,t=3,p=1$"

// Hash holds a validated hash. Fixed costs also bound work for malformed files.
type Hash struct{ salt, key []byte }

func derive(value, salt []byte) []byte {
	return argon2.IDKey(value, salt, 3, 64*1024, 1, 32)
}

// Generate reads one password from standard input without putting it in argv.
func Generate(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 1027))
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if len(value) < 12 || len(value) > 1024 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("provide a single password of 12 to 1024 bytes on stdin")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	encode := base64.RawStdEncoding.EncodeToString
	return prefix + encode(salt) + "$" + encode(derive([]byte(value), salt)), nil
}

// Parse accepts only the service's PHC format and work factors.
func Parse(data string) (Hash, error) {
	data, ok := strings.CutPrefix(strings.TrimSpace(data), prefix)
	salt, key, _ := strings.Cut(data, "$")
	s, err1 := base64.RawStdEncoding.Strict().DecodeString(salt)
	k, err2 := base64.RawStdEncoding.Strict().DecodeString(key)
	if !ok || err1 != nil || err2 != nil || len(s) != 16 || len(k) != 32 {
		return Hash{}, errors.New("invalid admin hash, generate with -hashPassword")
	}
	return Hash{s, k}, nil
}

// Matches performs a constant-time comparison of derived keys.
func (h Hash) Matches(value string) bool {
	return len(value) <= 1024 && subtle.ConstantTimeCompare(h.key, derive([]byte(value), h.salt)) == 1
}
