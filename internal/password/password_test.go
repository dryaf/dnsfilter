package password

import (
	"strings"
	"testing"
)

func TestHashPassword(t *testing.T) {
	for _, value := range []string{"short", strings.Repeat("x", 1025), "multiple lines\nnot allowed"} {
		if _, err := Generate(strings.NewReader(value)); err == nil {
			t.Error("bad input accepted")
		}
	}
	hash, err := Generate(strings.NewReader("a long test password\n"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(hash + "\n")
	if err != nil || !parsed.Matches("a long test password") || parsed.Matches("wrong") {
		t.Fatal("hash verification", err)
	}
	for _, bad := range []string{"", hash + "x", strings.Replace(hash, "65536", "99999999", 1)} {
		if _, err := Parse(bad); err == nil {
			t.Error("accepted invalid hash")
		}
	}
}
