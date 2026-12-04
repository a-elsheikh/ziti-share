package tokens

import "testing"

func TestGenerateAndHostParsing(t *testing.T) {
	token, hash, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !Valid(token) || len(token) != EncodedLength {
		t.Fatalf("invalid generated token %q", token)
	}
	parsed, err := FromHost(token+".share.example.com", "share.example.com")
	if err != nil || parsed != token {
		t.Fatalf("parse = %q, %v", parsed, err)
	}
	if Sum(parsed) != hash {
		t.Fatal("generated hash differs")
	}
}

func TestRejectMalformedHosts(t *testing.T) {
	valid, _, _ := Generate()
	for _, host := range []string{"share.example.com", "x." + valid + ".share.example.com", valid + ".evil.example", "INVALID.share.example.com", "short.share.example.com"} {
		if _, err := FromHost(host, "share.example.com"); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
}
