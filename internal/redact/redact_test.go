package redact

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRedactHeadersAndBinding(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer ya29.real_secret_token_123456")
	h.Set("User-Agent", "curl/8.7.1")

	red, hashes := RedactHeadersWithBinding(h, []string{"Authorization"}, "gcloud:default")
	if strings.Contains(red["Authorization"][0], "real_secret_token") {
		t.Fatalf("secret leaked in redacted header: %s", red["Authorization"][0])
	}
	if !strings.Contains(red["Authorization"][0], "binding=gcloud:default") {
		t.Fatalf("missing binding label: %s", red["Authorization"][0])
	}
	if len(hashes) != 1 || len(hashes[0]) != 8 {
		t.Fatalf("unexpected hashes: %#v", hashes)
	}
}

func TestWireCaptureTapRaceSafe(t *testing.T) {
	src := io.NopCloser(strings.NewReader(`{"token": "Bearer supersecretvalue123"}`))
	tap := NewWireCaptureTap(src, 1024)
	out, err := io.ReadAll(tap)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || tap.TotalBytes() != int64(len(out)) {
		t.Fatalf("unexpected total=%d len=%d", tap.TotalBytes(), len(out))
	}
	capRes := ProcessCapturedBody(tap.CapturedBytes(), tap.TotalBytes(), "application/json", "", 1024)
	if capRes.Body == nil || strings.Contains(*capRes.Body, "supersecretvalue123") {
		t.Fatalf("inline secret was not redacted in body: %v", capRes.Body)
	}
}
