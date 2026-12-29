package credproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AWSCredentials represents real short-lived or static host AWS credentials resolved outside the sandbox.
type AWSCredentials struct {
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	SessionToken    string    `json:"SessionToken,omitempty"`
	Region          string    `json:"Region,omitempty"`
	ExpiresAt       time.Time `json:"Expiration,omitempty"`
}

// ParsedSigV4Auth holds parsed fields from an incoming `Authorization: AWS4-HMAC-SHA256 ...` header.
type ParsedSigV4Auth struct {
	AccessKeyID   string
	Date          string
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
}

// ParseSigV4Authorization parses an `Authorization: AWS4-HMAC-SHA256 ...` header value.
func ParseSigV4Authorization(hdr string) (*ParsedSigV4Auth, bool) {
	trimmed := strings.TrimSpace(hdr)
	if !strings.HasPrefix(trimmed, "AWS4-HMAC-SHA256 ") {
		return nil, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "AWS4-HMAC-SHA256 "))
	out := &ParsedSigV4Auth{}
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Credential":
			segs := strings.Split(v, "/")
			if len(segs) != 5 || segs[4] != "aws4_request" {
				return nil, false
			}
			out.AccessKeyID = segs[0]
			out.Date = segs[1]
			out.Region = segs[2]
			out.Service = segs[3]
		case "SignedHeaders":
			for _, sh := range strings.Split(v, ";") {
				sh = strings.ToLower(strings.TrimSpace(sh))
				if sh != "" {
					out.SignedHeaders = append(out.SignedHeaders, sh)
				}
			}
		case "Signature":
			out.Signature = v
		}
	}
	if out.AccessKeyID == "" || out.Date == "" || out.Region == "" || out.Service == "" {
		return nil, false
	}
	return out, true
}

// ResignRequestSigV4 recomputes full AWS4-HMAC-SHA256 headers on req using real host AWSCredentials.
func ResignRequestSigV4(req *http.Request, body []byte, parsed *ParsedSigV4Auth, real AWSCredentials, now time.Time) error {
	if parsed == nil {
		return fmt.Errorf("nil parsed SigV4 auth")
	}
	if real.AccessKeyID == "" || real.SecretAccessKey == "" {
		return fmt.Errorf("empty real AWS credentials")
	}

	// Preserve valid incoming X-Amz-Date if present so timestamp-bound request metadata stays consistent,
	// otherwise stamp current UTC time.
	amzDate := strings.TrimSpace(req.Header.Get("X-Amz-Date"))
	dateScope := parsed.Date
	if len(amzDate) == 16 && strings.HasSuffix(amzDate, "Z") {
		dateScope = amzDate[:8]
	} else {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		amzDate = now.UTC().Format("20060102T150405Z")
		dateScope = amzDate[:8]
		req.Header.Set("X-Amz-Date", amzDate)
	}

	// Set or remove X-Amz-Security-Token to match real host credentials
	if real.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", real.SessionToken)
	} else {
		req.Header.Del("X-Amz-Security-Token")
	}

	// Compute payload hash (respecting UNSIGNED-PAYLOAD for S3 streaming when requested)
	incomingContentSHA := strings.TrimSpace(req.Header.Get("X-Amz-Content-Sha256"))
	var payloadHash string
	if incomingContentSHA == "UNSIGNED-PAYLOAD" {
		payloadHash = "UNSIGNED-PAYLOAD"
	} else {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
		if incomingContentSHA != "" || parsed.Service == "s3" {
			req.Header.Set("X-Amz-Content-Sha256", payloadHash)
		}
	}

	// Assemble canonical SignedHeaders list
	hdrSet := map[string]struct{}{
		"host":       {},
		"x-amz-date": {},
	}
	for _, h := range parsed.SignedHeaders {
		if h == "x-amz-security-token" && real.SessionToken == "" {
			continue
		}
		if h == "host" || len(req.Header.Values(h)) > 0 {
			hdrSet[h] = struct{}{}
		}
	}
	if real.SessionToken != "" {
		hdrSet["x-amz-security-token"] = struct{}{}
	}
	if req.Header.Get("X-Amz-Content-Sha256") != "" {
		hdrSet["x-amz-content-sha256"] = struct{}{}
	}

	signedHeaders := make([]string, 0, len(hdrSet))
	for h := range hdrSet {
		signedHeaders = append(signedHeaders, h)
	}
	sort.Strings(signedHeaders)

	canonicalReq := buildCanonicalRequest(req, signedHeaders, payloadHash)
	creqSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateScope, parsed.Region, parsed.Service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(creqSum[:]))

	signingKey := deriveSigV4SigningKey(real.SecretAccessKey, dateScope, parsed.Region, parsed.Service)
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authVal := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		real.AccessKeyID,
		scope,
		strings.Join(signedHeaders, ";"),
		sig,
	)
	req.Header.Set("Authorization", authVal)
	return nil
}

// VerifyRequestSigV4 cryptographically verifies an incoming SigV4-signed HTTP request against expected AWSCredentials
// (used by automated validation tests to prove genuine AWS4-HMAC-SHA256 wire compatibility).
func VerifyRequestSigV4(req *http.Request, body []byte, expected AWSCredentials) error {
	parsed, ok := ParseSigV4Authorization(req.Header.Get("Authorization"))
	if !ok {
		return fmt.Errorf("missing or malformed SigV4 Authorization header: %q", req.Header.Get("Authorization"))
	}
	if parsed.AccessKeyID != expected.AccessKeyID {
		return fmt.Errorf("AccessKeyId=%q, want %q", parsed.AccessKeyID, expected.AccessKeyID)
	}
	if expected.SessionToken != "" && req.Header.Get("X-Amz-Security-Token") != expected.SessionToken {
		return fmt.Errorf("X-Amz-Security-Token=%q, want %q", req.Header.Get("X-Amz-Security-Token"), expected.SessionToken)
	}
	amzDate := strings.TrimSpace(req.Header.Get("X-Amz-Date"))
	if len(amzDate) != 16 {
		return fmt.Errorf("invalid X-Amz-Date %q", amzDate)
	}

	payloadHash := strings.TrimSpace(req.Header.Get("X-Amz-Content-Sha256"))
	if payloadHash != "UNSIGNED-PAYLOAD" {
		sum := sha256.Sum256(body)
		computed := hex.EncodeToString(sum[:])
		if payloadHash != "" && payloadHash != computed {
			return fmt.Errorf("X-Amz-Content-Sha256=%s, computed=%s", payloadHash, computed)
		}
		payloadHash = computed
	}

	canonicalReq := buildCanonicalRequest(req, parsed.SignedHeaders, payloadHash)
	creqSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", parsed.Date, parsed.Region, parsed.Service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(creqSum[:]))

	signingKey := deriveSigV4SigningKey(expected.SecretAccessKey, parsed.Date, parsed.Region, parsed.Service)
	wantSig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(parsed.Signature)), []byte(wantSig)) {
		return fmt.Errorf("SigV4 signature mismatch: got %s, want %s\ncanonicalReq:\n%s", parsed.Signature, wantSig, canonicalReq)
	}
	return nil
}

func buildCanonicalRequest(req *http.Request, signedHeaders []string, payloadHash string) string {
	uriPath := req.URL.Path
	if uriPath == "" {
		uriPath = "/"
	}
	canonicalURI := awsURIPathEncode(uriPath)
	canonicalQuery := awsCanonicalQuery(req.URL.RawQuery)

	var hdrBuf strings.Builder
	for _, h := range signedHeaders {
		hdrBuf.WriteString(h)
		hdrBuf.WriteByte(':')
		if h == "host" {
			hostVal := strings.TrimSpace(req.Host)
			if hostVal == "" {
				hostVal = strings.TrimSpace(req.URL.Host)
			}
			hdrBuf.WriteString(hostVal)
		} else {
			vals := req.Header.Values(h)
			cleaned := make([]string, 0, len(vals))
			for _, v := range vals {
				cleaned = append(cleaned, collapseSpaces(strings.TrimSpace(v)))
			}
			hdrBuf.WriteString(strings.Join(cleaned, ","))
		}
		hdrBuf.WriteByte('\n')
	}

	return fmt.Sprintf(
		"%s\n%s\n%s\n%s\n%s\n%s",
		strings.ToUpper(req.Method),
		canonicalURI,
		canonicalQuery,
		hdrBuf.String(),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	)
}

func deriveSigV4SigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func awsURIPathEncode(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = awsRFC3986Encode(s)
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

func awsCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct {
		k string
		v string
	}
	var pairs []kv
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		kRaw, vRaw, _ := strings.Cut(part, "=")
		kDec, err1 := url.QueryUnescape(kRaw)
		if err1 != nil {
			kDec = kRaw
		}
		vDec, err2 := url.QueryUnescape(vRaw)
		if err2 != nil {
			vDec = vRaw
		}
		pairs = append(pairs, kv{
			k: awsRFC3986Encode(kDec),
			v: awsRFC3986Encode(vDec),
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func awsRFC3986Encode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func collapseSpaces(s string) string {
	var b strings.Builder
	inSpace := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
		} else {
			inSpace = false
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
