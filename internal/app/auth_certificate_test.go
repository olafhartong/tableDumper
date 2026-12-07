package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestCertificate(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tabledumper-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func writeTestPEM(t *testing.T, blocks ...*pem.Block) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.pem")
	var body []byte
	for _, block := range blocks {
		body = append(body, pem.EncodeToMemory(block)...)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestServicePrincipalCertificateToken(t *testing.T) {
	key := newTestRSAKey(t)
	der := newTestCertificate(t, key)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// Certificate after the key, as openssl pkcs12 -nodes may write it.
	path := writeTestPEM(t, &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}, &pem.Block{Type: "CERTIFICATE", Bytes: der})

	var tokenURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		form := r.PostForm
		if form.Has("client_secret") || form.Get("client_assertion_type") != clientAssertionType || form.Get("client_id") != "client-id" || form.Get("resource") != defaultLogAnalyticsResource {
			t.Errorf("unexpected token form %v", form)
		}
		parts := strings.Split(form.Get("client_assertion"), ".")
		if len(parts) != 3 {
			t.Fatalf("assertion is not a JWT")
		}
		var header map[string]string
		var claims map[string]any
		headerJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
		claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if json.Unmarshal(headerJSON, &header) != nil || json.Unmarshal(claimsJSON, &claims) != nil {
			t.Fatalf("assertion header or claims are not JSON")
		}
		thumbprint := sha1.Sum(der)
		if header["alg"] != "RS256" || header["x5t"] != base64.RawURLEncoding.EncodeToString(thumbprint[:]) {
			t.Errorf("unexpected header %v", header)
		}
		if claims["aud"] != tokenURL || claims["iss"] != "client-id" || claims["sub"] != "client-id" || claims["jti"] == "" {
			t.Errorf("unexpected claims %v", claims)
		}
		if exp, nbf := claims["exp"].(float64), claims["nbf"].(float64); exp-nbf != 600 {
			t.Errorf("assertion lifetime is %v seconds", exp-nbf)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
			t.Errorf("assertion signature does not verify: %v", err)
		}
		io.WriteString(w, `{"access_token":"cert-token"}`)
	}))
	defer server.Close()
	tokenURL = server.URL + "/tenant-id/oauth2/token"

	cfg := config{AuthMode: "auto", TenantID: "tenant-id", ClientID: "client-id", ClientCertificate: path, LogAnalyticsResource: defaultLogAnalyticsResource, LoginBaseURL: server.URL}
	token, mode, err := acquireToken(context.Background(), server.Client(), logAnalyticsAuthConfig(cfg))
	if err != nil || token != "cert-token" || mode != "sp" {
		t.Fatalf("got token %q mode %q err %v", token, mode, err)
	}
}

func TestLoadClientCertificateAcceptsPKCS1(t *testing.T) {
	key := newTestRSAKey(t)
	path := writeTestPEM(t, &pem.Block{Type: "CERTIFICATE", Bytes: newTestCertificate(t, key)}, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := loadClientCertificate(path); err != nil {
		t.Fatalf("loadClientCertificate returned error: %v", err)
	}
}

func TestLoadClientCertificateRejectsUnusableFiles(t *testing.T) {
	key := newTestRSAKey(t)
	other := newTestRSAKey(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPKCS8, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(key)
	cert := &pem.Block{Type: "CERTIFICATE", Bytes: newTestCertificate(t, key)}
	tests := []struct {
		name string
		path string
		want string
	}{
		{"missing file", filepath.Join(t.TempDir(), "secret-name.pem"), "read the client certificate file"},
		{"certificate only", writeTestPEM(t, cert), "contains no PEM private key"},
		{"encrypted key", writeTestPEM(t, cert, &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}}), "encrypted private key"},
		{"ecdsa key", writeTestPEM(t, &pem.Block{Type: "CERTIFICATE", Bytes: newTestCertificate(t, ecKey)}, &pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}), "not an RSA key"},
		{"mismatched certificate", writeTestPEM(t, &pem.Block{Type: "CERTIFICATE", Bytes: newTestCertificate(t, other)}, &pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), "no certificate matching"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadClientCertificate(tt.path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
			if strings.Contains(err.Error(), tt.path) || strings.Contains(err.Error(), filepath.Base(tt.path)) || strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("error reveals the certificate path or content: %v", err)
			}
		})
	}
}

func TestServicePrincipalRejectsSecretAndCertificateTogether(t *testing.T) {
	_, err := getServicePrincipalToken(context.Background(), http.DefaultClient, authConfig{TenantID: "t", ClientID: "c", ClientSecret: "s", Certificate: "/x.pem"})
	if err == nil || !strings.Contains(err.Error(), "either a client secret or a client certificate") {
		t.Fatalf("unexpected error %v", err)
	}
}
