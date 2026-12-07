package app

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// clientCertificate is a service principal certificate with its private key.
type clientCertificate struct {
	leaf *x509.Certificate
	key  *rsa.PrivateKey
}

// loadClientCertificate reads a PEM file holding the certificate and its
// unencrypted RSA private key, as Azure SDK certificate credentials accept.
// Errors describe the problem without the file path or any key material,
// because collection errors are written to stderr and to manifests.
func loadClientCertificate(path string) (clientCertificate, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return clientCertificate{}, fmt.Errorf("read the client certificate file: %w", err)
	}
	var certificates []*x509.Certificate
	var key *rsa.PrivateKey
	for rest := body; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return clientCertificate{}, errors.New("the client certificate file contains a certificate that cannot be parsed")
			}
			certificates = append(certificates, certificate)
		case "PRIVATE KEY", "RSA PRIVATE KEY":
			if key != nil {
				return clientCertificate{}, errors.New("the client certificate file contains more than one private key")
			}
			if key, err = parsePrivateRSAKey(block); err != nil {
				return clientCertificate{}, fmt.Errorf("the client certificate file: %w", err)
			}
		case "ENCRYPTED PRIVATE KEY":
			return clientCertificate{}, errors.New("the client certificate file has an encrypted private key; provide an unencrypted PEM key with restrictive file permissions")
		}
	}
	if key == nil {
		return clientCertificate{}, errors.New("the client certificate file contains no PEM private key; convert a PFX with: openssl pkcs12 -in cert.pfx -nodes -out cert.pem")
	}
	for _, certificate := range certificates {
		if public, ok := certificate.PublicKey.(*rsa.PublicKey); ok && public.Equal(&key.PublicKey) {
			return clientCertificate{leaf: certificate, key: key}, nil
		}
	}
	return clientCertificate{}, errors.New("the client certificate file contains no certificate matching its private key")
}

func parsePrivateRSAKey(block *pem.Block) (*rsa.PrivateKey, error) {
	if block.Type == "RSA PRIVATE KEY" {
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("cannot parse the PKCS #1 private key")
		}
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("cannot parse the PKCS #8 private key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the private key is not an RSA key; Microsoft Entra client assertions require RSA")
	}
	return key, nil
}

// clientAssertion builds the signed JWT that proves possession of the
// certificate to the Microsoft Entra token endpoint.
func (c clientCertificate) clientAssertion(clientID, audience string, now time.Time) (string, error) {
	thumbprint := sha1.Sum(c.leaf.Raw)
	header, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"x5t": base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate client assertion ID: %w", err)
	}
	claims, err := json.Marshal(map[string]any{
		"aud": audience,
		"iss": clientID,
		"sub": clientID,
		"jti": hex.EncodeToString(nonce),
		"nbf": now.Unix(),
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign client assertion: %w", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
