package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// BuildMTLSConfig returns a tls.Config that enforces mutual TLS with a minimum
// version of TLS 1.3. Both server and client certificates are validated.
func BuildMTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("mtls: load server cert: %w", err)
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("mtls: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("mtls: no valid CA certs in %s", caFile)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert, // mutual TLS
		MinVersion:   tls.VersionTLS13,               // no TLS 1.2 downgrade
	}, nil
}
