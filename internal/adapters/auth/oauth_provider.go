// Package auth contains adapters for token validation and mTLS.
// OAuthProvider implements driven.AuthValidator using JWT + JWKS.
package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// jwtClaims is the raw JWT payload parsed by the library.
type jwtClaims struct {
	jwt.RegisteredClaims
	Scope    string `json:"scope"`
	ClientID string `json:"client_id"`
}

// OAuthProvider implements driven.AuthValidator using JWT signature verification
// and standard claim checks (iss, aud, exp, iat, sub).
type OAuthProvider struct {
	issuer   string
	audience string
	keyFunc  jwt.Keyfunc // backed by a JWKS fetcher in production
}

// NewOAuthProvider creates an OAuthProvider.
// keyFunc should be constructed from a JWKS URL (e.g. github.com/MicahParks/keyfunc).
// TODO(security-first): add token introspection (RFC 7662) call as a second layer.
func NewOAuthProvider(issuer, audience string, keyFunc jwt.Keyfunc) *OAuthProvider {
	return &OAuthProvider{issuer: issuer, audience: audience, keyFunc: keyFunc}
}

// ValidateToken implements driven.AuthValidator.
// Called on EVERY request — no session cache, no grace period.
func (p *OAuthProvider) ValidateToken(_ context.Context, rawToken string) (*driven.TokenClaims, error) {
	rawToken = strings.TrimPrefix(rawToken, "Bearer ")
	if rawToken == "" {
		return nil, errors.New("oauth: missing bearer token")
	}
	if p.keyFunc == nil {
		return nil, errors.New("oauth: key function not configured")
	}

	var claims jwtClaims
	token, err := jwt.ParseWithClaims(rawToken, &claims, p.keyFunc,
		jwt.WithIssuer(p.issuer),
		jwt.WithAudience(p.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return nil, fmt.Errorf("oauth: parse token: %w", err)
	}
	if !token.Valid {
		return nil, errors.New("oauth: token invalid")
	}
	if claims.Subject == "" {
		return nil, errors.New("oauth: token missing sub claim")
	}

	return &driven.TokenClaims{
		Subject:  claims.Subject,
		ClientID: claims.ClientID,
		Scopes:   strings.Fields(claims.Scope),
	}, nil
}
