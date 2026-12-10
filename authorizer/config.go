// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package authorizer

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"go.microcore.dev/runtime/config/env"
	"go.microcore.dev/runtime/shutdown"
)

const (
	// DefaultJWTIssuer specifies the default issuer for JWT tokens.
	DefaultJWTIssuer = "Microcore"
)

// ErrJWTAccessPublicKey signals that the access JWT public key is invalid.
var ErrJWTAccessPublicKey = errors.New("invalid jwt access public key")

type (
	// Config defines auth configuration.
	Config struct {
		JWT *ConfigJWT
	}

	// ConfigJWT defines jwt configuration.
	ConfigJWT struct {
		AccessPublicKey ed25519.PublicKey // JWT access public key
		Issuer          string            // JWT issuer
	}
)

// NewConfig creates and validates auth configuration.
func NewConfig() (*Config, error) {
	config := &Config{
		JWT: &ConfigJWT{
			AccessPublicKey: ed25519.PublicKey{},
			Issuer: env.StrDefault(
				"AUTH_JWT_ISSUER",
				DefaultJWTIssuer,
			),
		},
	}

	if key, err := env.BytesB64("AUTH_JWT_ACCESS_PUBLIC_KEY"); err != nil {
		return nil, newConfigError(err)
	} else {
		config.JWT.AccessPublicKey = ed25519.PublicKey(key)
	}

	if len(config.JWT.AccessPublicKey) != ed25519.PublicKeySize {
		return nil, newConfigError(
			fmt.Errorf(
				"%w: must be at %d bytes",
				ErrJWTAccessPublicKey,
				ed25519.PublicKeySize,
			),
		)
	}

	return config, nil
}

// newConfigError wraps a configuration error as a shutdown exit reason.
func newConfigError(err error) error {
	return shutdown.NewExitReason(
		shutdown.ExitConfigError,
		err,
	)
}
