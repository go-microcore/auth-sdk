//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package authorizer

import (
	"fmt"
	"log/slog"

	"github.com/google/wire"
	authpolicies "go.microcore.dev/auth-sdk/authorizer/policies"
	authroles "go.microcore.dev/auth-sdk/authorizer/roles"
	"go.microcore.dev/auth-service/pkg/port/outbound/tokens/validator"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/telemetry"
)

type (
	Options struct {
		Validator validator.Validator
		Roles     authroles.Roles
		Policies  authpolicies.Policies
		Telemetry telemetry.Manager
	}
)

func Init(opts *Options) (Authorizer, error) {
	wire.Build(
		NewConfig,
		newLogger,
		newAuthorizer,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("auth/sdk/authorizer")
}

func newAuthorizer(
	config *Config,
	opts *Options,
	logger *slog.Logger,
) (Authorizer, error) {
	t, err := NewAuthorizer(
		&AuthorizerConfig{
			Config:    config,
			Logger:    logger,
			Validator: opts.Validator,
			Roles:     opts.Roles,
			Policies:  opts.Policies,
			Telemetry: opts.Telemetry,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk authorizer: %w", err)
	}

	return t, nil
}
