//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/wire"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/messaging"
)

type (
	Options struct {
		MessagingManager messaging.Manager
	}
)

func Init(ctx context.Context, opts *Options) (Policies, error) {
	wire.Build(
		newLogger,
		newPolicies,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("auth/sdk/authorizer/policies")
}

func newPolicies(
	ctx context.Context,
	opts *Options,
	logger *slog.Logger,
) (Policies, error) {
	r, err := NewPolicies(
		ctx,
		&PoliciesConfig{
			Logger:           logger,
			MessagingManager: opts.MessagingManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk authorizer policies: %w", err)
	}

	return r, nil
}
