//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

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

func Init(ctx context.Context, opts *Options) (Roles, error) {
	wire.Build(
		newLogger,
		newRoles,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("auth/sdk/authorizer/roles")
}

func newRoles(
	ctx context.Context,
	opts *Options,
	logger *slog.Logger,
) (Roles, error) {
	r, err := NewRoles(
		ctx,
		&RolesConfig{
			Logger:           logger,
			MessagingManager: opts.MessagingManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk authorizer roles: %w", err)
	}

	return r, nil
}
