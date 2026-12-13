//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package adapter

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/wire"
	"go.microcore.dev/auth-service/pkg/port/outbound/tokens/projection"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/messaging"
)

type (
	Options struct {
		MessagingManager messaging.Manager
	}
)

func Init(ctx context.Context, opts *Options) (projection.Projection, error) {
	wire.Build(
		newLogger,
		newRepository,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("auth/sdk/tokens/projection")
}

func newRepository(
	ctx context.Context,
	opts *Options,
	logger *slog.Logger,
) (projection.Projection, error) {
	r, err := NewAdapter(
		ctx,
		&AdapterConfig{
			Logger:           logger,
			MessagingManager: opts.MessagingManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk tokens projection: %w", err)
	}

	return r, nil
}
