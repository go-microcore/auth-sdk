//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package middleware

import (
	"fmt"

	"github.com/google/wire"
	"go.microcore.dev/auth-sdk/authorizer"
)

type Options struct {
	Authorizer authorizer.Authorizer
}

func Init(opts *Options) (Middleware, error) {
	wire.Build(
		newMiddleware,
	)
	return nil, nil
}

func newMiddleware(
	opts *Options,
) (Middleware, error) {
	m, err := NewMiddleware(
		&Config{
			Authorizer: opts.Authorizer,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk messaging middleware: %w", err)
	}

	return m, nil
}
