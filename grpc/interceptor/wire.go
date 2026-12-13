//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package interceptor

import (
	"fmt"

	"github.com/google/wire"
	"go.microcore.dev/auth-sdk/authorizer"
)

type Options struct {
	Authorizer authorizer.Authorizer
}

func Init(opts *Options) (Interceptor, error) {
	wire.Build(
		newInterceptor,
	)
	return nil, nil
}

func newInterceptor(
	opts *Options,
) (Interceptor, error) {
	i, err := NewInterceptor(
		&Config{
			Authorizer: opts.Authorizer,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk grpc interceptor: %w", err)
	}

	return i, nil
}
