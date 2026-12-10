// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package interceptor

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.microcore.dev/auth-sdk/authorizer"
	controllercontext "go.microcore.dev/controller-sdk/context"
	grpcserver "go.microcore.dev/runtime/transport/grpc/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type (
	// Interceptor defines the interface for the GRPC auth interceptor.
	Interceptor interface {
		UnaryHandle(
			ctx context.Context,
			req any,
			info *grpc.UnaryServerInfo,
			handler grpc.UnaryHandler,
		) (resp any, err error)

		StreamHandle(
			srv any,
			ss grpc.ServerStream,
			info *grpc.StreamServerInfo,
			handler grpc.StreamHandler,
		) error
	}

	// Config provides GRPC auth interceptor configuration.
	Config struct {
		Authorizer authorizer.Authorizer
	}

	interceptor struct {
		authorizer authorizer.Authorizer
	}
)

// NewInterceptor creates a new instance of the interceptor.
func NewInterceptor(
	config *Config,
) (Interceptor, error) { //nolint:iface // keep interface as abstraction
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Authorizer == nil {
		return nil, errors.New("authorizer is nil")
	}

	return &interceptor{
		authorizer: config.Authorizer,
	}, nil
}

// UnaryHandle authorizes unary GRPC requests.
func (i *interceptor) UnaryHandle(
	ctx context.Context,
	req any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	regctx, ok := controllercontext.GetContext(ctx)
	if !ok {
		return handler(ctx, req)
	}

	// Extract bearer token
	var token *string
	if t, err := i.extractBearerToken(ctx); err == nil {
		token = &t
	}

	// Authorize
	ctx, err := i.authorizer.Do(
		ctx,
		authorizer.DoData{
			Token:     token,
			Service:   regctx.Service,
			Namespace: regctx.Namespace,
			Resource:  regctx.Resource,
			Action:    regctx.Action,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}

	return handler(ctx, req)
}

// StreamHandle authorizes stream GRPC requests.
func (i *interceptor) StreamHandle(
	srv any,
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	regctx, ok := controllercontext.GetContext(ss.Context())
	if !ok {
		return handler(srv, ss)
	}

	// Extract bearer token
	var token *string
	if t, err := i.extractBearerToken(ss.Context()); err == nil {
		token = &t
	}

	ctx, err := i.authorizer.Do(
		ss.Context(),
		authorizer.DoData{
			Token:     token,
			Service:   regctx.Service,
			Namespace: regctx.Namespace,
			Resource:  regctx.Resource,
			Action:    regctx.Action,
		},
	)
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}

	return handler(
		srv,
		&grpcserver.ServerStreamWithContext{
			ServerStream: ss,
			Ctx:          ctx,
		},
	)
}

func (i *interceptor) extractBearerToken(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", ErrInvalidToken
	}

	values := md.Get("authorization")
	if len(values) == 0 {
		return "", ErrInvalidToken
	}

	authHeader := strings.TrimSpace(values[0])

	parts := strings.Fields(authHeader)
	if len(parts) != 2 { //nolint:mnd // Bearer authorization consists of scheme and token
		return "", ErrInvalidToken
	}

	if !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrInvalidToken
	}

	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", ErrInvalidToken
	}

	return token, nil
}
