// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package middleware

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.microcore.dev/auth-sdk/authorizer"
	controllercontext "go.microcore.dev/controller-sdk/context"
	"go.microcore.dev/runtime/messaging"
)

type (
	// Middleware defines the interface for the messaging auth middleware.
	Middleware interface {
		Handle(
			ctx context.Context,
			descriptor messaging.Descriptor,
			headers messaging.Headers,
			msg any,
			handler messaging.HandleFn,
		) error
	}

	// Config provides messaging auth middleware configuration.
	Config struct {
		Authorizer authorizer.Authorizer
	}

	middleware struct {
		authorizer authorizer.Authorizer
	}
)

// NewMiddleware creates a new instance of the middleware.
func NewMiddleware(
	config *Config,
) (Middleware, error) { //nolint:iface // keep interface as abstraction
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Authorizer == nil {
		return nil, errors.New("authorizer is nil")
	}

	i := &middleware{
		authorizer: config.Authorizer,
	}

	return i, nil
}

// Handle runs the middleware with the configured auth policy.
func (i *middleware) Handle(
	ctx context.Context,
	descriptor messaging.Descriptor,
	headers messaging.Headers,
	msg any,
	handler messaging.HandleFn,
) error {
	regctx, ok := controllercontext.GetContext(ctx)
	if !ok {
		return handler(ctx, msg)
	}

	// Extract bearer token
	var token *string
	if t, err := i.extractBearerToken(headers); err == nil {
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
		return fmt.Errorf("auth: %w", err)
	}

	return handler(ctx, msg)
}

func (i *middleware) extractBearerToken(headers messaging.Headers) (string, error) {
	// Get authorization header
	auth, ok := headers.Get("authorization")
	if !ok {
		return "", fmt.Errorf("get authorization header: %w", ErrInvalidToken)
	}

	const prefix = "Bearer "

	if !strings.HasPrefix(auth, prefix) {
		return "", ErrInvalidToken
	}

	token := strings.TrimPrefix(auth, prefix)
	if token == "" {
		return "", ErrInvalidToken
	}

	return token, nil
}
