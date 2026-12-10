// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package authorizer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	authpolicies "go.microcore.dev/auth-sdk/authorizer/policies"
	authroles "go.microcore.dev/auth-sdk/authorizer/roles"
	authcontext "go.microcore.dev/auth-sdk/context"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/auth-service/pkg/port/outbound/tokens/validator"
	"go.microcore.dev/runtime/telemetry"
	"go.opentelemetry.io/otel/trace"
)

type (
	// Authorizer defines the interface for the authorizer.
	Authorizer interface {
		Do(
			ctx context.Context,
			data DoData,
		) (context.Context, error)
	}

	// AuthorizerConfig provides authorizer configuration.
	AuthorizerConfig struct {
		Config    *Config
		Logger    *slog.Logger
		Validator validator.Validator
		Roles     authroles.Roles
		Policies  authpolicies.Policies
		Telemetry telemetry.Manager
	}

	authorizer struct {
		config    *Config
		logger    *slog.Logger
		validator validator.Validator
		roles     authroles.Roles
		policies  authpolicies.Policies
		telemetry telemetry.Manager
	}
)

// NewAuthorizer creates a new instance of the authorizer.
func NewAuthorizer(
	config *AuthorizerConfig,
) (Authorizer, error) { //nolint:iface // keep interface as abstraction
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Config == nil {
		return nil, errors.New("authorizer config is nil")
	}

	if config.Validator == nil {
		return nil, errors.New("authorizer validator is nil")
	}

	if config.Roles == nil {
		return nil, errors.New("authorizer roles is nil")
	}

	if config.Policies == nil {
		return nil, errors.New("authorizer policies is nil")
	}

	return &authorizer{
		config:    config.Config,
		logger:    config.Logger,
		validator: config.Validator,
		roles:     config.Roles,
		policies:  config.Policies,
		telemetry: config.Telemetry,
	}, nil
}

func (a *authorizer) Do(
	ctx context.Context,
	data DoData,
) (context.Context, error) {
	authctx := ctx

	if a.telemetry != nil {
		var span trace.Span

		authctx, span = a.telemetry.GetTracer().Start(ctx, "authorizer")
		defer span.End()
	}

	// Authorize policies
	policy, err := a.policies.Authorize(
		authctx,
		&authpolicies.AuthorizeData{
			Service:   data.Service,
			Namespace: data.Namespace,
			Resource:  data.Resource,
			Action:    data.Action,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("auth policies: %w", err)
	}

	if policy == nil {
		return ctx, nil
	}

	if policy.Access == domain.PolicyAccessPublic {
		return ctx, nil
	}

	if policy.Access != domain.PolicyAccessProtected {
		return nil, fmt.Errorf("unsupported policy access %v", policy.Access)
	}

	if data.Token == nil {
		return nil, validator.ErrInvalidToken
	}

	// Parse token
	token, err := a.validator.ParseToken(
		authctx,
		&validator.ParseTokenData{
			Token:     *data.Token,
			PublicKey: a.config.JWT.AccessPublicKey,
			Issuer:    a.config.JWT.Issuer,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	// Authorize role
	if err := a.roles.Authorize(
		authctx,
		&authroles.AuthorizeData{
			Roles:     token.Roles,
			Service:   data.Service,
			Namespace: data.Namespace,
			Resource:  data.Resource,
			Action:    data.Action,
		},
	); err != nil {
		return nil, fmt.Errorf("authorize roles: %w", err)
	}

	// MFA
	switch policy.RequireMFA {
	case domain.PolicyRequireMFAYes:
		if token.MFARequired {
			return nil, ErrMFARequired
		}

	case domain.PolicyRequireMFANo:
		// Allowed
	case domain.PolicyRequireMFAUnspecified:
		fallthrough
	default:
		return nil, errors.New("unsupported policy require mfa")
	}

	// Type
	switch policy.TokenType {
	case domain.PolicyTokenTypeAccount:
		if token.TokenType != domain.TokenTypeAccount {
			return nil, ErrTokenType
		}

	case domain.PolicyTokenTypeService:
		if token.TokenType != domain.TokenTypeService {
			return nil, ErrTokenType
		}

	case domain.PolicyTokenTypeAny:
		// Any token type is allowed
	case domain.PolicyTokenTypeUnspecified:
		fallthrough
	default:
		return nil, errors.New("unsupported policy token type")
	}

	var expires *time.Time
	if token.Expires != nil {
		expires = token.Expires
	}

	// Set context
	ctx = authcontext.SetContext(
		ctx,
		&authcontext.Context{
			Token:       *data.Token,
			ID:          token.ID,
			TokenType:   token.TokenType,
			AccountID:   token.AccountID,
			ServiceID:   token.ServiceID,
			Device:      token.Device,
			Expires:     expires,
			Roles:       token.Roles,
			MFARequired: token.MFARequired,
			Issued:      token.Issued,
			Issuer:      token.Issuer,
			Audience:    token.Audience,
		},
	)

	return ctx, nil
}
