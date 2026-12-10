// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package context

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"go.microcore.dev/auth-service/pkg/domain"
)

type (
	authContextKey struct{}

	// Context stores authentication data extracted from a validated token.
	Context struct {
		Token       string
		ID          uuid.UUID
		TokenType   domain.TokenType
		AccountID   *uint64
		ServiceID   *string
		Device      *string
		Expires     *time.Time
		Roles       []string
		MFARequired bool
		Issued      time.Time
		Issuer      string
		Audience    []string
	}

	// Actor represents the entity associated with an authenticated request.
	Actor struct {
		Type ActorType
		ID   string
	}

	// ActorType is the actor type.
	ActorType string
)

const (
	// ActorTypeAccount indicates the account actor type.
	ActorTypeAccount ActorType = "account"

	// ActorTypeService indicates the service actor type.
	ActorTypeService ActorType = "service"
)

// SetContext stores auth data in the context.
func SetContext(
	ctx context.Context,
	data *Context,
) context.Context {
	return context.WithValue(
		ctx,
		authContextKey{},
		data,
	)
}

// GetContext returns authentication data attached to the context.
func GetContext(
	ctx context.Context,
) (*Context, bool) {
	data, ok := ctx.Value(authContextKey{}).(*Context)
	return data, ok
}

// GetActor returns the authenticated actor derived from the context data.
// It returns nil if the context data or required actor identifier is missing.
func GetActor(ctx context.Context) *Actor {
	data, ok := GetContext(ctx)
	if !ok || data == nil {
		return nil
	}

	switch data.TokenType {
	case domain.TokenTypeAccount:
		if data.AccountID == nil {
			return nil
		}

		return &Actor{
			Type: ActorTypeAccount,
			ID:   strconv.FormatUint(*data.AccountID, 10),
		}

	case domain.TokenTypeService:
		if data.ServiceID == nil || *data.ServiceID == "" {
			return nil
		}

		return &Actor{
			Type: ActorTypeService,
			ID:   *data.ServiceID,
		}

	default:
		return nil
	}
}
