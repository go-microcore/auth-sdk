// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/vmihailenco/msgpack"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/runtime/messaging"
)

type (
	// Policies defines the interface for the authorizer policies.
	Policies interface {
		Authorize(
			ctx context.Context,
			data *AuthorizeData,
		) (*Policy, error)
	}

	// PoliciesConfig provides policies configuration.
	PoliciesConfig struct {
		Logger           *slog.Logger
		MessagingManager messaging.Manager
	}

	policies struct {
		logger   *slog.Logger
		snapshot atomic.Value
	}

	// Policy defines the authorization requirements for an operation.
	Policy struct {
		Access     domain.PolicyAccess
		RequireMFA domain.PolicyRequireMFA
		TokenType  domain.PolicyTokenType
	}
)

const (
	snapshotChannel = "auth:sync:policies:snapshot"
	syncChannel     = "auth:sync"
)

// NewPolicies creates a new instance of the authorizer policies.
func NewPolicies(
	ctx context.Context,
	config *PoliciesConfig,
) (*policies, error) {
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Logger == nil {
		return nil, errors.New("logger is nil")
	}

	if config.MessagingManager == nil {
		return nil, errors.New("messaging manager is nil")
	}

	// Create policies
	policies := &policies{
		logger:   config.Logger,
		snapshot: atomic.Value{},
	}

	// New router
	router, err := messaging.NewRouter(snapshotChannel)
	if err != nil {
		return nil, fmt.Errorf("new sync snapshot router: %w", err)
	}

	// Set router middleware
	router.WithMiddlewares(
		messaging.RecoveryMiddleware,
		messaging.LoggingMiddleware,
		messaging.ErrorsMiddleware,
	)

	// Register update snapshot handler
	if err := router.RegisterHandler(
		messaging.WithDescriptor(
			messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Policies",
				Action:    "UpdateSnapshot",
			},
		),
		messaging.WithRawHandler(policies.updateSnapshot),
	); err != nil {
		return nil, fmt.Errorf("register update snapshot handler: %w", err)
	}

	// Subscribe router
	if err := config.MessagingManager.Subscribe(
		ctx,
		router,
	); err != nil {
		return nil, fmt.Errorf("init messaging auth router subscribe: %w", err)
	}

	// Sync snapshot
	if err := config.MessagingManager.Publish(
		ctx,
		syncChannel,
		messaging.Message{
			Descriptor: messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Policies",
				Action:    "Sync",
			},
			Headers: messaging.Headers{},
			Body:    nil,
		},
	); err != nil {
		return nil, fmt.Errorf("sync snapshot: %w", err)
	}

	return policies, nil
}

func (p *policies) Authorize(
	ctx context.Context,
	data *AuthorizeData,
) (*Policy, error) {
	// Validate
	if data == nil {
		return nil, errors.New("data is nil")
	}

	if strings.TrimSpace(data.Service) == "" {
		return nil, ErrAuthorizePoliciesInvalidService
	}

	if strings.TrimSpace(data.Namespace) == "" {
		return nil, ErrAuthorizePoliciesInvalidNamespace
	}

	if strings.TrimSpace(data.Resource) == "" {
		return nil, ErrAuthorizePoliciesInvalidResource
	}

	if strings.TrimSpace(data.Action) == "" {
		return nil, ErrAuthorizePoliciesInvalidAction
	}

	// Load snapshot
	snapshot, err := p.loadSnapshot()
	if err != nil {
		return nil, fmt.Errorf("load snapshot: %w", err)
	}

	// Get policy
	policy, ok := snapshot[data.Service+data.Namespace+data.Resource+data.Action]
	if !ok {
		return nil, nil
	}

	if policy == nil {
		return nil, nil
	}

	return policy, nil
}

func (p *policies) updateSnapshot(
	ctx context.Context,
	payload []byte,
) error {
	// Unmarshal policies
	var policies []domain.Policy

	if err := msgpack.Unmarshal(payload, &policies); err != nil {
		p.logger.ErrorContext(
			ctx,
			"unmarshal policies",
			slog.Any("error", err),
		)

		return fmt.Errorf("unmarshal policies: %w", err)
	}

	// Build snapshot
	snapshot := make(map[string]*Policy, len(policies))

	for i, p := range policies {
		snapshot[policies[i].Service+policies[i].Namespace+policies[i].Resource+policies[i].Action] = &Policy{
			Access:     p.Access,
			RequireMFA: p.RequireMFA,
			TokenType:  p.TokenType,
		}
	}

	// Store compiled snapshot
	p.snapshot.Store(snapshot)

	return nil
}

// Snapshot returns the current compiled projection snapshot.
func (p *policies) loadSnapshot() (map[string]*Policy, error) {
	snapshot, ok := p.snapshot.Load().(map[string]*Policy)
	if !ok {
		return nil, ErrSnapshotNotReady
	}

	return snapshot, nil
}
