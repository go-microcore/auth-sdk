// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package adapter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/vmihailenco/msgpack"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/auth-service/pkg/port/outbound/tokens/projection"
	"go.microcore.dev/runtime/messaging"
)

type (
	// AdapterConfig provides projection configuration.
	AdapterConfig struct {
		Logger           *slog.Logger
		MessagingManager messaging.Manager
	}

	adapter struct {
		logger   *slog.Logger
		snapshot atomic.Value
	}
)

const (
	snapshotChannel = "auth:sync:tokens:snapshot"
	syncChannel     = "auth:sync"
)

// NewAdapter creates a new instance of the adapter.
func NewAdapter(
	ctx context.Context,
	config *AdapterConfig,
) (projection.Projection, error) {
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

	// Create adapter
	adapter := &adapter{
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
				Resource:  "Tokens",
				Action:    "UpdateSnapshot",
			},
		),
		messaging.WithRawHandler(adapter.updateSnapshot),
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
				Resource:  "Tokens",
				Action:    "Sync",
			},
			Headers: messaging.Headers{},
			Body:    nil,
		},
	); err != nil {
		return nil, fmt.Errorf("sync snapshot: %w", err)
	}

	return adapter, nil
}

func (a *adapter) ExistServiceToken(
	ctx context.Context,
	id uuid.UUID,
) (bool, error) {
	// Load snapshot
	snapshot, err := a.loadSnapshot()
	if err != nil {
		return false, fmt.Errorf("load snapshot: %w", err)
	}

	_, ok := snapshot[id]

	return ok, nil
}

func (a *adapter) updateSnapshot(
	ctx context.Context,
	payload []byte,
) error {
	// Unmarshal roles
	var tokens []domain.ServiceToken

	if err := msgpack.Unmarshal(payload, &tokens); err != nil {
		a.logger.ErrorContext(
			ctx,
			"unmarshal tokens",
			slog.Any("error", err),
		)

		return fmt.Errorf("unmarshal roles: %w", err)
	}

	// Build snapshot
	snapshot := make(map[uuid.UUID]struct{})

	for i := range tokens {
		snapshot[tokens[i].ID] = struct{}{}
	}

	// Store compiled snapshot
	a.snapshot.Store(snapshot)

	return nil
}

// Snapshot returns the current compiled projection snapshot.
func (a *adapter) loadSnapshot() (map[uuid.UUID]struct{}, error) {
	snapshot, ok := a.snapshot.Load().(map[uuid.UUID]struct{})
	if !ok {
		return nil, projection.ErrSnapshotNotReady
	}

	return snapshot, nil
}
