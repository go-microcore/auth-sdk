// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/gobwas/glob"
	"github.com/vmihailenco/msgpack"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/runtime/messaging"
)

type (
	// Roles defines the interface for the authorizer roles.
	Roles interface {
		Authorize(
			ctx context.Context,
			data *AuthorizeData,
		) error
	}

	// RolesConfig provides roles configuration.
	RolesConfig struct {
		Logger           *slog.Logger
		MessagingManager messaging.Manager
	}

	roles struct {
		logger   *slog.Logger
		snapshot atomic.Value
	}
)

const (
	snapshotChannel = "auth:sync:roles:snapshot"
	syncChannel     = "auth:sync"
)

// NewRoles creates a new instance of the authorizer roles.
func NewRoles(
	ctx context.Context,
	config *RolesConfig,
) (*roles, error) {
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

	// Create roles
	roles := &roles{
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
				Resource:  "Roles",
				Action:    "UpdateSnapshot",
			},
		),
		messaging.WithRawHandler(roles.updateSnapshot),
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
				Resource:  "Roles",
				Action:    "Sync",
			},
			Headers: messaging.Headers{},
			Body:    nil,
		},
	); err != nil {
		return nil, fmt.Errorf("sync snapshot: %w", err)
	}

	return roles, nil
}

func (r *roles) Authorize(
	ctx context.Context,
	data *AuthorizeData,
) error {
	// Validate
	if data == nil {
		return errors.New("data is nil")
	}

	if strings.TrimSpace(data.Service) == "" {
		return ErrAuthorizeRoleInvalidService
	}

	if strings.TrimSpace(data.Namespace) == "" {
		return ErrAuthorizeRoleInvalidNamespace
	}

	if strings.TrimSpace(data.Resource) == "" {
		return ErrAuthorizeRoleInvalidResource
	}

	if strings.TrimSpace(data.Action) == "" {
		return ErrAuthorizeRoleInvalidAction
	}

	// Load snapshot
	snapshot, err := r.loadSnapshot()
	if err != nil {
		return fmt.Errorf("load snapshot: %w", err)
	}

	// Authorize roles
	for i := range data.Roles {
		rules, ok := snapshot[data.Roles[i]]
		if !ok {
			continue
		}

		for j := range rules {
			if rules[j].Match(data.Service + "/" + data.Namespace + "/" + data.Resource + "/" + data.Action) {
				return nil
			}
		}
	}

	return ErrRoleInsufficientPermissions
}

func (r *roles) updateSnapshot(
	ctx context.Context,
	payload []byte,
) error {
	// Unmarshal roles
	var roles []domain.Role

	if err := msgpack.Unmarshal(payload, &roles); err != nil {
		r.logger.ErrorContext(
			ctx,
			"unmarshal roles",
			slog.Any("error", err),
		)

		return fmt.Errorf("unmarshal roles: %w", err)
	}

	// Build snapshot
	snapshot := make(map[string][]glob.Glob)

	for i := range roles {
		rules := make([]glob.Glob, 0, len(roles[i].Rules))

		for j := range roles[i].Rules {
			rule, err := glob.Compile(roles[i].Rules[j].Method())
			if err != nil {
				r.logger.ErrorContext(
					ctx,
					"compile rule",
					slog.String("role", roles[i].ID),
					slog.Any("error", err),
				)

				return fmt.Errorf(
					"compile rule for role %q: %w",
					roles[i].ID,
					err,
				)
			}

			rules = append(rules, rule)
		}

		snapshot[roles[i].ID] = rules
	}

	// Store compiled snapshot
	r.snapshot.Store(snapshot)

	return nil
}

// Snapshot returns the current compiled projection snapshot.
func (r *roles) loadSnapshot() (map[string][]glob.Glob, error) {
	snapshot, ok := r.snapshot.Load().(map[string][]glob.Glob)
	if !ok {
		return nil, ErrSnapshotNotReady
	}

	return snapshot, nil
}
