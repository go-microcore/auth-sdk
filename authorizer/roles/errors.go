// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"go.microcore.dev/runtime/errors"
)

var (
	// ErrSnapshotNotReady indicates that the projection snapshot
	// has not been initialized yet.
	ErrSnapshotNotReady = errors.New(
		errors.ErrPermissionDenied,
		"authorizer not ready",
		"AUTHORIZER_NOT_READY",
	)

	// ErrRoleInsufficientPermissions is returned when the user does not have
	// sufficient permissions to perform the requested action.
	ErrRoleInsufficientPermissions = errors.New(
		errors.ErrPermissionDenied,
		"insufficient permissions",
		"INSUFFICIENT_PERMISSIONS",
	)

	// ErrAuthorizeRoleInvalidService indicates the service provided is invalid.
	ErrAuthorizeRoleInvalidService = errors.New(
		errors.ErrValidation,
		"invalid service",
		"INVALID_SERVICE",
	)

	// ErrAuthorizeRoleInvalidNamespace indicates the service provided is invalid.
	ErrAuthorizeRoleInvalidNamespace = errors.New(
		errors.ErrValidation,
		"invalid namespace",
		"INVALID_NAMESPACE",
	)

	// ErrAuthorizeRoleInvalidResource indicates the service provided is invalid.
	ErrAuthorizeRoleInvalidResource = errors.New(
		errors.ErrValidation,
		"invalid resource",
		"INVALID_RESOURCE",
	)

	// ErrAuthorizeRoleInvalidAction indicates the service provided is invalid.
	ErrAuthorizeRoleInvalidAction = errors.New(
		errors.ErrValidation,
		"invalid action",
		"INVALID_ACTION",
	)
)
