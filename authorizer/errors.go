// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package authorizer

import (
	"go.microcore.dev/runtime/errors"
)

var (
	// ErrMFARequired is returned when two-factor authentication is required.
	ErrMFARequired = errors.New(
		errors.ErrUnauthenticated,
		"MFA required",
		"MFA_REQUIRED",
	)

	// ErrTokenType is returned when the token type is not allowed.
	ErrTokenType = errors.New(
		errors.ErrPermissionDenied,
		"token type is not allowed",
		"TOKEN_TYPE_NOT_ALLOWED",
	)
)
