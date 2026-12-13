//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"fmt"

	"github.com/google/wire"
	policiesport "go.microcore.dev/auth-service/pkg/port/inbound/policies"
)

type (
	Options struct {
		Service policiesport.Policies
	}
)

func Init(opts *Options) (Policies, error) {
	wire.Build(
		newPolicies,
	)
	return nil, nil
}

func newPolicies(
	opts *Options,
) (Policies, error) {
	t, err := NewPolicies(
		&PoliciesConfig{
			Service: opts.Service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new auth sdk policies: %w", err)
	}

	return t, nil
}
