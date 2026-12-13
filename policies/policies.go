// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"errors"
	"fmt"

	policiesport "go.microcore.dev/auth-service/pkg/port/inbound/policies"
	"google.golang.org/protobuf/types/descriptorpb"
)

type (
	// Policies defines the interface for the policies.
	Policies interface {
		ParsePolicies(
			service string,
			descriptors []*descriptorpb.FileDescriptorProto,
		) ([]policiesport.CreatePolicyData, error)
	}

	// PoliciesConfig provides Policies configuration.
	PoliciesConfig struct {
		Service policiesport.Policies
	}

	parser struct {
		service policiesport.Policies
	}
)

// NewPolicies creates a new instance of the policies.
func NewPolicies(
	config *PoliciesConfig,
) (*parser, error) {
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Service == nil {
		return nil, errors.New("policies service is nil")
	}

	return &parser{
		service: config.Service,
	}, nil
}

// ParsePolicies parse and validates authorization policies from protobuf service and method descriptors.
func (p *parser) ParsePolicies(
	service string,
	descriptors []*descriptorpb.FileDescriptorProto,
) ([]policiesport.CreatePolicyData, error) {
	res, err := p.service.ParsePolicies(service, descriptors)
	if err != nil {
		return nil, fmt.Errorf("parse policies: %w", err)
	}

	return res, nil
}
