// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package authorizer

type (
	// DoData contains the policy data needed to authorize a request.
	DoData struct {
		Token     *string
		Service   string
		Namespace string
		Resource  string
		Action    string
	}
)
