// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

type (
	// AuthorizeData
	AuthorizeData struct {
		Roles     []string
		Service   string
		Namespace string
		Resource  string
		Action    string
	}
)
