// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

type (
	// AuthorizeData
	AuthorizeData struct {
		Service   string
		Namespace string
		Resource  string
		Action    string
	}
)
