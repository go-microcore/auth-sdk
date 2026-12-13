# Microcore Auth SDK

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

> **⚠️ Release Candidate — Not Production Ready**
>
> This project is currently in Release Candidate (RC) status and is not yet recommended for production use. The core architecture and public APIs are established, but the project is still undergoing production hardening, including further testing, operational validation, and refinement of edge cases. The current release is intended for evaluation, development, experimentation, and early adoption. Production readiness is planned for a future stable release.

Microcore Auth SDK provides reusable Go packages for integrating services with the Microcore Auth.

## Features

- Auth context
  - Store authentication data extracted from a validated token
  - Provide access to token claims and authentication metadata
  - Identify the authenticated actor (account or service)
  - Provide a consistent API for accessing authentication context
- gRPC integration
  - Automatically identify the current request through a gRPC interceptor
  - Extract Auth metadata from incoming gRPC calls
- Messaging integration
  - Propagate and resolve Auth context through messaging middleware
  - Maintain consistent request metadata across message processing
- Service token projection
  - Maintain a local snapshot of registered service tokens
  - Synchronize token snapshots through the messaging system
  - Provide efficient existence checks by token ID
  - Ensure atomic snapshot updates for concurrent access
- Authorization policy parser
  - Parse authorization policies from Protocol Buffers service and method descriptors
  - Extract policy definitions from service and method metadata
  - Delegate policy parsing and validation to the Policies service
  - Return normalized policy data for further processing
- Authorizer
  - Enforce authorization policies for incoming requests
  - Validate access tokens and extract authentication claims
  - Verify role permissions against the requested operation
  - Enforce MFA and token type requirements
  - Attach authenticated actor and token metadata to the request context
  - Authorization policies
    - Maintain a local snapshot of authorization policies
    - Synchronize policy snapshots through the messaging system
    - Resolve access requirements for requested operations
    - Provide efficient policy lookups by service, namespace, resource, and action
  - Authorization roles
    - Maintain a local snapshot of role permissions
    - Synchronize role snapshots through the messaging system
    - Compile permission rules into glob patterns
    - Verify role permissions against requested operations

## Documentation

[https://microcore.dev/services/auth/sdk](https://microcore.dev/services/auth/sdk)

## License

This project is licensed under the terms of the [MIT License](LICENSE).

Copyright © 2026 Microcore