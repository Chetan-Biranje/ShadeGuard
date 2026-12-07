# Scanner adapters

Implement the Adapter protocol in `cli/shadeguard/adapters.py`. Declare accepted exit codes, build argument arrays from operator-owned settings, and normalize parsed JSON. Never return scanner diagnostics, source snippets, credential matches, or arbitrary scanner-provided metadata. Add schema fixtures for empty, populated and malformed reports. The Phase 1 registry is static. The plugin SDK is planned.
