# Security policy

## Report a vulnerability

Report vulnerabilities privately with [**Report a vulnerability**](https://github.com/samuelwd/xacml-rust/security/advisories/new) on the repository's Security tab, not in a public issue. This includes any request that gets a `Permit` where the XACML 3.0 specification requires another decision.

Include:

- The version or commit of xacml-rust
- A minimal policy and request
- The expected and actual result

## Supported versions

Only the latest release gets security fixes.

## Production use

[Security](docs/security.md) lists the limits on policies and requests, and what your PEP must do, such as fulfilling obligations and limiting process memory.
