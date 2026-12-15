# Security policy

tool-rbac is an authorization library: a bug that lets a denied tool run is a security vulnerability.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can:

- the tool-rbac version and Python version,
- a minimal policy file and code that reproduces the problem,
- what you expected and what happened.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless
they ask not to be.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 1.x minor release | Yes |
| Previous 1.x minor release | Yes, for 6 months after the next minor release |
| Older releases | No: upgrade |

- **Python:** every CPython version from 3.11 that has not reached its end of life. Support for a
  Python version ends with the first minor release after its end of life.
- **Deprecation:** before anything in the public API is removed, it raises `DeprecationWarning` for at
  least one minor release and at least three months; it is removed only in a new major version.

## Scope

In scope: anything that makes `ToolGuard`, `Policy` or an adapter allow a call the policy denies,
crash on untrusted tool names, or hang on a policy file within the documented limits.

Out of scope (documented limitations): tool argument validation, row-level permissions,
authentication, and calls that do not go through `@guard.protect` or an adapter.
