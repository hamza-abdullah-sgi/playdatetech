# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.2.x` | Yes |
| `< 1.2.0` | No |

## Architecture & Threat Model

For full details on PlayDateTech's cryptographic primitives (Ed25519 `did:key`, X25519 / XSalsa20-Poly1305, Signal-style Double Ratchet, AES-256-GCM vaults, Shamir M-of-N recovery, Sybil Proof-of-Work, and multi-hop onion routing), see [docs/SECURITY.md](docs/SECURITY.md).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected cryptographic or security vulnerabilities.

Instead, report vulnerabilities responsibly via GitHub's **Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*) or by contacting the maintainer directly at the email listed in the commit history.

Please include:
- A clear description of the issue and affected module(s)
- Minimal reproduction steps or a failing test case
- Any suggested remediation

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
