# nextjs-security-kit — copy-paste security primitives

[![CI](https://github.com/marchikx/nextjs-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/marchikx/nextjs-security-kit/actions/workflows/ci.yml) [![npm](https://img.shields.io/npm/v/nextjs-security-kit.svg)](https://www.npmjs.com/package/nextjs-security-kit)

```bash
npm install nextjs-security-kit
```

Not a framework. Tiny helpers for CSRF (with TTL), SSRF URL checks, rate limit, audit hash chain, RBAC, PII redaction — testable without spinning Next.

**Who grabs this:** Next/App Router teams that need a checklist they can prove in CI.

```bash
npm test
```

Example middleware: `examples/next-app-router/middleware.ts`.

| Helper | Job |
|--------|-----|
| CSRF | Session-bound HMAC token + expiry |
| SSRF | Block private/metadata hosts before fetch |
| Rate limit | In-memory sliding window |
| Audit chain | Append-only hashes |

## What the SSRF check does not cover

`ssrfGuard` looks only at the URL text: private, link-local and multicast IPv4 literals; IPv6 literals other than global unicast (so IPv4-mapped private, NAT64, 6to4 and Teredo forms are refused too), `localhost`, `.local` and cloud metadata hosts. It does not resolve DNS, so a public name that points at `10.0.0.5`, or one that changes its answer between the check and the request (DNS rebinding), gets through. It also does not see redirects. When the URL comes from a user:

- fetch with `redirect: "manual"` and run the guard again on every `Location`;
- for full protection, resolve the name yourself, check the resolved address, and connect to that address (or send egress through a proxy that only allows public addresses).

MIT. Questions and bug reports: [open an issue](https://github.com/marchikx/nextjs-security-kit/issues).
