<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0084: A bundle audience's CA reference is read live and pinned on its route

**Status:** Accepted, implemented 2026-12-01, served once the broker pins notaio v0.11.0 (the signed `caSha256`, decision 2) · **Date:** 2026-12-01

## Context

An audience on a private PKI names the CA certificates the egress proxy trusts for its endpoints
instead of the Mozilla roots. In the broker's file that is `audiences[].ca_file`
([the egress proxy](0025-phantom-token-egress-proxy.md), amended): a PEM read at start,
refused unless it builds a TLS client config, and carried to the guest on the audience's route
(`Route.ca_pem`), where the proxy trusts exactly those certificates and nothing else.

notaio's `SandboxAudience` says the same with `caRef`: a ConfigMap name and a key, with no
namespace field, resolved in the audience's own namespace (notaio ADR-0020 decision 4). notaio
signs the reference and never reads the ConfigMap, as it never reads a `secretRef`.
[The audiences from signed bundles](0055-audiences-from-signed-sandboxaudience-bundles.md)
decision 6 left `caRef` unbuilt: a definition with one is refused at admission (`NotBuilt`), so an
audience on a private PKI can only come from the file, and `policy.audience_definitions: bundles`
(which refuses a file with `audiences[]`) cannot be reached by a deployment that has one.

The proxy's side is built: a route with a `ca_pem` is pinned to it, an empty or unparsable one is
refused, never the Mozilla roots in its place. What is missing is the broker reading the PEM a
bundle points at, and serving it.

A reference alone is not enough. The signature would cover `{name, key}` and not the
certificates, so whoever may write ConfigMaps in the audience's namespace would choose the anchor
the upstream is checked against, and the credential would go wherever that anchor vouches for.
Read as an accepted risk, that makes the right to write a ConfigMap as strong as the right to
write the audience's Secret, in every namespace that holds an audience. It is closed instead.

## Decision

1. **The broker reads a `caRef` live, as it reads a `secretRef`.** For every live audience whose
   definition has a `caRef`, the broker `get`s the named ConfigMap in the audience's own namespace
   (whatever any bundle says elsewhere) and takes the value under the named key, every
   `credential_refresh_secs` and at once when the catalog changes, in the same loop as the
   credentials (ADR-0055 decision 5). It reads under the Role the audience bundles are already read
   with (`deploy/policy-bundles`, `get` on ConfigMaps in that namespace): no new RBAC. Under
   `shadow` it is read too, so a missing ConfigMap, a wrong key or a digest that does not match
   shows before `bundles` serves.

2. **The PEM must match a digest the bundle signs, carried compatibly.** The audience's author
   sets the lowercase hex SHA-256 of the exact bytes of the ConfigMap value on the
   `SandboxAudience` (`spec.caSha256`); notaio signs it into the audience bundle **beside the
   content, not in it**: `caSha256`, an optional field of the payload, covered by the signature and
   outside `contentDigest` (notaio's ADR-0027, planned for notaio v0.11.0). A CA rotation moves the
   bundle's version and not its `contentDigest`, so the broker keys a change on the version and on
   the digest itself, never on `contentDigest`. The content and
   its schema stay byte for byte as before, so the change is compatible both ways:
   - a consumer built before it parses the payload, ignores the field and verifies as before; a
     broker of that age does not serve `caRef` at all (`NotBuilt`), so ignoring it fails closed;
   - a bundle signed before it has no digest, and this broker admits that audience as it admits
     any other but gives it **no route** (decision 4): the CA is not attested. Nothing is refused
     in either direction and no audience leaves the catalog during a rollout.
   notaio never reads the ConfigMap or parses PEM; a missing digest is a lint warning there, not a
   refusal, so a stored `SandboxAudience` without one is still signed as before. The broker
   refuses a payload whose `caSha256` is present but not 64 lowercase hex characters, or present
   without a `caRef` (`Malformed`, the verifier's checks, repeated as ADR-0055 decision 4 has it),
   hashes the bytes it read before
   parsing them, and serves them only when the digests are equal; a value that differs is
   `mismatch` and is not served. A rotation of the CA is a change to the `SandboxAudience`, signed
   again: the anchor changes only with a signature. Until the broker pins a notaio that carries
   the field, every `caRef` stays `NotBuilt`.

3. **What is taken.** Beyond the digest, the value must be UTF-8 PEM of at most 64 KiB, every
   block in it a certificate that a TLS client config accepts as a root, and at least one
   (`https_client_config_with_ca`, the check `ca_file` already has). Anything else is `malformed`.
   A `binaryData` key is not read.

4. **An audience whose CA is not held has no route.** A read that fails keeps the last good PEM
   for at most two refresh periods, as a credential does (a good PEM is one that matched the digest
   of the definition still live); after that, or before the first good read, the audience is served
   as one whose credential is unavailable (`503 credential_unavailable` at the token route and the
   gateway's credential route) and `GET /v1/me` returns **no route** for its endpoints. A route
   without its `ca_pem` would be pinned to the Mozilla roots, which is wider than the definition
   says: it is withheld, never sent without the CA. A changed reference or digest drops the old PEM
   at once.

5. **Proxy placement only.** With `placement: gateway` the upstream TLS is originated by the
   gateway's `envoy-inject`, whose trust is its own template's
   ([the gateway-placed credential](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)
   decision 3), and a `ca_pem` on the route would be read by nobody. Such a definition stays
   `NotBuilt` at admission, with its reason named (`a CA reference (caRef) with gateway
   placement`), rather than taken with a CA it would ignore.

6. **What is logged.** Each change of an audience's CA is logged once, with the namespace, the
   audience and the SHA-256 fingerprint of each certificate taken. A failure is logged once per
   kind (`not found`, `denied`, `unavailable`, `malformed`, `mismatch`). Never the ConfigMap's name
   or key: a reference is not logged, as for credentials.

7. **The shadow comparison covers the CA.** The file's `ca_file` and the bundle's CA are compared
   by the set of certificate fingerprints, as a further field (`ca`) of the comparison
   (ADR-0055 decision 8): `matches the file` requires the same anchors, or none on both sides. A
   bundle CA not held (unread, mismatched, malformed) differs from a file CA.

## Consequences

- An audience on a private PKI can be defined in a bundle, so a deployment with one can move to
  `bundles`.
- Writing the CA ConfigMap alone changes nothing a sandbox trusts: the new value does not match
  the signed digest, and the audience loses its route until the definition is signed again. A
  write to the ConfigMap is a denial of service on that audience, not a substitution.
- A CA rotation is two steps: the new PEM in the ConfigMap, then the `SandboxAudience` with its
  digest. Between them the audience has no route; an operator who wants none puts the new PEM
  under a second key, signs the definition pointing at it, and removes the old key afterwards.
- Depends on notaio v0.11.0 (planned): the broker side can be written and tested against a local
  notaio tree, and merges with the notaio pin that carries the digest. Any mix of notaio and
  broker versions keeps serving every audience it served before; an audience with a `caRef` gets
  a route only once both sides carry the digest and the author has set it.
- An existing `SandboxAudience` with a `caRef` and no digest keeps being signed, with a warning,
  and has no route at this broker until its author adds the digest.
- `ca_file` in the file is unchanged; it goes with `audiences[]` (ADR-0055 decision 9).

## Threat model

| Threat | STRIDE | Control |
| --- | --- | --- |
| A bundle's CA replaced by someone who may write ConfigMaps in the audience's namespace, so an interceptor's certificate is trusted for the upstream | S/T | The PEM must match the signed digest (decision 2); a replaced value is `mismatch`, not served, and the audience has no route (decision 4). |
| A bundle without the digest (signed before it, or by an author who left it out) served with an unpinned CA | S/E | No digest, no route (decisions 2 and 4); an older broker does not serve `caRef` at all. |
| The digest stripped from a payload so the CA is served unpinned | T | The digest is inside the signed payload; removing it breaks the signature, and its absence means no route. |
| A route served without its CA, pinned to the public roots instead of the private anchor | S/E | Withheld: no route while the CA is not held (decision 4). |
| The CA ConfigMap deleted or rewritten to take the audience down | D | Possible for a writer of that namespace; logged once per kind (decision 6). The same writer could delete the audience's Secret. |
| A malformed or oversized value | D/T | Refused, not served (decision 3). |
| A CA read from another namespace | E | The reference has no namespace; the broker reads in the audience's own (decision 1). |
| A CA that the gateway would ignore | T | `caRef` with gateway placement stays `NotBuilt` (decision 5). |
| The reference leaked through logs | I | Logged by fingerprint, never by name or key (decision 6). |
