<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0101: The sandbox username carries 96 bits of the subject hash

**Status:** Accepted, implemented 2026-12-12 · **Date:** 2026-12-11 · **Accepted:** 2026-12-12 · **Amends:** [ADR-0004](0004-spiffe-identity-scheme.md) (the username derivation), [ADR-0006](0006-registration-entries-as-clusterstaticentry.md) (the claim entry's selector)

## Context

[ADR-0004](0004-spiffe-identity-scheme.md) derives the sandbox user's name as `sb-` and the
first 12 hex characters of `sha256(issuer | "|" | subject)`: 48 bits, 15 characters. The name
is more than a label. It is the claim entry's only selector (`unix:user:sb-<12 hex>`,
[ADR-0006](0006-registration-entries-as-clusterstaticentry.md)), the uid the claim's nftables
table keys on ([ADR-0020](0020-jail-network-nftables-keyed-by-sandbox-uid.md)) and the owner
of the claim's files ([ADR-0021](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)).

Two subjects whose hashes share 48 bits get the same name. By chance that is negligible for any
real population. Chosen, it is not: a subject id the user picks (a login, a display name an
identity provider lets the user set as the stable key) can be searched for a prefix match in
about 2^48 hash evaluations for a given target, and 2^24 for any two of one's own. Today that
buys nothing while one claim runs per VM, because a VM never holds two sandbox users at once.
It would matter the day a VM serves claims of more than one subject, or a node entry ever
matches more than one claim's user.

Linux allows 32 characters in a username; ADR-0004 used 15.

The broker computes the selector and the guest creates the user, each from its own copy of the
function, in two artefacts rolled on their own schedules: the broker's image and the pool's
image. A broker on one width and a guest on the other issue an entry no process matches, and
every claim on that pool waits for an SVID that never comes.

## Decision

1. **24 hex characters, 96 bits.** `Subject::sandbox_username` returns `sb-` and the first 24
   hex characters of the same hash: 27 characters, still a valid name under every rule
   ADR-0004 listed. `USERNAME_HASH_LEN` is 24 (`crates/mediatore-proto/src/lib.rs`). A chosen
   collision then costs about 2^96 work, 2^48 for a birthday pair among one's own subjects.
2. **The selector follows.** The claim entry's selector is `unix:user:sb-<24 hex>`. The
   entries admission policy (`deploy/base/admission/clusterstaticentry-mediatore.yaml`) and
   the entry manager's own check (`validate_unix_user`, `crates/mediatore-spire/src/lib.rs`)
   take 24 hex, and 12 for the one release decision 3 names.
3. **The guest says which name it creates, and the broker names it back.** No ordering of
   images, and no broker setting:
   - A guest of this release declares the width in its registration: `POST /v1/nodes`
     carries `username_hash_len: 24`. The broker stores it on the node's record
     (`SandboxNode.spec.usernameHashLen`). A guest that predates the field sends nothing, and
     nothing is stored. Any other value is refused, `400 invalid_username_hash_len`, and
     nothing is registered.
   - At bind, the claim entry selects the subject's name at the width the node's record holds
     (`Reconciler::bind`, `crates/mediatore-claims/src/lib.rs`): 24 hex for a node that
     declared it, 12 for one that declared nothing, which is a guest that can create no
     other name. A record holding any other width binds nothing.
   - `GET /v1/me` names that user, `sandbox_user`, computed from the same record. A guest of
     this release creates exactly that user, after checking it is the subject's name at 24 or
     12 hex (`Me::sandbox_username`); a name that is not refuses the claim. An answer without
     the field comes from a broker that predates it, which selects the 12-hex name, and the
     guest creates that one.
   - The record keeps its first registration, width included, as it keeps every other field
     (`NodeRecord::registration_conflict`): a VM registering again changes nothing, and its
     guest still creates the name the record's entries select, since `GET /v1/me` names it.

   **Why this staging.** It is the most secure one that keeps everything running. Every claim
   bound to a node running this release's guest gets the 96-bit name on its first entry,
   whatever order the broker and the images are rolled in, so the deployment does not wait
   for its slowest pool before any node is protected. The 48-bit name remains only where the
   VM's own guest can create nothing else: a running VM of an older image, and the entries
   that already exist, keep working until the member is replaced. No setting can hold a
   deployment on 48 bits, and the window has a fixed end (decision 4). The broker naming the
   user, and the guest checking the name against its own derivation, also means a broker can
   never make a guest create a user other than one of the subject's two names. The
   alternatives were weaker: ordering by images first leaves every node on 48 bits until the
   last pool is rolled, and breaks a pool if the order slips; a broker setting moves the whole
   deployment at one instant, breaking every VM on the other image, and can be left at 12
   indefinitely.
4. **The release after v0.6.0 closes the window** (v0.6.0 is the release that opens it). It refuses a registration without
   `username_hash_len: 24`, binds no claim to a node whose record holds no width (an operator
   deletes that `SandboxNode`, as for any record that may not register again), always names
   the user on `GET /v1/me`, and its guest refuses an answer without the name or with a
   12-hex one; the admission policy and `validate_unix_user` take 24 hex alone. Every pool
   member is replaced with a v0.6.0 image before upgrading to it.

## Consequences

- A collision of sandbox users stops being a search a user can run, on every node whose image
  is this release's or later.
- During this release a node registered by an older guest still selects the 48-bit name. The
  broker says so at each registration of such a node, a warning naming the node key and
  ADR-0101: that is how an operator finds the pool members still to replace.
- The registration, the node record and `GET /v1/me` each gain one optional field. An older
  broker ignores the guest's, an older guest ignores the broker's, and an API server whose
  `SandboxNode` CRD predates the field prunes it, so every node then reads as an older
  guest's and keeps the 12-hex name until the CRD is applied. The upgrade applies the CRDs
  and the admission policy before the broker ([deploying](../guides/deploying.md)).
- The nftables table, the files and the jail key on the uid, not the name: nothing else
  changes shape.
- The GECOS field is unaffected. It already holds the display name, reduced to printable
  ASCII without `:` or `,` so `useradd` never refuses it (a correctness fix made without this
  ADR).

## Tests

- `crates/mediatore-proto/src/lib.rs`: `the_username_carries_96_bits_and_the_legacy_one_is_its_prefix`,
  `a_node_s_width_is_the_wide_one_it_declared_or_the_legacy_one`,
  `the_guest_creates_the_user_the_broker_named_when_it_is_the_subject_s`,
  `a_name_that_is_not_the_subject_s_is_refused`, and the wire shape of both new fields.
- `crates/mediatore-claims/src/lib.rs`: the entry selects the wide name on a node that declared
  it, the legacy name on one that declared nothing, and a width this release does not take
  binds nothing. The store conformance cases and `kubestore` keep the width across a round
  trip and a second registration.
- `crates/mediatore/tests/e2e_dev.rs`: a declaring guest is handed the wide name on
  `GET /v1/me`, an undeclaring one the legacy name, and an unknown width is refused at
  registration.
- `crates/mediatore-guest/src/guest.rs`: the guest registers declaring 24.
- Live: `make kind-e2e-sandbox` asserts the claim entry selects `sb-<24 hex>` through the
  admission policy and that the guest was handed that name; `make kind-e2e-entries` that the
  policy admits 24 and 12 hex and refuses 16 and 25.
