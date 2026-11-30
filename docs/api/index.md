<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# User API (OpenAPI)

The routes a person, a script or the CLI calls with a bearer token are described by an
OpenAPI 3.1 document, generated from the code: [`openapi.json`](openapi.json). Load it into any
OpenAPI viewer or client generator.

| Route | What it does |
| --- | --- |
| `POST /v1/claims` | request a sandbox |
| `GET /v1/claims/{name}` | read its status |
| `DELETE /v1/claims/{name}` | delete it |
| `GET /v1/claims/{name}/logs` | read the workload's output (NDJSON) |
| `GET /healthz` | liveness |
| `GET /.well-known/jwks.json` | the STS backend's public keys, when configured |

The sandbox API (the guest, the egress proxy and the gateways, over SPIFFE mTLS) is not part of
the document; [the broker API design page](../design/broker-api.md) covers both, including who may
call what and in which order a request is checked.

## A request, with `curl`

```sh
curl -sS -X POST "https://broker.example.com/v1/claims" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "namespace": "team-a",
        "pool_selector": {},
        "ttl_seconds": 3600,
        "audiences": [],
        "workload": { "image": "registry.example.com/team-a/agent:1.0" }
      }'
```

The answer is `201` and a `ClaimResponse`; poll `GET /v1/claims/{name}?namespace=team-a` until
`ready` is `true`. A refusal is a status code and `{ "error": "...", "detail": "..." }`.

## Keeping it in step

The document is committed, never served: the broker has no route for it. A test fails when the
file differs from what the code generates, so a change to a request or response type, or to a
handler's annotation, is a change to this file in the same commit:

```sh
make openapi    # regenerate docs/api/openapi.json
```

Decision record: [the user API described by a generated OpenAPI document](../adr/0083-the-user-api-described-by-an-openapi-document-generated-from-the-code.md).
