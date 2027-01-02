#!/usr/bin/env python3
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
"""Check a gathered release directory (`make release-assets`): every asset the install needs
is there, the install manifest pins the server image by digest exactly once with no tag
left, the two VMImages pin the guest and the gateway image by digest, and checksums.sha256
covers every file.

    check_release_assets.py <release dir> <version> <pinned server image> <pinned guest image> <pinned gateway image>
"""

import subprocess
import sys
from pathlib import Path

import yaml

# deploy/base, as kustomize renders it. The overlay (config, Secrets, ingress) is the
# operator's and deliberately not in the manifest. Three CRDs since ADR-0034 (AgentSandbox,
# SandboxNode, PolicyFloor) and a fourth since ADR-0099 (SubjectBlock); the broker's own
# Namespace and three Roles since ADR-0056 (the watcher Lease, the session Secrets, the store's
# kinds), the last two in the store's own Namespace since ADR-0096, and a fourth in the home
# Namespace since ADR-0113 (one get on the subject policy's parameter ConfigMap); the one NetworkPolicy,
# whose placeholder peers admit nothing until an overlay patches them. Seven admission
# policies, each with its binding: the subject, status and two entries policies, the
# ClusterSPIFFEID policy since ADR-0075, the ConfigMap guard since ADR-0095, and the
# SandboxNamespace guard, with the fifth CRD, since ADR-0121. One PodDisruptionBudget, so a drain takes one
# broker pod at a time.
EXPECTED_KINDS = {
    "Namespace": 2,
    "CustomResourceDefinition": 5,
    "ServiceAccount": 1,
    "ClusterRole": 1,
    "ClusterRoleBinding": 1,
    "Role": 4,
    "RoleBinding": 4,
    "Deployment": 1,
    "PodDisruptionBudget": 1,
    "Service": 2,
    "NetworkPolicy": 1,
    "ClusterSPIFFEID": 1,
    "ConfigMap": 1,
    "ValidatingAdmissionPolicy": 7,
    "ValidatingAdmissionPolicyBinding": 7,
}


def fail(msg: str) -> None:
    print(f"check_release_assets: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    release, version, server, guest, gateway = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
    binary = release / f"mediatore-{version}-linux-amd64"
    darwin = release / f"mediatore-{version}-darwin-arm64"
    manifest = release / f"mediatore-{version}.yaml"
    vmimage = release / f"mediatore-guest-{version}-vmimage.yaml"
    gateway_vmimage = release / f"mediatore-gateway-{version}-vmimage.yaml"
    layers = [
        release / f"mediatore-guest-{version}-cloud-config-base.yaml",
        release / f"mediatore-guest-{version}-cloud-config-deployment.example.yaml",
        release / f"mediatore-gateway-{version}-cloud-config-base.yaml",
        release / f"mediatore-gateway-{version}-cloud-config-deployment.example.yaml",
    ]
    checksums = release / "checksums.sha256"
    for p in [binary, darwin, manifest, vmimage, gateway_vmimage, *layers, checksums]:
        if not p.is_file():
            fail(f"missing {p.name}")

    text = manifest.read_text(encoding="utf-8")
    docs = [d for d in yaml.safe_load_all(text) if d]
    kinds: dict[str, int] = {}
    for d in docs:
        kinds[d["kind"]] = kinds.get(d["kind"], 0) + 1
    for kind, n in EXPECTED_KINDS.items():
        if kinds.get(kind, 0) != n:
            fail(f"expected {n} {kind}, found {kinds.get(kind, 0)}")
    images = [
        c["image"]
        for d in docs
        if d["kind"] == "Deployment"
        for c in d["spec"]["template"]["spec"]["containers"]
    ]
    if images != [server]:
        fail(f"expected the server image pinned to {server}, found {images}")
    if text.count(server.split("@")[0] + ":") != 0:
        fail("a tag reference to the server image survived")
    # ADR-0056: every namespaced object is in the broker's own namespace, the one the
    # manifest ships, and nothing in the manifest names banlieue's. ADR-0096: the store's two
    # Roles and their bindings, and nothing else, are in the store's namespace, also shipped.
    home, store = "mediatore-system", "mediatore-store"
    namespaces = sorted(d["metadata"]["name"] for d in docs if d["kind"] == "Namespace")
    if namespaces != sorted([home, store]):
        fail(f"expected the Namespaces {home} and {store}, found {namespaces}")
    in_store = sorted(
        f'{d["kind"]}/{d["metadata"]["name"]}' for d in docs if d["metadata"].get("namespace") == store
    )
    expected_in_store = sorted(f"{k}/mediatore-{n}" for k in ("Role", "RoleBinding") for n in ("sessions", "store"))
    if in_store != expected_in_store:
        fail(f"expected {expected_in_store} in {store}, found {in_store}")
    elsewhere = sorted(
        f'{d["kind"]}/{d["metadata"]["name"]}'
        for d in docs
        if d["metadata"].get("namespace", home) not in (home, store)
    )
    if elsewhere:
        fail(f"namespaced objects outside {home} and {store}: {elsewhere}")
    if "banlieue-system" in text:
        fail("the install manifest names banlieue-system (ADR-0056: the broker has its own namespace)")

    for path, image in [(vmimage, guest), (gateway_vmimage, gateway)]:
        vm = path.read_text(encoding="utf-8")
        if vm.count(image) != 1 or "@sha256:" + "0" * 64 in vm or "placeholder: a release digest" in vm:
            fail(f"expected {path.name} pinned to {image} once, with no placeholder digest or its comment left")
    gw = yaml.safe_load_all(gateway_vmimage.read_text(encoding="utf-8"))
    if sorted(d["kind"] for d in gw if d) != ["VMClass", "VMImage"]:
        fail("the gateway VMImage file holds the VMImage and its two-interface VMClass")
    for layer in layers:
        if not layer.read_text(encoding="utf-8").startswith("#cloud-config"):
            fail(f"{layer.name} is not a cloud-config document")

    listed = {line.split("  ", 1)[1].removeprefix("./") for line in checksums.read_text().splitlines() if line}
    present = {p.name for p in release.iterdir() if p.name != checksums.name}
    if listed != present:
        fail(f"checksums.sha256 lists {sorted(listed)}, directory holds {sorted(present)}")
    if subprocess.run(["shasum", "-a", "256", "-c", "--quiet", checksums.name], cwd=release, check=False).returncode != 0:
        fail("checksums.sha256 does not verify")


if __name__ == "__main__":
    main()
