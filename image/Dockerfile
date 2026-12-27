# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0

# The sandbox VM image: a Kairos derivative (ADR-0023). What every pool member boots.
#
# An overlay (ADR-0067): `FROM` the VM base (image/base/Dockerfile, or a site's own base
# by VM_BASE), adding only mediatore's pieces. The OS layer (Kairos, Debian 13, the shared
# packages, the listeners removed) is the base's; what this file adds is the one mediatore
# binary at the pinned path, the SPIRE agent and its TPM attestor plugin, nsjail and the
# two libraries it links, curl for the bundle fetch, the spire user, the units, the sysctl
# and the datasource stage. Nothing deployment-specific (trust bundle, trust domain, server
# address) and nothing per VM (keys) is here; those are the cloud-config layers
# (image/cloud-config.yaml and image/cloud-config-deployment.example.yaml, or
# image/cloud-config-deployment-x509pop.example.yaml for a pool with no vTPM, ADR-0049) and
# the member's sealed partition.
#
# BINARY_FROM: `image` (the default) copies /usr/bin/mediatore out of the mediatore
# container image MEDIATORE_IMG, the published server image, so a site's build needs no
# toolchain; `container` compiles mediatore in the build; `host` copies dist/mediatore
# (`make dist`), as CI and the kind tier do. The other ARGs are pins, by digest; the
# plugin's checksum is verified against the one image/spire/agent.conf carries;
# NSJAIL_COMMIT pins the source nsjail (the jail, ADR-0020) is built from.
ARG BINARY_FROM=image
# The VM base this overlays (image/base/Dockerfile, `make base-image`), pinned by digest
# (`crane digest ghcr.io/firestoned/mediatore-vm-base:latest`; Dependabot keeps it current).
# CI builds against the base it publishes in the same run, by digest, and `make` passes
# VM_BASE itself, so this default only serves a bare `docker build`.
ARG VM_BASE=ghcr.io/firestoned/mediatore-vm-base:latest@sha256:90e3243f815a6f6ec8258b821fa28a9bfb63566d33244166c606e3c8cbfc37ca
# The mediatore container image BINARY_FROM=image takes the binary from (the static musl
# build at /usr/bin/mediatore, the root Dockerfile). Bump it with the release the pool runs.
ARG MEDIATORE_IMG=ghcr.io/firestoned/mediatore:sha-4c653fb@sha256:3e1ff6061d83047f163261b6b30b58b17508bde33caff9a0a2c5df931e92ea6e
ARG SPIRE_AGENT_IMG=ghcr.io/spiffe/spire-agent:1.16.1@sha256:9b3cc5ecf69dfb4ae942a5910614600d5ec6aff4a86e1eb71662949bf9a80c7a
ARG TPM_PLUGIN_AGENT_IMG=ghcr.io/spiffe/spire-tpm-plugin-tpm-attestor-agent:v1.11.3@sha256:4dba6dc77fcec06b66962b632b6453636d49d51a38946efb0bc6fed29e4b75b1
ARG TPM_PLUGIN_AGENT_SHA=ffb7e266c7a10a7b1bdb349409d6c2ded8090715770287813055431cb692575c
# nsjail is in no Debian archive: built from source at a pinned commit (the 3.6 tag).
ARG NSJAIL_COMMIT=f78475530b46d0186111a9096b30725f816b55fe
# The compile stage's toolchain image (BINARY_FROM=container alone uses it; CI and the
# release copy dist/mediatore). Pinned by digest (`make base-pin-check`); Dependabot's
# docker updates move it, or `crane digest docker.io/library/rust:1-slim` by hand.
ARG RUST_IMG=rust:1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
# The image nsjail is compiled in; its binary is copied into the rootfs, so this is a
# build input of the published image. Pinned by digest (`make base-pin-check`); Dependabot's
# docker updates move it, or `crane digest docker.io/library/debian:13-slim` by hand.
ARG NSJAIL_BUILD_IMG=debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${RUST_IMG} AS build-container
RUN rustup target add x86_64-unknown-linux-musl && apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-musl -p mediatore \
    && cp target/x86_64-unknown-linux-musl/release/mediatore /mediatore

FROM scratch AS build-host
COPY dist/mediatore /mediatore

FROM ${MEDIATORE_IMG} AS mediatore-image
FROM scratch AS build-image
COPY --from=mediatore-image /usr/bin/mediatore /mediatore

FROM build-${BINARY_FROM} AS build

FROM ${NSJAIL_BUILD_IMG} AS nsjail
ARG NSJAIL_COMMIT
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git make pkg-config gcc g++ \
       autoconf libtool bison flex libprotobuf-dev protobuf-compiler libnl-route-3-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/google/nsjail /nsjail \
    && cd /nsjail && git checkout --detach "${NSJAIL_COMMIT}" \
    && git submodule update --init --recursive \
    && make -j"$(nproc)"

FROM ${SPIRE_AGENT_IMG} AS spire-agent
FROM ${TPM_PLUGIN_AGENT_IMG} AS tpm-plugin

FROM ${VM_BASE}
ARG TPM_PLUGIN_AGENT_SHA

# What this overlay needs of its base, checked so a site's own base fails here, at build
# time, rather than on a member: the tools the units and the build call, the packages the
# base layer installs, the TPM device group, the base's resolver drop-in
# (image/base/resolved/60-mediatore.conf: the link's resolver alone, no global, fallback or
# multicast resolution), and no sshd (ADR-0010 decision 2).
RUN command -v apt-get && command -v systemctl && command -v useradd && command -v nft \
    && command -v tpm2_nvread && command -v qemu-ga && getent group tss \
    && grep -qx "DNS=" /usr/lib/systemd/resolved.conf.d/60-mediatore.conf \
    && grep -qx "FallbackDNS=" /usr/lib/systemd/resolved.conf.d/60-mediatore.conf \
    && test "$(systemctl is-enabled systemd-resolved.service)" = enabled \
    && ! command -v sshd

# The guest's own packages, beside the base's:
# curl, ca-certificates: the boot-time fetch of the SPIRE bundle through the gateway (ADR-0037).
# libprotobuf32t64, libnl-route-3-200: what the nsjail binary built above links against.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates libprotobuf32t64 libnl-route-3-200 \
    && rm -rf /var/lib/apt/lists/*

# The agent runs unprivileged, in the TPM device group (image/systemd/spire-agent.service).
RUN useradd --system --user-group --home-dir /var/lib/spire --no-create-home --shell /usr/sbin/nologin spire \
    && usermod -aG tss spire

# The pool VM's host table (ADR-0029): the bound on every uid in an environment with
# gateways, rendered from the pool's own files and loaded before the agent and the guest.
COPY image/host-table image/host-quiet image/spire-bundle-fetch /usr/libexec/mediatore/
RUN chmod 0755 /usr/libexec/mediatore/host-table /usr/libexec/mediatore/host-quiet /usr/libexec/mediatore/spire-bundle-fetch
# The datasource stage with its providers cut to local devices (ADR-0063 decision 8).
COPY image/oem/00_datasource.yaml /system/oem/00_datasource.yaml

# Two directories the immutable root must already have, since nothing can create them at
# boot: the sandbox root the guest mounts its per-claim tmpfs on (ADR-0021; the base has
# no /mnt), and the agent's configuration directory, which the deployment layer's files
# would otherwise create with a file's mode, no execute bit, so user spire could not read
# agent.conf under it (found on the first live member, roadmap 06).
RUN install -d -m 0755 /mnt/sandbox /etc/spire

COPY --from=build /mediatore /usr/bin/mediatore
COPY --from=spire-agent /opt/spire/bin/spire-agent /usr/bin/spire-agent
COPY --from=tpm-plugin /app/tpm_attestor_agent /usr/lib/spire/tpm_attestor_agent
COPY --from=nsjail /nsjail/nsjail /usr/bin/nsjail
RUN chmod 0755 /usr/bin/mediatore /usr/bin/spire-agent /usr/lib/spire/tpm_attestor_agent /usr/bin/nsjail \
    && echo "${TPM_PLUGIN_AGENT_SHA}  /usr/lib/spire/tpm_attestor_agent" | sha256sum -c -

COPY image/systemd/spire-agent.service image/systemd/mediatore-guest.service image/systemd/mediatore-host-nft.service image/systemd/spire-bundle-fetch.service /etc/systemd/system/
# The x509pop node certificate for a guest with no vTPM (ADR-0049): installed, never enabled.
# Only the drop-in a no-vTPM pool's cloud-config writes pulls them in; the drop-in, the agent
# configuration and that pool's whole layer are the three x509pop examples copied below.
COPY image/systemd/mediatore-node-cert.service image/systemd/mediatore-node-cert-renew.service /etc/systemd/system/
# Yama's ptrace scope raised to 1: the second line behind the jail's PID namespace between
# the workload and the egress proxy, both the sandbox uid (ADR-0025, roadmap 06).
COPY image/sysctl/99-mediatore.conf /etc/sysctl.d/99-mediatore.conf
# The guest agent answers the commands banlieue's provider sends and no other: no exec, no
# file write (threat model R-43).
COPY image/qemu-ga.conf /etc/qemu/qemu-ga.conf
COPY image/spire/agent.conf /usr/share/mediatore/agent.conf.example
COPY image/spire/agent-x509pop.conf /usr/share/mediatore/agent-x509pop.conf.example
COPY image/systemd/spire-agent-x509pop.conf /usr/share/mediatore/spire-agent-x509pop.conf.example
COPY image/cloud-config-deployment-x509pop.example.yaml /usr/share/mediatore/cloud-config-deployment-x509pop.example.yaml
RUN grep -q "plugin_checksum = \"${TPM_PLUGIN_AGENT_SHA}\"" /usr/share/mediatore/agent.conf.example \
    && systemctl enable spire-agent.service mediatore-guest.service mediatore-host-nft.service spire-bundle-fetch.service qemu-guest-agent.service \
    && systemctl mask ssh.service ssh.socket sshd.service nftables.service
