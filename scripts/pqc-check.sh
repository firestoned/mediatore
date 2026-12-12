#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a classical cryptographic identifier outside the allowlist (`make pqc-check`,
# roadmap 19 phase 1, ADR-0087). The register of classical exceptions in roadmap 19 is the
# only place an exception lives; scripts/pqc-allowlist.txt points each permitted hit at
# its register row, so a new classical path fails here until it has a row.
#
# What is searched: files git tracks, plus new files it does not ignore, under crates/,
# image/, deploy/, dev/, scripts/ and .github/workflows/. This script, its self-test and
# the allowlist name the identifiers themselves and are not searched.
#
# Allowlist format, one entry per line (blank lines and lines starting with # are skipped):
#
#   <path-glob> <regex> # <row> <why>
#
#   path-glob  a shell glob on the repo-relative path (`*` also crosses `/`)
#   regex      a POSIX extended regex (a literal is fine) matched against the hit's line;
#              it may hold spaces, it ends at the first " # "
#   row        a register row id from roadmap 19 (K-1, S-4, ...) or `fixture` for a test
#              fixture modelling a classical peer (rules/post-quantum-cryptography.md)
#   why        free text, required
#
# Errors: a hit no entry covers, an entry with no row id, a row id the register does not
# have, and an entry that covers no hit (stale: the exception is gone, remove the line).
#
# Usage: pqc-check.sh [--root DIR] [--allowlist FILE] [--register FILE]
#   defaults: the repo root, DIR/scripts/pqc-allowlist.txt,
#             DIR/.github/community/19-post-quantum-cryptography.md

set -euo pipefail
export LC_ALL=C

root=""
allowlist=""
register=""
while [ $# -gt 0 ]; do
    case "$1" in
        --root) root="$2"; shift 2 ;;
        --allowlist) allowlist="$2"; shift 2 ;;
        --register) register="$2"; shift 2 ;;
        *) echo "pqc-check: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$root" ] || root=$(git rev-parse --show-toplevel)
cd "$root"
[ -n "$allowlist" ] || allowlist=scripts/pqc-allowlist.txt
[ -n "$register" ] || register=.github/community/19-post-quantum-cryptography.md
[ -f "$allowlist" ] || { echo "pqc-check: no allowlist at $allowlist"; exit 1; }
[ -f "$register" ] || { echo "pqc-check: no register at $register"; exit 1; }

# The classical identifiers, one ERE that both rg and grep -E read (no \b: BSD grep).
# Kept in one place; each alternative names what it catches.
nw='(^|[^A-Za-z0-9])'   # not preceded by a letter or digit (`::ES256`, `"ES256"`)
patterns=(
    # TLS below 1.3: rustls and Envoy constants, curl flags, the rustls feature
    'TLSv1_[012]([^0-9]|$)'
    'tlsv1\.[012]([^0-9]|$)'
    'TLS1[012]([^0-9]|$)'
    'tls1[012]([^0-9]|$)'
    'TLS1_[012]_VERSION'
    # classical groups in a group list: Envoy ecdh_curves, rustls kx groups
    'ecdh_curves.*"(X25519|P-256|P-384|P-521|secp256r1|secp384r1)"'
    'kx_group::(X25519|SECP256R1|SECP384R1)([^A-Za-z0-9]|$)'
    'NamedGroup::(X25519|secp256r1|secp384r1)([^A-Za-z0-9]|$)'
    # classical signature algorithms and key types
    "${nw}(ES256|ES384|ES512|RS256|RS384|RS512|PS256|PS384|PS512|EdDSA)([^0-9A-Za-z]|$)"
    'PKCS_ECDSA|PKCS_RSA|ECDSA_P256|ECDSA_P384|rsa-2048|rsa-4096'
    # broken or short symmetric primitives
    'sha1|SHA1|Sha1|md5|MD5|Md5|aes_128|AES_128|aes-128|AES-128|aes128|Aes128'
    # a crate manifest naming a cryptographic crate other than aws-lc-rs (rule 4, one
    # implementation): digests, MACs, KDFs, ciphers, curves and certificate parsing
    '^(sha2|sha3|blake2|blake3|hmac|hkdf|aes-gcm|chacha20poly1305|p256|p384|p521|rsa|ecdsa|ed25519-dalek|x25519-dalek|x509-cert|x509-parser|der|spki|pkcs8)(\.workspace)?[[:space:]]*='
)
regex=$(IFS='|'; echo "${patterns[*]}")

# The files: tracked plus new and not ignored, within the searched trees, minus the three
# files that hold the identifiers by design.
files=()
while IFS= read -r f; do
    case "$f" in
        scripts/pqc-check.sh | scripts/pqc-check-test.sh | scripts/pqc-allowlist.txt | "$allowlist") continue ;;
    esac
    [ -f "$f" ] && files+=("$f")
done < <(git ls-files --cached --others --exclude-standard -- \
    crates image deploy dev scripts .github/workflows | sort -u)
[ ${#files[@]} -gt 0 ] || { echo "pqc-check: no files to search under $root"; exit 1; }

# Hits as path:line:text.
if command -v rg >/dev/null 2>&1; then
    hits=$(printf '%s\0' "${files[@]}" | xargs -0 rg --no-heading --with-filename -n --no-config -e "$regex" -- || true)
else
    hits=$(printf '%s\0' "${files[@]}" | xargs -0 grep -I -H -n -E -e "$regex" -- || true)
fi

# The register's row ids, read from its table rows (`| K-1 | ...`).
rows=$(grep -E -o '^\| *[A-Z]-[0-9]+ *\|' "$register" | tr -d '| ' | sort -u)

status=0
globs=()
res=()
lines=()
used=()
n=0
lineno=0
while IFS= read -r raw || [ -n "$raw" ]; do
    lineno=$((lineno + 1))
    case "$raw" in '' | '#'*) continue ;; esac
    [[ "$raw" =~ ^[[:space:]]*$ ]] && continue
    if [[ "$raw" != *' # '* ]]; then
        echo "pqc-check: $allowlist:$lineno: no '# <row> <why>' on the entry: $raw"
        status=1
        continue
    fi
    entry=${raw%%' # '*}
    note=${raw#*' # '}
    glob=${entry%%[[:space:]]*}
    re=${entry#"$glob"}
    re="${re#"${re%%[![:space:]]*}"}"
    re="${re%"${re##*[![:space:]]}"}"
    row=${note%%[[:space:]]*}
    why=${note#"$row"}
    why="${why#"${why%%[![:space:]]*}"}"
    if [ -z "$glob" ] || [ -z "$re" ]; then
        echo "pqc-check: $allowlist:$lineno: an entry needs a path glob and a regex: $raw"
        status=1
        continue
    fi
    if [ "$row" != fixture ] && ! printf '%s\n' "$rows" | grep -qx -- "$row"; then
        echo "pqc-check: $allowlist:$lineno: '$row' is not a register row in $register (nor 'fixture'): $raw"
        status=1
        continue
    fi
    if [ -z "$why" ]; then
        echo "pqc-check: $allowlist:$lineno: no reason after the row id: $raw"
        status=1
        continue
    fi
    globs[n]=$glob
    res[n]=$re
    lines[n]=$lineno
    used[n]=0
    n=$((n + 1))
done <"$allowlist"

uncovered=0
while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    path=${hit%%:*}
    rest=${hit#*:}
    text=${rest#*:}
    covered=0
    i=0
    while [ $i -lt $n ]; do
        # shellcheck disable=SC2053 # the glob is meant to match as a pattern
        if [[ "$path" == ${globs[i]} ]] && [[ "$text" =~ ${res[i]} ]]; then
            used[i]=1
            covered=1
        fi
        i=$((i + 1))
    done
    if [ $covered -eq 0 ]; then
        [ $uncovered -eq 0 ] && echo "pqc-check: classical identifiers with no register row (roadmap 19); add the row and an allowlist entry, or make the path post-quantum:"
        echo "  $hit"
        uncovered=1
        status=1
    fi
done <<<"$hits"

i=0
while [ $i -lt $n ]; do
    if [ "${used[i]}" -eq 0 ]; then
        echo "pqc-check: $allowlist:${lines[i]}: stale entry, it covers nothing: ${globs[i]} ${res[i]}"
        status=1
    fi
    i=$((i + 1))
done

[ $status -eq 0 ] && echo "pqc-check: ok (${#files[@]} files, $n allowlist entries)"
exit $status
