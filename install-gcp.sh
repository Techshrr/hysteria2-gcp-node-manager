#!/usr/bin/env bash
# Independent development-candidate entry; no upstream installer downloads.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
readonly REPO=https://github.com/Techshrr/hysteria2-gcp-node-manager.git
readonly COMMIT=013d69ee34189e03e9f0cae9a53c4cd8b659e264
readonly VERSION=0.1.0.dev0
readonly MANIFEST_SHA=59b2b17d37837ecc0eb814cf85ff10665a0e8d8bd4fb5973a8cdb0c32e648b2b
readonly BUNDLE_SHA=63c9b9f63656b5832b6255663f6023242d793fa44fce0a00fd514d75abfd4a7a
apply=0
isolated=0
candidate=''
stage_only=0
interactive=0
if (( $# == 0 )) && [[ -t 0 ]]; then
    interactive=1
fi
while (($#)); do
    case "$1" in
        --apply-fresh) apply=1; shift ;;
        --stage-only) stage_only=1; shift ;;
        --isolated-host) isolated=1; shift ;;
        --candidate-dir) [[ $# -ge 2 && -n "$2" ]] || exit 2; candidate=$2; shift 2 ;;
        --help) printf '%s\n' 'Usage: bash install-gcp.sh [--candidate-dir DIR] [--stage-only | --apply-fresh --isolated-host]' 'Interactive terminal: choose install, verify or exit. Noninteractive default: verify and stage. Apply requires a fresh disposable host and explicit consent.'; exit 0 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
if (( stage_only && (apply || isolated) )); then
    echo 'Stage-only and install options are mutually exclusive.' >&2; exit 2
fi
if (( interactive )); then
    printf '%s\n' 'Hysteria 2 GCP Node Manager' 'Development candidate - authorized fresh test hosts only.' \
        '1. Install on this disposable test host' '2. Verify and stage only' '0. Exit'
    printf 'Select [0/1/2]: '
    IFS= read -r choice || exit 2
    printf '\n'
    case "$choice" in
        1) apply=1; isolated=1 ;;
        2) stage_only=1 ;;
        0) exit 0 ;;
        *) echo 'Invalid selection; no changes made.' >&2; exit 2 ;;
    esac
fi
if (( apply != isolated )); then
    echo 'Both --apply-fresh and --isolated-host are required for installation.' >&2
    exit 2
fi
if (( apply )) && [[ $EUID != 0 ]]; then
    echo 'Fresh installation requires root.' >&2; exit 2
fi
for bin in python3 openssl sha256sum; do
    command -v "$bin" >/dev/null || { echo "Missing prerequisite: $bin" >&2; exit 1; }
done
work=$(mktemp -d /tmp/hy2-gcp-candidate.XXXXXXXX)
chmod 700 "$work"
cleanup() { rm -f -- "$work/test-private.pem"; }
trap cleanup EXIT
printf 'Independent candidate: %s\nPrivate work directory: %s\n' "$COMMIT" "$work"
mkdir -m 700 "$work/source" "$work/builds" "$work/stages" "$work/git-home"
if [[ -z "$candidate" ]]; then
    command -v git >/dev/null || { echo 'Missing prerequisite: git' >&2; exit 1; }
    # No user/global Git config, helpers, submodules, credential prompts or hooks.
    safe_git() {
        env -i PATH="$PATH" HOME="$work/git-home" GIT_CONFIG_NOSYSTEM=1 \
            GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
            git -c core.hooksPath=/dev/null -c fetch.fsckObjects=true -C "$work/source" "$@"
    }
    safe_git init -q
    safe_git fetch --no-tags --no-recurse-submodules --depth=1 "$REPO" "$COMMIT"
    [[ $(safe_git rev-parse FETCH_HEAD) == "$COMMIT" ]] || { echo 'Source pin mismatch' >&2; exit 1; }
    safe_git checkout --detach -q "$COMMIT"
    candidate=$(cd "$work/source" && python3 -E -s -B -m gcp_node.release_build \
        --repo . --commit "$COMMIT" --version "$VERSION" --parent "$work/builds")
else
    # Offline input is copied and checked against the same out-of-band pins.
    mkdir -m 700 "$work/offline"
    cp -- "$candidate/manifest.json" "$work/offline/manifest.json"
    cp -- "$candidate/bundle.zip" "$work/offline/bundle.zip"
    candidate="$work/offline"
fi
manifest="$candidate/manifest.json"
bundle="$candidate/bundle.zip"
printf '%s  %s\n%s  %s\n' "$MANIFEST_SHA" "$manifest" "$BUNDLE_SHA" "$bundle" | sha256sum -c -
# Use a separate verified source tree for both the online and offline paths.
# Pins authenticate the exact bytes before any bundle code is imported.
mkdir -m 700 "$work/verified"
python3 -I -B - "$manifest" "$bundle" "$work/verified" "$COMMIT" "$VERSION" <<'PY'
import hashlib, json, pathlib, stat, sys, zipfile
m, b, target = map(pathlib.Path, sys.argv[1:4])
obj = json.loads(m.read_bytes())
assert obj['product'] == 'Techshrr/hysteria2-gcp-node-manager'
assert obj['commit'] == sys.argv[4] and obj['version'] == sys.argv[5]
assert hashlib.sha256(b.read_bytes()).hexdigest() == obj['archive_sha256']
with zipfile.ZipFile(b) as z:
    names = z.namelist()
    assert len(names) == len(set(names)) == len(obj['files']) and set(names) == set(obj['files'])
    for entry in z.infolist():
        name = entry.filename
        path = pathlib.PurePosixPath(name)
        assert not path.is_absolute() and all(p not in ('', '.', '..') for p in name.split('/'))
        assert not entry.is_dir() and stat.S_IFMT(entry.external_attr >> 16) == stat.S_IFREG
        data = z.read(entry)
        meta = obj['files'][name]
        assert len(data) == meta['size'] and hashlib.sha256(data).hexdigest() == meta['sha256']
        out = target.joinpath(*path.parts)
        out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with out.open('xb') as stream:
            stream.write(data)
print('Pinned source and all bundle files verified.')
PY
# This ephemeral local key is ONLY for the already-pinned test candidate.
# It is not a product release signature or a long-term upgrade identity.
openssl genpkey -algorithm ED25519 -out "$work/test-private.pem"
openssl pkey -in "$work/test-private.pem" -pubout -outform DER -out "$work/test-public.der"
openssl pkeyutl -sign -rawin -inkey "$work/test-private.pem" -in "$manifest" -out "$work/manifest.sig"
rm -f -- "$work/test-private.pem"
pin=$(sha256sum "$work/test-public.der" | cut -d ' ' -f 1)
args=(--manifest "$manifest" --archive "$bundle" --signature "$work/manifest.sig"
      --public-key "$work/test-public.der" --key-sha256 "$pin" --version "$VERSION" --parent "$work/stages")
if (( apply )); then
    echo 'Applying development candidate on explicitly acknowledged disposable host.'
    args+=(--apply-fresh)
else
    echo 'Verify/stage only: no system services or installed configuration will be changed.'
fi
cd "$work/verified"
python3 -E -s -B -m gcp_node.release_install "${args[@]}"
