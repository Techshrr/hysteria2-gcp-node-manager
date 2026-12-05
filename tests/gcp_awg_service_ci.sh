#!/usr/bin/env bash
# Dedicated GitHub-hosted VM only. No external clients or forwarded traffic.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$EUID" == 0 ]] ||
    { echo "Requires a disposable hosted root runner" >&2; exit 2; }
[[ $# == 2 && "$(uname -m)" == x86_64 && -d /run/systemd/system ]] || exit 2
repo="$(realpath -e -- "$1")"
dist="$(realpath -e -- "$2")"
cd "$repo"
commit="$(git rev-parse HEAD)"
[[ "$commit" == "$GITHUB_SHA" ]]
for tool in python3 openssl nft ip iptables jq systemctl sysctl timeout; do
    command -v "$tool" >/dev/null || { echo "Missing hosted prerequisite: $tool" >&2; exit 2; }
done
[[ -c /dev/net/tun && ! -e /sys/module/amneziawg ]] ||
    { echo "Userspace TUN prerequisite unavailable" >&2; exit 2; }
node=/etc/hysteria
state=/etc/amnezia/amneziawg
ctl=/usr/local/bin/hy2-awgctl
unit=amneziawg-server.service
for path in "$node" /etc/amnezia "$ctl" /usr/local/bin/amneziawg-go /usr/local/bin/awg /usr/local/bin/awg-quick /etc/systemd/system/"$unit" /run/hy2-awgctl.lock; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Existing AWG/node state; refused" >&2; exit 2; }
done
for tool in awg amneziawg-go awg-quick hy2-awgctl; do
    if command -v "$tool" >/dev/null; then echo "Existing AWG executable; refused" >&2; exit 2; fi
done
[[ "$(systemctl show -p LoadState --value "$unit")" == not-found ]]
if ip link show dev awg0 >/dev/null 2>&1; then exit 2; fi
[[ -z "$(ip -4 route show 10.66.66.0/24)" ]]

work="$(mktemp -d)"
phase=preflight
fence="hy2_awg_ci_$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
fenced=0
forward="$(sysctl -n net.ipv4.ip_forward)"
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ "$fenced" == 1 ]]; then
        # Never open the fence on failure while an optional service may remain.
        if [[ "$rc" != 0 ]]; then
            systemctl stop "$unit" >>"$work/private.log" 2>&1
            echo "FAIL isolated AWG service phase: $phase" >&2
        else
            nft delete table inet "$fence" || rc=1
        fi
    fi
    sysctl -qw "net.ipv4.ip_forward=$forward" >/dev/null 2>&1 || rc=1
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT

# Independent early chains cannot be overridden by the product's later rules.
# No forwarded traffic or external UDP connection to/from the test port.
phase=isolation
port="$(python3 - <<'PY'
import socket
for p in range(51000, 59000):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(('0.0.0.0', p))
        except OSError:
            continue
        print(p)
        break
else:
    raise SystemExit('no isolated UDP port')
PY
)"
nft -f - <<EOF
add table inet $fence
add chain inet $fence inbound { type filter hook input priority -100; policy accept; }
add chain inet $fence outbound { type filter hook output priority -100; policy accept; }
add chain inet $fence forwarding { type filter hook forward priority -100; policy accept; }
add rule inet $fence inbound iifname != "lo" udp dport $port drop
add rule inet $fence inbound iifname "awg0" drop
add rule inet $fence outbound oifname != "lo" udp sport $port drop
add rule inet $fence forwarding iifname "awg0" drop
add rule inet $fence forwarding oifname "awg0" drop
EOF
fenced=1
check_fence() {
    local rules
    rules="$(nft list table inet "$fence")"
    grep -Fq "udp dport $port drop" <<<"$rules"
    grep -Fq "udp sport $port drop" <<<"$rules"
    grep -Fq 'iifname "awg0" drop' <<<"$rules"
    grep -Fq 'oifname "awg0" drop' <<<"$rules"
}
check_fence

phase=sign-and-provision
mkdir -m 700 "$work/builds" "$work/stages"
version="$(python3 -c 'from gcp_node.release import PRODUCT_VERSION; print(PRODUCT_VERSION)')"
artifact="$(python3 -m gcp_node.release_build --repo "$repo" --commit "$commit" --version "$version" --parent "$work/builds")"
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -outform DER -out "$work/public.der"
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$artifact/manifest.json" -out "$work/product.sig"
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$dist/awg-manifest.json" -out "$work/awg.sig"
rm "$work/key.pem"
pin="$(sha256sum "$work/public.der" | cut -d ' ' -f 1)"
stage="$(python3 -m gcp_node.release_stage --manifest "$artifact/manifest.json" --archive "$artifact/bundle.zip" --signature "$work/product.sig" --public-key "$work/public.der" --key-sha256 "$pin" --version "$version" --parent "$work/stages")"
mkdir -m 700 "$node" "$node/awg-trust" "$node/awg-release" "$node/awg-controller-trust" "$node/awg-controller-release"
cp -a "$stage/gcp_node" "$node/"
install -m 600 "$work/public.der" "$node/awg-trust/public.der"
install -m 600 "$work/public.der" "$node/awg-controller-trust/public.der"
printf '{"schema":1,"commit":"%s","key_sha256":"%s"}\n' "$commit" "$pin" > "$node/awg-trust/selection.json"
printf '{"schema":1,"commit":"%s","version":"%s","key_sha256":"%s"}\n' "$commit" "$version" "$pin" > "$node/awg-controller-trust/selection.json"
cp "$dist/"*.tar.gz "$dist/awg-manifest.json" "$node/awg-release/"
cp "$work/awg.sig" "$node/awg-release/awg-manifest.sig"
cp "$artifact/manifest.json" "$artifact/bundle.zip" "$node/awg-controller-release/"
cp "$work/product.sig" "$node/awg-controller-release/manifest.sig"
ensure_controller() {
    /usr/bin/python3 -I -B -c '
import sys
sys.path.insert(0, "/etc/hysteria")
from gcp_node.signature import main
raise SystemExit(main(sys.argv[1:]))
' awg-controller --node "$node" --target "$ctl" >>"$work/private.log" 2>&1
    cmp "$stage/awgctl.sh" "$ctl"
}
# No raw output from the controller (its client config can contain private keys).
run_ctl() {
    timeout --kill-after=5 150 "$ctl" "$@" >>"$work/private.log" 2>&1
}
healthy() {
    systemctl is-active --quiet "$unit"
    [[ "$(systemctl is-enabled "$unit")" == enabled ]]
    ip link show dev awg0 >/dev/null
    [[ "$(ip -4 -o addr show dev awg0 | awk '{print $4}')" == 10.66.66.1/24 ]]
    [[ "$(awg show awg0 listen-port)" == "$port" ]]
    pgrep -x amneziawg-go >/dev/null
    check_fence
}
snapshot() {
    # Compare bytes privately; never emit key material or hashes to Actions logs.
    sha256sum "$state/awg_meta.json" "$state/awg_peers.json" "$state/awg0.conf" \
        "$state/binaries.VERSION" /etc/systemd/system/"$unit" \
        /usr/local/bin/amneziawg-go /usr/local/bin/awg /usr/local/bin/awg-quick > "$1"
}
for line in 2 3; do
    phase="awg$line controller and fresh install"
    ensure_controller
    run_ctl install --line "$line" --port "$port"
    healthy
    [[ "$(jq -r '.line' "$state/awg_meta.json")" == "$line" ]]
    grep -Fxq "protocol_line=awg$line" "$state/binaries.VERSION"

    phase="awg$line actual peer add and remove"
    run_ctl peer-add ci_fixture --endpoint "127.0.0.1:$port"
    jq -e '.peers | length == 1 and .[0].name == "ci_fixture"' "$state/awg_peers.json" >/dev/null
    pub="$(jq -er '.peers[0].public_key' "$state/awg_peers.json")"
    [[ "$(awg show awg0 peers)" == "$pub" ]]
    run_ctl client-conf ci_fixture --endpoint "127.0.0.1:$port"
    snapshot "$work/before"
    phase="awg$line signed same-line update"
    run_ctl update --line "$line"
    healthy
    sha256sum --status -c "$work/before"
    [[ "$(awg show awg0 peers)" == "$pub" ]]

    phase="awg$line tampered archive rollback"
    archive="$node/awg-release/amneziawg-linux-amd64-awg$line.tar.gz"
    cp "$archive" "$work/good.tar.gz"
    printf 'invalid' >> "$archive"
    if run_ctl update --line "$line"; then exit 1; fi
    mv "$work/good.tar.gz" "$archive"
    healthy
    sha256sum --status -c "$work/before"
    [[ "$(awg show awg0 peers)" == "$pub" ]]
    phase="awg$line stop and start"
    systemctl stop "$unit" >>"$work/private.log" 2>&1
    if ip link show dev awg0 >/dev/null 2>&1; then exit 1; fi
    systemctl start "$unit" >>"$work/private.log" 2>&1
    healthy
    [[ "$(awg show awg0 peers)" == "$pub" ]]
    phase="awg$line peer removal and uninstall"
    run_ctl peer-del ci_fixture
    jq -e '.peers | length == 0' "$state/awg_peers.json" >/dev/null
    [[ -z "$(awg show awg0 peers)" ]]
    # Execute the byte-identical, authenticated stage for uninstall, avoiding
    # the installed controller's deferred self-deletion race before next line.
    timeout --kill-after=5 150 /bin/bash "$stage/awgctl.sh" uninstall >>"$work/private.log" 2>&1
    rm -f -- "$ctl"
    [[ ! -e "$state" && ! -e /etc/systemd/system/"$unit" ]]
    [[ "$(systemctl show -p LoadState --value "$unit")" == not-found ]]
    if ip link show dev awg0 >/dev/null 2>&1; then exit 1; fi
    for bin in amneziawg-go awg awg-quick; do
        [[ ! -e "/usr/local/bin/$bin" ]]
    done
    check_fence
    echo "PASS AWG $line native signed install, peer lifecycle, same-line update, tamper rollback, stop/start and uninstall"
done
phase=cleanup
rm -rf -- "$node"
