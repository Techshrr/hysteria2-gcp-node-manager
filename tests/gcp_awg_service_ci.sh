#!/usr/bin/env bash
# Dedicated GitHub-hosted VM only. No external clients or forwarded traffic.
set -Eeuo pipefail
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
failure_line=unknown
# Only the source line and numeric exit status, never BASH_COMMAND or xtrace.
trap 'failure_line=$LINENO' ERR
diagnose_failure() {
    local rc="$1" category label value pattern
    printf 'FAIL isolated AWG phase=%s exit=%s script_line=%s\n' "$phase" "$rc" "$failure_line" >&2
    # The raw log may contain client keys, configuration and command output.
    # Emit only hardcoded categories when their fixed indicators are present.
    if [[ -f "$work/private.log" ]]; then
        for category in verifier node-directory trust-directory trust-file destination-directory existing-controller signature key-pin bundle commit-mismatch invalid-script controller snapshot archive key config dependency service rollback shell; do
            case "$category" in
                verifier) pattern='AWG offline verification refused|invalid AWG trust|invalid controller trust|unsafe AWG|unsafe controller|ModuleNotFoundError' ;;
                node-directory) pattern='unsafe controller node directory' ;;
                trust-directory) pattern='unsafe controller trust directory' ;;
                trust-file) pattern='unsafe AWG trust file|invalid AWG trust size|invalid controller trust selection' ;;
                destination-directory) pattern='unsafe controller destination directory' ;;
                existing-controller) pattern='unsafe existing controller' ;;
                signature) pattern='release signature verification failed|invalid Ed25519 signature size' ;;
                key-pin) pattern='untrusted release signing key|invalid Ed25519 public key format' ;;
                bundle) pattern='archive.*mismatch|unexpected controller product file set|invalid manifest|invalid signed controller|invalid AWG input' ;;
                commit-mismatch) pattern='controller build commit mismatch|expected immutable AWG build commit' ;;
                invalid-script) pattern='returned non-zero exit status|Command .* timed out' ;;
                controller) pattern='Signed AWG controller installed|Signed AWG controller unchanged' ;;
                snapshot) pattern='无法为 AWG 安装创建回滚快照|无法为 AWG 更新创建回滚快照' ;;
                archive) pattern='独立 AWG 签名验证失败|已验证 AWG 文件暂存失败|解压失败|安装包内含|新二进制无法执行|写入二进制失败' ;;
                key) pattern='生成服务端密钥对失败|Key is not the correct length or format|生成客户端密钥失败' ;;
                config) pattern='渲染 AmneziaWG 服务端配置失败|服务端配置自检失败|写入 meta 失败|Configuration parsing error|Invalid argument' ;;
                dependency) pattern='command not found|缺少 jq|缺少 ip 命令|缺少 iptables|缺少 flock|Operation not permitted|No such file or directory' ;;
                service) pattern='服务未处于 active|服务显示 active|Failed to start|Job for amneziawg-server|更新后服务重启失败' ;;
                rollback) pattern='事务失败且原状态恢复不完整' ;;
                shell) pattern='unbound variable|syntax error|bad substitution|Permission denied' ;;
            esac
            if grep -Eq "$pattern" "$work/private.log"; then
                printf 'diagnostic indicator: %s\n' "$category" >&2
            fi
        done
    fi
    # Read the actual unit state before the cleanup stops it. Only fixed
    # allowlisted state strings are printed, never journal messages.
    for label in LoadState ActiveState SubState Result AssertResult; do
        value="$(systemctl show -p "$label" --value "$unit" 2>/dev/null || true)"
        case "$value" in
            loaded|not-found|masked|error|bad-setting|active|inactive|failed|activating|deactivating|dead|running|exited|start|stop|success|exit-code|timeout|signal|start-limit-hit|resources|protocol|yes|no)
                printf 'unit %s=%s\n' "$label" "$value" >&2 ;;
            *) printf 'unit %s=other-or-unavailable\n' "$label" >&2 ;;
        esac
    done
    for label in controller metadata version config; do
        case "$label" in
            controller) value="$ctl" ;;
            metadata) value="$state/awg_meta.json" ;;
            version) value="$state/binaries.VERSION" ;;
            config) value="$state/awg0.conf" ;;
        esac
        if [[ -f "$value" && ! -L "$value" ]]; then
            printf 'fixture %s=present\n' "$label" >&2
        else
            printf 'fixture %s=absent-or-invalid\n' "$label" >&2
        fi
    done
    if ip link show dev awg0 >/dev/null 2>&1; then
        echo 'fixture interface=present' >&2
    else
        echo 'fixture interface=absent' >&2
    fi
}
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ "$fenced" == 1 ]]; then
        # Never open the fence on failure while an optional service may remain.
        if [[ "$rc" != 0 ]]; then
            diagnose_failure "$rc"
            systemctl stop "$unit" >>"$work/private.log" 2>&1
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

# Hosted images can have a group-writable or runner-owned /usr/local/bin.
# The production verifier correctly rejects such a destination. Establish
# the same secure directory condition expected on a dedicated product host,
# ONLY after the existing-state guards and external isolation above.
# Do not follow symlinks, change parent directories, or relax the verifier.
phase=controller-destination-preflight
for directory in /usr /usr/local /usr/local/bin; do
    [[ -d "$directory" && ! -L "$directory" ]] ||
        { echo 'controller destination has a non-directory or symlink ancestor' >&2; exit 1; }
done
for directory in /usr /usr/local; do
    read -r owner mode < <(stat -c '%u %a' "$directory")
    [[ "$owner" == 0 ]] && (( (8#$mode & 8#022) == 0 )) ||
        { echo 'controller destination ancestor is not root-controlled' >&2; exit 1; }
done
read -r owner group mode < <(stat -c '%u %g %a' /usr/local/bin)
printf 'hosted controller destination before: uid=%s gid=%s mode=%s\n' "$owner" "$group" "$mode"
if [[ "$owner" != 0 ]] || (( (8#$mode & 8#022) != 0 )); then
    chown root:root -- /usr/local/bin
    chmod 0755 -- /usr/local/bin
    echo 'Hosted-only controller destination secured'
fi
read -r owner mode < <(stat -c '%u %a' /usr/local/bin)
[[ "$owner" == 0 ]] && (( (8#$mode & 8#022) == 0 ))
printf 'hosted controller destination ready: uid=%s mode=%s\n' "$owner" "$mode"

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
verify_controller_at() {
    /usr/bin/python3 -I -B -c '
import sys
sys.path.insert(0, "/etc/hysteria")
from gcp_node.signature import main
raise SystemExit(main(sys.argv[1:]))
' awg-controller --node "$node" --target "$1" >>"$work/private.log" 2>&1
}
# Verify the exact same root-owned node inputs with a separate private
# destination before attempting installation at the system executable path.
phase=controller-private-verification
mkdir -m 700 "$work/controller-check"
verify_controller_at "$work/controller-check/hy2-awgctl"
cmp "$stage/awgctl.sh" "$work/controller-check/hy2-awgctl"
test "$(stat -c %a "$work/controller-check/hy2-awgctl")" = 755
echo 'PASS signed product controller in private root-owned destination'
ensure_controller() {
    verify_controller_at "$ctl" || return 1
    cmp "$stage/awgctl.sh" "$ctl"
}
# No raw output from the controller (its client config can contain private keys).
run_ctl() {
    timeout --kill-after=5 150 "$ctl" "$@" >>"$work/private.log" 2>&1
}
healthy() {
    systemctl is-active --quiet "$unit" || { echo 'health failed: unit inactive' >&2; return 1; }
    [[ "$(systemctl is-enabled "$unit")" == enabled ]] || { echo 'health failed: unit not enabled' >&2; return 1; }
    ip link show dev awg0 >/dev/null 2>&1 || { echo 'health failed: missing interface' >&2; return 1; }
    [[ "$(ip -4 -o addr show dev awg0 | awk '{print $4}')" == 10.66.66.1/24 ]] || { echo 'health failed: interface address' >&2; return 1; }
    [[ "$(awg show awg0 listen-port)" == "$port" ]] || { echo 'health failed: listen port' >&2; return 1; }
    pgrep -x amneziawg-go >/dev/null || { echo 'health failed: userspace process' >&2; return 1; }
    check_fence
}
snapshot() {
    # Compare bytes privately; never emit key material or hashes to Actions logs.
    sha256sum "$state/awg_meta.json" "$state/awg_peers.json" "$state/awg0.conf" \
        "$state/binaries.VERSION" /etc/systemd/system/"$unit" \
        /usr/local/bin/amneziawg-go /usr/local/bin/awg /usr/local/bin/awg-quick > "$1"
}
for line in 2 3; do
    phase="awg$line signed controller verification"
    ensure_controller
    echo "PASS AWG $line signed controller delivery"
    phase="awg$line actual installer"
    run_ctl install --line "$line" --port "$port"
    echo "PASS AWG $line installer exit status"
    phase="awg$line native service health"
    healthy
    phase="awg$line persisted version readback"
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
