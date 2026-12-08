#!/usr/bin/env bash
# Dedicated GitHub-hosted VM only. No external clients or forwarded traffic.
# Separate local-only namespace fixture validates native tunnel traffic.
set -Eeuo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$EUID" == 0 ]] ||
    { echo "Requires a disposable hosted root runner" >&2; exit 2; }
[[ $# == 2 && -d /run/systemd/system ]] || exit 2
case "$(uname -m)" in
    x86_64) native_arch=amd64 ;;
    aarch64) native_arch=arm64 ;;
    *) echo "Unsupported native AWG CI runner architecture" >&2; exit 2 ;;
esac
[[ "$native_arch" == "${HY2_CI_EXPECTED_ARCH:-amd64}" ]] || {
    echo "Native AWG runner architecture mismatch" >&2; exit 2;
}
echo "RUN native AWG architecture=$native_arch"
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
# Verify the controller-rendered server and client configurations using the
# native binaries just installed on this disposable VM. This is a separate
# local link, not a public listener or a forwarding/Internet test. The real
# systemd service stays behind its original fence for the entire exercise.
exercise_local_transfer() (
    set -Eeuo pipefail
    local suffix ns_s ns_c ns_t if_s if_c link_s link_c lab out_s out_t
    local made_s=0 made_c=0 made_t=0 p pid server_pid
    suffix="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
    ns_s="hy2awgs-$suffix"; ns_c="hy2awgc-$suffix"; ns_t="hy2awgt-$suffix"
    out_s="os$suffix"; out_t="ot$suffix"
    if_s="as$suffix"; if_c="ac$suffix"
    link_s="vs$suffix"; link_c="vc$suffix"
    lab="$(mktemp -d "$work/transfer.XXXXXXXX")"
    transfer_cleanup() {
        local rc=$?
        trap - EXIT
        set +e
        # Only namespaces created by this invocation may be removed.
        for n in "$ns_s" "$ns_c" "$ns_t"; do
            if [[ "$n" == "$ns_s" && "$made_s" != 1 ]] ||
               [[ "$n" == "$ns_c" && "$made_c" != 1 ]] ||
               [[ "$n" == "$ns_t" && "$made_t" != 1 ]]; then continue; fi
            for p in $(ip netns pids "$n"); do kill -TERM "$p" 2>/dev/null; done
        done
        sleep 0.2
        for n in "$ns_s" "$ns_c" "$ns_t"; do
            if [[ "$n" == "$ns_s" && "$made_s" != 1 ]] ||
               [[ "$n" == "$ns_c" && "$made_c" != 1 ]] ||
               [[ "$n" == "$ns_t" && "$made_t" != 1 ]]; then continue; fi
            for p in $(ip netns pids "$n"); do kill -KILL "$p" 2>/dev/null; done
            ip netns delete "$n" || rc=1
        done
        wait 2>/dev/null || true
        rm -rf -- "$lab"
        exit "$rc"
    }
    trap transfer_cleanup EXIT
    # No default gateway, physical interface, host-side veth or host route.
    # Fresh namespaces contain only loopback and the isolated veth pair.
    ip netns add "$ns_s"
    made_s=1
    ip netns add "$ns_c"
    made_c=1
    ip -n "$ns_s" link add "$link_s" type veth peer name "$link_c" netns "$ns_c"
    for n in "$ns_s" "$ns_c"; do
        ip -n "$n" link set lo up
        ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=0
        [[ -z "$(ip -n "$n" -4 route show default)" ]]
        [[ -z "$(ip -n "$n" -6 route show default)" ]]
    done
    ip -n "$ns_s" address add 192.0.2.1/30 dev "$link_s"
    ip -n "$ns_c" address add 192.0.2.2/30 dev "$link_c"
    ip -n "$ns_s" link set "$link_s" up
    ip -n "$ns_c" link set "$link_c" up
    # Strip only wg-quick address/DNS/route/hook directives. No private
    # material is copied to Actions output or passed as a command argument.
    # The exact server configuration and newly rendered client are used;
    # only the fixture's endpoint differs from the persisted one.
    [[ "$(jq -er '.peers[0].address' "$state/awg_peers.json")" == 10.66.66.2 ]]
    timeout 30 "$ctl" client-conf ci_fixture --endpoint "192.0.2.1:$port" \
        > "$lab/client.conf" 2>>"$work/private.log"
    /usr/local/bin/awg-quick strip "$state/awg0.conf" > "$lab/server.uapi" 2>>"$work/private.log"
    /usr/local/bin/awg-quick strip "$lab/client.conf" > "$lab/client.uapi" 2>>"$work/private.log"
    [[ -s "$lab/server.uapi" && -s "$lab/client.uapi" ]]
    # Foreground native processes have bounded readiness, and are terminated
    # by namespace-scoped cleanup. Unique interface names also isolate UAPI.
    ip netns exec "$ns_s" /usr/local/bin/amneziawg-go --foreground "$if_s" >>"$work/private.log" 2>&1 &
    ip netns exec "$ns_c" /usr/local/bin/amneziawg-go --foreground "$if_c" >>"$work/private.log" 2>&1 &
    for ((i=0; i<100; i++)); do
        if ip -n "$ns_s" link show dev "$if_s" >/dev/null 2>&1 &&
           ip -n "$ns_c" link show dev "$if_c" >/dev/null 2>&1 &&
           ip netns exec "$ns_s" /usr/local/bin/awg show "$if_s" listen-port >/dev/null 2>&1 &&
           ip netns exec "$ns_c" /usr/local/bin/awg show "$if_c" listen-port >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    [[ "$i" -lt 100 ]] || { echo 'local transfer: userspace interface readiness failed' >&2; exit 1; }
    timeout 15 ip netns exec "$ns_s" /usr/local/bin/awg setconf "$if_s" "$lab/server.uapi" >>"$work/private.log" 2>&1
    timeout 15 ip netns exec "$ns_c" /usr/local/bin/awg setconf "$if_c" "$lab/client.uapi" >>"$work/private.log" 2>&1
    ip -n "$ns_s" addr add 10.66.66.1/32 dev "$if_s"
    ip -n "$ns_c" addr add 10.66.66.2/32 dev "$if_c"
    ip -n "$ns_s" link set "$if_s" mtu 1280 up
    ip -n "$ns_c" link set "$if_c" mtu 1280 up
    ip -n "$ns_s" route add 10.66.66.2/32 dev "$if_s"
    ip -n "$ns_c" route add 10.66.66.1/32 dev "$if_c"
    for n in "$ns_s" "$ns_c"; do
        [[ -z "$(ip -n "$n" -4 route show default)" ]]
        [[ -z "$(ip -n "$n" -6 route show default)" ]]
        [[ "$(ip -n "$n" -o link show | wc -l)" == 3 ]]
    done
    [[ "$(ip -n "$ns_s" -4 route get 10.66.66.2)" == *"dev $if_s "* ]]
    [[ "$(ip -n "$ns_c" -4 route get 10.66.66.1)" == *"dev $if_c "* ]]
    cat >"$lab/exchange.py" <<'PY'
import hashlib
from pathlib import Path
import secrets
import socket
import sys

def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise RuntimeError('short transfer')
        data.extend(block)
    return bytes(data)

if sys.argv[1] == 'server':
    with socket.socket() as listener:
        listener.settimeout(25)
        listener.bind(('10.66.66.1', 29701))
        listener.listen(1)
        Path(sys.argv[2]).touch()
        connection, address = listener.accept()
        with connection:
            connection.settimeout(15)
            if address[0] != '10.66.66.2':
                raise RuntimeError('wrong tunnel source')
            request = exact(connection, 32768)
            response = secrets.token_bytes(32768)
            connection.sendall(hashlib.sha256(request).digest() + response)
            if exact(connection, 32) != hashlib.sha256(response).digest():
                raise RuntimeError('reverse payload mismatch')
else:
    with socket.create_connection(('10.66.66.1', 29701), timeout=20,
                                  source_address=('10.66.66.2', 0)) as connection:
        connection.settimeout(15)
        request = secrets.token_bytes(32768)
        connection.sendall(request)
        if exact(connection, 32) != hashlib.sha256(request).digest():
            raise RuntimeError('forward payload mismatch')
        response = exact(connection, 32768)
        connection.sendall(hashlib.sha256(response).digest())
PY
    timeout 45 ip netns exec "$ns_s" /usr/bin/python3 "$lab/exchange.py" server "$lab/ready" >>"$work/private.log" 2>&1 &
    server_pid=$!
    for ((i=0; i<100; i++)); do
        [[ -f "$lab/ready" ]] && break
        kill -0 "$server_pid" 2>/dev/null || exit 1
        sleep 0.1
    done
    [[ -f "$lab/ready" ]]
    timeout 45 ip netns exec "$ns_c" /usr/bin/python3 "$lab/exchange.py" client >>"$work/private.log" 2>&1
    wait "$server_pid"
    for side in s c; do
        if [[ "$side" == s ]]; then n="$ns_s"; dev="$if_s"; else n="$ns_c"; dev="$if_c"; fi
        # Never emit peer keys; require real recent handshakes and byte counters
        # on both native endpoints, in addition to the random TCP exchange.
        ip netns exec "$n" /usr/local/bin/awg show "$dev" latest-handshakes |
            awk 'NF==2 && $2>0 {good++} END {exit !(NR==1 && good==1)}'
        ip netns exec "$n" /usr/local/bin/awg show "$dev" transfer |
            awk 'NF==3 && $2>=32768 && $3>=32768 {good++} END {exit !(NR==1 && good==1)}'
    done
    echo "PASS AWG $line isolated native handshake and verified bidirectional 32 KiB TCP payloads"

    # Local-only destination fixture. No default routes or external interfaces.
    phase="awg$line isolated local NAT and protected-destination checks"
    ip netns add "$ns_t"
    made_t=1
    ip -n "$ns_s" link add "$out_s" type veth peer name "$out_t" netns "$ns_t"
    ip -n "$ns_s" addr add 198.51.100.1/30 dev "$out_s"
    ip -n "$ns_t" addr add 198.51.100.2/30 dev "$out_t"
    ip -n "$ns_s" link set "$out_s" up
    ip -n "$ns_t" link set "$out_t" up
    ip -n "$ns_t" link set lo up
    ip netns exec "$ns_t" sysctl -qw net.ipv4.ip_forward=0
    local allowed=198.51.100.2 target hook_pre hook_up hook_down
    local -a protected=(10.200.0.2 172.16.0.2 192.168.0.2 169.254.169.254 100.64.0.2)
    for target in "$allowed" "${protected[@]}"; do
        if [[ "$target" != "$allowed" ]]; then
            ip -n "$ns_t" addr add "$target/32" dev lo
            ip -n "$ns_s" route add "$target/32" via "$allowed" dev "$out_s"
        fi
        ip -n "$ns_c" route add "$target/32" dev "$if_c"
    done
    for n in "$ns_s" "$ns_c" "$ns_t"; do
        [[ -z "$(ip -n "$n" -4 route show default)" ]]
        [[ -z "$(ip -n "$n" -6 route show default)" ]]
    done
    [[ "$(ip -n "$ns_s" -o link show | wc -l)" == 4 ]]
    [[ "$(ip -n "$ns_c" -o link show | wc -l)" == 3 ]]
    [[ "$(ip -n "$ns_t" -o link show | wc -l)" == 2 ]]
    if ip -n "$ns_t" -4 route get 10.66.66.2 >/dev/null 2>&1; then exit 1; fi
    # Use the actual trusted product-generated hooks, only in server netns.
    [[ "$(grep -c '^PostUp = ' "$state/awg0.conf")" == 1 ]]
    [[ "$(grep -c '^PreUp = ' "$state/awg0.conf")" == 1 ]]
    [[ "$(grep -c '^PostDown = ' "$state/awg0.conf")" == 2 ]]
    hook_pre="$(sed -n 's/^PreUp = //p' "$state/awg0.conf" | sed "s/\bawg0\b/$if_s/g")"
    hook_up="$(sed -n 's/^PostUp = //p' "$state/awg0.conf" | sed "s/\bawg0\b/$if_s/g")"
    hook_down="$(sed -n 's/^PostDown = //p' "$state/awg0.conf" | sed "s/\bawg0\b/$if_s/g")"
    [[ -n "$hook_up" && -n "$hook_down" ]]
    ip netns exec "$ns_s" iptables -P FORWARD DROP
    ip netns exec "$ns_s" iptables -S FORWARD > "$lab/forward.before"
    ip netns exec "$ns_s" iptables -S INPUT > "$lab/input.before"
    timeout 15 ip netns exec "$ns_s" /bin/bash -ec "$hook_pre"
    ip netns exec "$ns_s" iptables -C INPUT -i "$if_s" -m comment --comment hy2-awg-peer-input -j DROP
    ip netns exec "$ns_s" iptables -t nat -S POSTROUTING > "$lab/nat.before"
    timeout 15 ip netns exec "$ns_s" /bin/bash -ec "$hook_up" >>"$work/private.log" 2>&1
    [[ "$(ip netns exec "$ns_s" sysctl -n net.ipv4.ip_forward)" == 1 ]]
    [[ "$(ip netns exec "$ns_c" sysctl -n net.ipv4.ip_forward)" == 0 ]]
    [[ "$(ip netns exec "$ns_t" sysctl -n net.ipv4.ip_forward)" == 0 ]]
    check_fence
    cat >"$lab/forward.py" <<'PY'
import hashlib
from pathlib import Path
import secrets
import socket
import sys

port = 29702

def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError('short local fixture transfer')
        data.extend(chunk)
    return bytes(data)

mode = sys.argv[1]
if mode == 'serve':
    with socket.socket() as listener:
        listener.settimeout(45)
        listener.bind(('0.0.0.0', port))
        listener.listen(8)
        Path(sys.argv[2]).touch()
        for _ in range(7):
            conn, remote = listener.accept()
            with conn:
                conn.settimeout(10)
                if remote[0] != '198.51.100.1':
                    raise RuntimeError('unexpected non-NAT source')
                request = exact(conn, 4096)
                conn.sendall(hashlib.sha256(request).digest())
        listener.settimeout(1)
        try:
            unexpected, _ = listener.accept()
        except socket.timeout:
            pass
        else:
            unexpected.close()
            raise RuntimeError('protected destination unexpectedly reached')
elif mode == 'allow':
    data = secrets.token_bytes(4096)
    with socket.create_connection((sys.argv[2], port), timeout=8,
                                  source_address=(sys.argv[3], 0)) as conn:
        conn.settimeout(8)
        conn.sendall(data)
        if exact(conn, 32) != hashlib.sha256(data).digest():
            raise RuntimeError('local forwarded payload mismatch')
else:
    try:
        conn = socket.create_connection((sys.argv[2], port), timeout=1.5,
                                        source_address=('10.66.66.2', 0))
    except socket.timeout:
        pass
    else:
        conn.close()
        raise RuntimeError('protected destination reachable')
PY
    timeout 60 ip netns exec "$ns_t" /usr/bin/python3 "$lab/forward.py" serve "$lab/forward.ready" >>"$work/private.log" 2>&1 &
    server_pid=$!
    for ((i=0; i<100; i++)); do
        [[ -f "$lab/forward.ready" ]] && break
        kill -0 "$server_pid" 2>/dev/null || exit 1
        sleep 0.1
    done
    [[ -f "$lab/forward.ready" ]]
    # All simulated protected targets have a functioning direct listener.
    for target in "$allowed" "${protected[@]}"; do
        timeout 12 ip netns exec "$ns_s" /usr/bin/python3 "$lab/forward.py" allow "$target" 198.51.100.1 >>"$work/private.log" 2>&1
    done
    for target in "${protected[@]}"; do
        [[ "$(ip -n "$ns_c" -4 route get "$target")" == *"dev $if_c "* ]]
        timeout 5 ip netns exec "$ns_c" /usr/bin/python3 "$lab/forward.py" deny "$target" >>"$work/private.log" 2>&1
    done
    [[ "$(ip -n "$ns_c" -4 route get "$allowed")" == *"dev $if_c "* ]]
    timeout 12 ip netns exec "$ns_c" /usr/bin/python3 "$lab/forward.py" allow "$allowed" 10.66.66.2 >>"$work/private.log" 2>&1
    wait "$server_pid"
    ip netns exec "$ns_s" iptables -nvxL FORWARD > "$lab/forward.counters"
    ip netns exec "$ns_s" iptables -t nat -nvxL POSTROUTING > "$lab/nat.counters"
    for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
        awk -v iface="$if_s" -v network="$cidr" '$3=="DROP" && $6==iface && $9==network && $1>0 {found++} END {exit !(found==1)}' "$lab/forward.counters"
    done
    awk -v iface="$if_s" '$3=="ACCEPT" && $6==iface && $1>0 {found++} END {exit !(found==1)}' "$lab/forward.counters"
    awk -v iface="$if_s" '$3=="ACCEPT" && $7==iface && $1>0 {found++} END {exit !(found==1)}' "$lab/forward.counters"
    awk '$3=="MASQUERADE" && $8=="10.66.66.0/24" && $1>0 {found++} END {exit !(found==1)}' "$lab/nat.counters"
    timeout 15 ip netns exec "$ns_s" /bin/bash -ec "$hook_down" >>"$work/private.log" 2>&1
    ip netns exec "$ns_s" iptables -S INPUT > "$lab/input.after"
    cmp "$lab/input.before" "$lab/input.after"
    ip netns exec "$ns_s" iptables -S FORWARD > "$lab/forward.after"
    ip netns exec "$ns_s" iptables -t nat -S POSTROUTING > "$lab/nat.after"
    cmp "$lab/forward.before" "$lab/forward.after"
    cmp "$lab/nat.before" "$lab/nat.after"
    ip netns exec "$ns_s" sysctl -qw net.ipv4.ip_forward=0
    check_fence
    echo "PASS AWG $line isolated NAT, return path, five protected CIDR denials and generated rule cleanup"
)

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
    archive="$node/awg-release/amneziawg-linux-$native_arch-awg$line.tar.gz"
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
    phase="awg$line isolated native bidirectional transfer"
    exercise_local_transfer
    check_fence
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
    echo "PASS AWG $line native signed install, peer lifecycle, same-line update, tamper rollback, stop/start and uninstall ($native_arch)"
done
phase=cleanup
rm -rf -- "$node"
