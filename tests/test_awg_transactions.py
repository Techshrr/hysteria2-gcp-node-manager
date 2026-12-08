import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')
AWGCTL = ROOT / 'awgctl.sh'


@unittest.skipUnless(BASH, 'requires Bash')
class AwgTransactionTests(unittest.TestCase):
    def run_shell(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, AWG_TEST_ROOT=tmp)
            source = AWGCTL.read_text(encoding='utf-8')
            source = source[:source.rfind('\nmain "$@"')]
            lib = Path(tmp) / 'awgctl-lib.sh'
            lib.write_text(source, encoding='utf-8')
            script = '''
set -euo pipefail
source "$AWGCTL_LIB"
ROOT="$AWG_TEST_ROOT"
AWG_DIR="$ROOT/etc/amnezia/amneziawg"
AWG_LINK=awg0
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_PEERS_FILE="$AWG_DIR/awg_peers.json"
AWG_SERVICE="$ROOT/etc/systemd/system/amneziawg-server.service"
AWG_VERSION_FILE="$AWG_DIR/binaries.VERSION"
AWG_GO_BIN="$ROOT/usr/local/bin/amneziawg-go"
AWG_BIN="$ROOT/usr/local/bin/awg"
AWG_QUICK_BIN="$ROOT/usr/local/bin/awg-quick"
AWG_SERVICE_NAME=amneziawg-server
AWG_TRANSACTION_DIR=""
mkdir -p "$AWG_DIR" "$(dirname "$AWG_SERVICE")" "$(dirname "$AWG_BIN")"
'''+body
            env['AWGCTL_LIB'] = str(lib)
            return subprocess.run([BASH, '-c', script], env=env, text=True,
                                  capture_output=True, timeout=20,
                                  encoding='utf-8', errors='replace')

    def test_peer_host_guard_is_installed_before_up_and_removed_after_down(self):
        result = self.run_shell(r'''
require_jq() { :; }
version_line() { echo 2; }
detect_wan_iface() { echo eth0; }
meta_get() {
    case "$1" in
        port) echo 51888 ;;
        server_private_key) echo fixture ;;
    esac
}
render_server_config
installed=0
iptables() {
    [[ "$1" != -w ]] || shift
    [[ "$2" == INPUT ]] || return 0
    local op="$1"
    shift 2
    [[ "$*" == '-i awg0 -m comment --comment hy2-awg-peer-input -j DROP' ]] || return 2
    case "$op" in
        -C) [[ "$installed" == 1 ]] ;;
        -I) [[ "$installed" == 0 ]] && installed=1 ;;
        -D) [[ "$installed" == 1 ]] && installed=0 ;;
        *) return 2 ;;
    esac
}
up=$(sed -n 's/^PreUp = //p' "$AWG_CONFIG")
down=$(sed -n 's/^PostDown = //p' "$AWG_CONFIG")
eval "$down"
eval "$up"
[[ "$installed" == 1 ]]
eval "$up"
eval "$down"
[[ "$installed" == 0 ]]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_resync_that_fails_to_start_restores_the_working_config(self):
        """resync 写出起不来的配置时要回到旧配置（2026-11-03 修）。

        旧实现直接覆盖 awg0.conf 再 restart：meta 被改坏时服务起不来，旧配置
        已经没了，所有客户端掉线直到有人手修 meta。
        """
        result = self.run_shell(r"""
printf 'working-config\n' > "$AWG_CONFIG"
printf '{}\n' > "$AWG_META_FILE"
STATE_ACTIVE=active
STATE_ENABLED=enabled
systemctl() {
    case "$*" in
        'is-active amneziawg-server') printf '%s' "$STATE_ACTIVE" ;;
        'is-active --quiet amneziawg-server') [[ "$STATE_ACTIVE" == active ]] ;;
        'is-enabled amneziawg-server') printf '%s' "$STATE_ENABLED" ;;
        'restart amneziawg-server')
            if grep -q broken "$AWG_CONFIG"; then STATE_ACTIVE=failed; return 1; fi
            STATE_ACTIVE=active ;;
        *) return 0 ;;
    esac
}
require_root() { :; }
require_jq() { :; }
is_installed() { return 0; }
render_server_config() { printf 'broken-config\n' > "$AWG_CONFIG"; }
sleep() { :; }
( cmd_resync ) && echo RESYNC_OK || echo RESYNC_FAILED
cat "$AWG_CONFIG"
echo "STATE=$STATE_ACTIVE"
""")
        self.assertIn('RESYNC_FAILED', result.stdout, result.stderr)
        self.assertIn('working-config', result.stdout, '起不来的新配置留在了磁盘上')
        self.assertNotIn('broken-config', result.stdout)

    def test_restore_recovers_all_files_and_enabled_active_state(self):
        result = self.run_shell(r'''
for path in "$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE" \
             "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
    printf 'original:%s\n' "$(basename "$path")" > "$path"
done
chmod 750 "$AWG_DIR"
STATE_ACTIVE=active
STATE_ENABLED=enabled
systemctl() {
    case "$*" in
        'is-active amneziawg-server') printf '%s' "$STATE_ACTIVE" ;;
        'is-enabled amneziawg-server') printf '%s' "$STATE_ENABLED" ;;
        'enable amneziawg-server') STATE_ENABLED=enabled ;;
        'disable amneziawg-server') STATE_ENABLED=disabled ;;
        'start amneziawg-server'|'restart amneziawg-server') STATE_ACTIVE=active ;;
        'stop amneziawg-server') STATE_ACTIVE=inactive ;;
        *) return 0 ;;
    esac
}
awg_transaction_snapshot
for path in "$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE" \
             "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
    printf 'partial\n' > "$path"
done
chmod 700 "$AWG_DIR"
STATE_ACTIVE=inactive
STATE_ENABLED=disabled
awg_transaction_restore
[[ "$STATE_ACTIVE" == active && "$STATE_ENABLED" == enabled ]]
# 快照前是 750、事务中被改成 700：回滚必须恢复快照时的 750。
[[ "$(stat -c %a "$AWG_DIR")" == 750 ]]
for path in "$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE" \
             "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
    [[ "$(cat "$path")" == "original:$(basename "$path")" ]]
done
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fresh_install_rollback_removes_new_enablement_and_active_state(self):
        result = self.run_shell(r'''
STATE_ACTIVE=inactive
STATE_ENABLED=not-found
systemctl() {
    case "$*" in
        'is-active amneziawg-server') printf '%s' "$STATE_ACTIVE" ;;
        'is-enabled amneziawg-server') printf '%s' "$STATE_ENABLED" ;;
        'enable amneziawg-server') STATE_ENABLED=enabled ;;
        'disable amneziawg-server') STATE_ENABLED=disabled ;;
        'start amneziawg-server'|'restart amneziawg-server') STATE_ACTIVE=active ;;
        'stop amneziawg-server') STATE_ACTIVE=inactive ;;
        'daemon-reload') : ;;
        *) return 0 ;;
    esac
}
awg_transaction_snapshot
printf 'new unit\n' > "$AWG_SERVICE"
systemctl daemon-reload
systemctl enable "$AWG_SERVICE_NAME"
systemctl start "$AWG_SERVICE_NAME"
awg_transaction_restore
[[ "$STATE_ACTIVE" == inactive && "$STATE_ENABLED" == disabled ]]
[[ ! -e "$AWG_SERVICE" ]]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fresh_rollback_removes_version_before_new_directory(self):
        result = self.run_shell(r'''
rmdir "$AWG_DIR"
systemctl() {
    case "$*" in
        'is-active amneziawg-server') echo inactive; return 3 ;;
        'is-enabled amneziawg-server') echo not-found; return 1 ;;
        *) return 0 ;;
    esac
}
awg_transaction_snapshot
mkdir -p "$AWG_DIR"
for path in "$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE" \
            "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
    printf fixture > "$path"
done
awg_transaction_restore
[[ ! -e "$AWG_DIR" && -z "$AWG_TRANSACTION_DIR" ]]
for path in "$AWG_SERVICE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
    [[ ! -e "$path" ]]
done
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fresh_rollback_retains_unknown_files_and_reports_incomplete(self):
        result = self.run_shell(r'''
rmdir "$AWG_DIR"
systemctl() {
    case "$*" in
        'is-active amneziawg-server') echo inactive; return 3 ;;
        'is-enabled amneziawg-server') echo not-found; return 1 ;;
        *) return 0 ;;
    esac
}
awg_transaction_snapshot
mkdir -p "$AWG_DIR"
printf fixture > "$AWG_VERSION_FILE"
printf keep > "$AWG_DIR/untracked"
if awg_transaction_restore; then exit 1; fi
[[ ! -e "$AWG_VERSION_FILE" && "$(cat "$AWG_DIR/untracked")" == keep ]]
[[ -d "$AWG_TRANSACTION_DIR" ]]
awg_transaction_finish
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_snapshot_copy_failure_cleans_private_snapshot_directory(self):
        result = self.run_shell(r'''
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$ROOT/meta.json"
AWG_CONFIG="$ROOT/config.json"
AWG_PEERS_FILE="$ROOT/peers.json"
AWG_SERVICE="$ROOT/unit.service"
AWG_VERSION_FILE="$ROOT/version"
AWG_GO_BIN="$ROOT/go"
AWG_BIN="$ROOT/awg"
AWG_QUICK_BIN="$ROOT/quick"
printf x > "$AWG_META_FILE"
printf x > "$AWG_CONFIG"
cp() {
    case "$*" in
        *"$AWG_CONFIG"*) return 1 ;;
        *) command cp "$@" ;;
    esac
}
if awg_transaction_snapshot; then exit 1; fi
[[ -z "$AWG_TRANSACTION_DIR" ]]
[[ ! -e "$ROOT"/hy2-awg-transaction.* ]]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_lock_is_required_when_flock_is_missing(self):
        result = self.run_shell(r'''
command() {
    if [[ "$1" == -v && "$2" == flock ]]; then return 1; fi
    builtin command "$@"
}
if acquire_lock; then exit 1; fi
''')
        self.assertNotEqual(result.returncode, 0)

    def test_live_peer_apply_failures_are_reported(self):
        result = self.run_shell(r'''
service_active() { return 0; }
# 热移除失败时 peer_apply_live_del 会按新配置重启接口（2026-11-03）；这里记录而不真重启。
systemctl() { echo "systemctl $*" >> "$ROOT/systemctl.log"; return 0; }
cat > "$AWG_BIN" <<'STUB'
#!/bin/sh
exit 1
STUB
chmod +x "$AWG_BIN"
if ! peer_apply_live_add pub psk 10.66.66.2; then exit 1; fi
if ! peer_apply_live_del pub; then exit 1; fi
# 热添加与热移除失败时都要重启接口（2026-11-04：peer-add 也补上）。
[ "$(grep -cx 'systemctl restart amneziawg-server' "$ROOT/systemctl.log")" = 2 ]
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_transaction_exit_trap_restores_files_after_failure(self):
        result = self.run_shell(r'''
STATE_ACTIVE=active
STATE_ENABLED=enabled
systemctl() {
    case "$*" in
        'is-active amneziawg-server') printf '%s' "$STATE_ACTIVE" ;;
        'is-enabled amneziawg-server') printf '%s' "$STATE_ENABLED" ;;
        'enable amneziawg-server') STATE_ENABLED=enabled ;;
        'disable amneziawg-server') STATE_ENABLED=disabled ;;
        'start amneziawg-server'|'restart amneziawg-server') STATE_ACTIVE=active ;;
        'stop amneziawg-server') STATE_ACTIVE=inactive ;;
        *) return 0 ;;
    esac
}
printf old > "$AWG_CONFIG"
awg_transaction_snapshot
cat > "$ROOT/verify-after-exit.sh" <<'VERIFY'
[[ "$(cat "$AWG_CONFIG")" == old ]]
[[ "$STATE_ACTIVE" == active && "$STATE_ENABLED" == enabled ]]
[[ -z "$AWG_TRANSACTION_DIR" ]]
VERIFY
trap 'awg_transaction_on_exit; bash "$ROOT/verify-after-exit.sh"' EXIT
printf partial > "$AWG_CONFIG"
STATE_ACTIVE=inactive
STATE_ENABLED=disabled
exit 1
''')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
