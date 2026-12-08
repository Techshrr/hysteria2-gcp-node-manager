"""Exercise the real Linux TX cursor inside a disposable loopback-only network namespace."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gcp_node.compute_api import NetworkTierStatus
from gcp_node.discovery import ComputeIdentity
from gcp_node.runtime import (build_config, initialize_state, migrate_interface_names,
                              policy_transaction, poll_once, save_config, startup_check)
from gcp_node.sampling import DefaultInterfacesChanged
from gcp_node.state_store import StateStore


def main():
    if sys.argv[1:] != ['--isolated-netns'] or set(os.listdir('/sys/class/net')) != {'lo'}:
        raise SystemExit('requires a new, empty network namespace')
    executable = shutil.which('ip')
    if not executable:
        raise SystemExit('iproute2 required')

    def ip(*args):
        subprocess.run([executable, *args], check=True, timeout=10)

    def link_up(name):
        ip('link', 'set', name, 'up')
        ip('route', 'replace', 'default', 'dev', name)

    def transmit(name):
        # Non-IP Ethernet frames remain on the dummy device in this namespace.
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind((name, 0))
            for _ in range(5):
                sock.send(bytes.fromhex('02000000000202000000000188b5') + bytes(64))

    identity = ComputeIdentity('test-project', '123', '456', 'us-west1-b',
                               'us-west1', 'e2-micro', 'test-node')
    tier = NetworkTierStatus(int(time.time()), 'test-project', 'us-west1-b', 'test-node',
                             '456', ('STANDARD',), 'operator_confirmed')
    old, new = 'renameold', 'renamenew'
    ip('link', 'add', old, 'type', 'dummy')
    link_up(old)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        path, directory = root / 'config', root / 'state'
        config = build_config(identity, tier, [old], enabled=True)
        save_config(path, config)
        first = initialize_state(config, directory)
        trips = []

        def poll():
            with policy_transaction(path):
                return poll_once(path, directory, trips.append, identity_reader=lambda: identity)

        transmit(old)
        prior = poll()
        assert prior.ledger.raw_tx > 0 and trips == [False]
        ip('link', 'set', old, 'down')
        ip('link', 'set', old, 'name', new)
        link_up(new)
        transmit(new)
        try:
            poll()
        except DefaultInterfacesChanged:
            pass
        else:
            raise AssertionError('collector accepted unconfirmed rename')
        assert trips[-1] and StateStore(directory).load() == prior
        try:
            startup_check(path, directory)
        except DefaultInterfacesChanged:
            pass
        else:
            raise AssertionError('startup accepted unconfirmed rename')
        with policy_transaction(path):
            migrate_interface_names(path, directory, [old], [new], identity)
        assert StateStore(directory).load().ledger == prior.ledger and trips[-1]
        final = poll()
        assert final.sample.identity == ((new, first.sample.interfaces[0][1]),)
        assert final.ledger.raw_tx == final.sample.interfaces[0][2] - first.sample.interfaces[0][2]
        assert final.ledger.raw_tx > prior.ledger.raw_tx and not trips[-1]
        assert startup_check(path, directory)['prospective_used_bytes'] >= final.ledger.raw_tx
        print('Real interface rename passed: same ifindex, startup hold, retained cursor and measured TX delta.')


if __name__ == '__main__':
    main()
