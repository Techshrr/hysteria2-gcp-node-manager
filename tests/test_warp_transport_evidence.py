"""Both installers must require a positive Cloudflare trace through SOCKS."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')


@unittest.skipUnless(BASH, 'requires Bash')
class WarpTransportEvidenceTests(unittest.TestCase):
    def test_trace_positive_and_negative_cases(self):
        for source in ('install.sh', 'portal.py'):
            raw = (ROOT / source).read_text(encoding='utf-8')
            fn = re.search(r'(?m)^(?P<indent>[ \t]*)warp_confirm_transport\(\) \{\n.*?^(?P=indent)\}', raw, re.S)
            self.assertIsNotNone(fn, source)
            for response, status, expected in [('warp=on', 0, True), ('warp=plus', 0, True),
                                               ('warp=off', 0, False), ('ip=fixture', 0, False),
                                               ('warp=on\nwarp=off', 0, False), ('warp=on', 22, False),
                                               ('warp=on\nwarp=on', 0, False), ('warp=on=extra', 0, False)]:
                with self.subTest(source=source, response=response, status=status):
                    script = fn.group(0) + '\n' + r'''
set -euo pipefail
curl() {
    [[ "$1" == -q && "$2" == --proxy && "$3" == socks5h://127.0.0.1:19898 &&
       "$4" == --noproxy && "$5" == '' && "$6" == --proto && "$7" == '=https' ]] || return 99
    printf '%s\n' "$RESPONSE"
    return "$STATUS"
}
RESPONSE="$1"; STATUS="$2"
warp_confirm_transport 127.0.0.1:19898
'''
                    run = subprocess.run([BASH, '-c', script, 'fixture', response, str(status)],
                                         capture_output=True, text=True, timeout=5)
                    self.assertEqual(run.returncode == 0, expected, run.stderr)
                    self.assertEqual(run.stdout, '')


if __name__ == '__main__':
    unittest.main()
