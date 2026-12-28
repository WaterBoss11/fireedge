"""[NEW DRAFT] Cross-platform local gates, no signing, browsers or wallet services."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NPM = 'npm.cmd' if os.name == 'nt' else 'npm'


def run(*args):
    subprocess.run(list(args), cwd=ROOT, check=True)


if __name__ == '__main__':
    for directory in ('.', 'labs/wallet'):
        run(NPM, 'ci', '--prefix', directory, '--ignore-scripts', '--no-fund', '--no-audit')
    run(NPM, 'run', 'check')
    run('node', 'labs/wallet/test.mjs', 'dist/wallet')
    # The gecko tests read dist/FireEdge-Wallet-Review.xpi, which is not tracked in git, so build it first (a fresh checkout has none).
    run(sys.executable, '-B', 'scripts/test_bundle_wallet.py')
    run(sys.executable, '-B', 'scripts/bundle_wallet.py')
    run('node', 'gecko/test-payment.mjs')
    run('node', 'gecko/test-ledger.mjs')
    run('node', '--test', 'tests/newtab.test.cjs')
    run('node', '--test', 'tests/tab-freezer.test.cjs')
    run(sys.executable, '-B', 'scripts/test_bundle_tab_freezer.py')
    run(sys.executable, '-B', 'scripts/bundle_tab_freezer.py')
    run(sys.executable, '-B', 'scripts/bundle_tab_freezer.py', '--verify')
    run(sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'gecko', '-v')
