"""Check the staged wallet against the native archive without launching the app."""
from pathlib import Path
import json
import sys
import tarfile


def check_archive(jar, files):
    suffix = 'builtin-addons/fireedge-wallet-labs/'
    manifests = [n for n in jar.entries if n.endswith(suffix + 'manifest.json')]
    if len(manifests) != 1:
        raise ValueError('Expected one wallet manifest')
    prefix = manifests[0][:-len('manifest.json')]
    inventory = {n[len(prefix):] for n in jar.entries if n.startswith(prefix)}
    if inventory != set(files):
        raise ValueError('Wallet package inventory mismatch')
    for name, data in files.items():
        if jar[prefix + name].read() != data:
            raise ValueError('Wallet asset mismatch: ' + name)
    wallet_id = json.loads(files['manifest.json'])['browser_specific_settings']['gecko']['id']
    indexes = [n for n in jar.entries if n.endswith('/built_in_addons.json')]
    if len(indexes) != 1:
        raise ValueError('Expected one built-in registration index')
    registrations = json.loads(jar[indexes[0]].read())['builtins']
    matching = [item for item in registrations if item['addon_id'] == wallet_id]
    if len(matching) != 1 or matching[0]['addon_version'] != json.loads(files['manifest.json'])['version']:
        raise ValueError('Wallet missing from built-in registration')
    if matching[0]['res_url'].rstrip('/') != 'resource://builtin-addons/fireedge-wallet-labs':
        raise ValueError('Unexpected wallet registration URL')


def main(root):
    from mozpack.mozjar import JarReader
    dist = root / 'obj-foxedge-gecko/dist'
    directory = root / 'browser/extensions/fireedge-wallet-labs/extension'
    files = {p.name:p.read_bytes() for p in directory.iterdir()}
    if sys.platform == 'linux':
        # Read only the browser resource archive. Never unpack the executable.
        packages = list(dist.glob('foxedgegeckolabs-*.tar.xz'))
        if len(packages) != 1:
            raise ValueError('Expected one FoxEdge Linux archive')
        with tarfile.open(packages[0],mode='r|xz') as package:
            count = 0
            for member in package:
                if member.name.endswith('/browser/omni.ja') and member.isfile():
                    check_archive(JarReader(data=package.extractfile(member).read()),files)
                    count += 1
            if count != 1:
                raise ValueError('Missing or duplicate browser archive')
        print('PASS Native Linux tarball contains the reviewed wallet files and registration')
    else:
        archives = list(dist.glob('**/*.app/Contents/Resources/browser/omni.ja'))
        if not archives:
            raise ValueError('Missing staged macOS browser archive')
        for path in archives:
            check_archive(JarReader(file=str(path)),files)
        print('PASS Staged Mac app contains the reviewed wallet. DMG not mounted.')


if __name__ == '__main__':
    main(Path.cwd())
