"""[NEW DRAFT] Run after verify_wallet checks the packaged omni.ja against staging."""
import json
from pathlib import Path
import sys

from bundle_wallet import MANIFEST, require, verify

REVIEW_ONLY = {'LICENSE', 'guardedPayment.js', 'adapters/ChainAdapter.js',
               'adapters/hardware.js', 'security/approvalGuard.js', 'security/uriGuard.js'}


def compare(native, review):
    common = set(review) - REVIEW_ONLY - {'manifest.json', 'payment-ui.js', 'payment-original.mjs'}
    require(REVIEW_ONLY <= review.keys() and len(common) == 17, 'Review inventory changed')
    require(set(native) == common | {'manifest.json', 'payment-ui.js', 'payment.mjs'},
            'Native inventory mismatch')
    for name in sorted(common):
        require(native[name] == review[name], 'Asset mismatch: ' + name)
    require(native['payment.mjs'] == review['payment-original.mjs'], 'Payment source mismatch')
    imp = b"from './payment.mjs'"
    source = native['payment-ui.js']
    require(source.count(imp) == 1 and source.replace(imp, b"from './guardedPayment.js'") ==
            review['payment-ui.js'], 'Unexpected UI differences')
    require(json.loads(native['manifest.json']) == MANIFEST and
            json.loads(review['manifest.json']) == dict(MANIFEST, version='0.3.0',
                name='FireEdge Wallet · Unsigned review'), 'Unexpected manifest differences')


if __name__ == '__main__':
    folder = Path(sys.argv[1]) / 'browser/extensions/fireedge-wallet-labs/extension'
    raw, review, digest = verify()
    compare({p.name: p.read_bytes() for p in folder.iterdir()}, review)
    print('[NEW DRAFT] PASS 17 identical assets + renamed payment source, expected import, '
          'manifest and six review-only files. Review XPI', len(raw), digest)
