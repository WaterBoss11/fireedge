from io import BytesIO
from unittest import TestCase
from profile_check import contains_marker


class LiteralScanTests(TestCase):
    def test_boundaries_and_encodings(self):
        for encoding in ('utf-8','utf-16-le','utf-16-be'):
            needle = 'synthetic-example-only'.encode(encoding)
            for prefix in (b'', b'abcdefgh', b'0123456789abcd'):
                self.assertTrue(contains_marker(BytesIO(prefix + needle + b'!'), [needle], 7))
                self.assertFalse(contains_marker(BytesIO(prefix + needle[:-1]), [needle], 7))
