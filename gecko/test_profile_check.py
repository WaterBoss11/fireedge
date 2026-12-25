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

    def test_shutdown_precedes_scan(self):
        from unittest.mock import Mock, patch
        from profile_check import wait_for_exit
        profile = Mock()
        class Fixture:
            def __truediv__(self, name):
                return profile
        profile.is_symlink.side_effect = [True, False]
        with patch('profile_check.browser_alive', side_effect=[True,False]), patch('profile_check.time.sleep') as sleep:
            wait_for_exit(Fixture(), 42)
            self.assertEqual(sleep.call_count,2)
        with patch('profile_check.browser_alive', return_value=True), patch('profile_check.time.monotonic', side_effect=[1,22]):
            with self.assertRaisesRegex(AssertionError,'shutdown unverified'):
                wait_for_exit(Fixture(), 42)
