import unittest
import secrets
from secure_rpc import seal, open_box, demo

class SecurityTests(unittest.TestCase):
    def test_encrypt_random_iv_and_context(self):
        key = secrets.token_bytes(32)
        a,b=seal(key, {'value':500}, 'request'),seal(key, {'value':500}, 'request')
        self.assertNotEqual(a,b)
        self.assertEqual(open_box(key,a,'request'),{'value':500})
        with self.assertRaises(ValueError):
            open_box(key,a,'response')

    def test_three_process_handshake_and_attacks(self):
        self.assertTrue(all(demo().values()))

if __name__=='__main__':
    unittest.main(verbosity=2)
