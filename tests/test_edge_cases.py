import unittest
from app import analyze

class TestTLSEdgeCases(unittest.TestCase):
    def test_blocks_private_host_and_bad_port(self):
        self.assertIn('error', analyze({'host':'127.0.0.1','port':'443'}))
        self.assertIn('error', analyze({'host':'example.com','port':'not-a-number'}))

if __name__ == '__main__': unittest.main()
