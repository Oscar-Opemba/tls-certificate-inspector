import unittest
from app import analyze

class TestTLS(unittest.TestCase):
    def test_rejects_bad_host(self):
        self.assertIn('error', analyze({'host': 'https://example.com', 'port': '443'}))

if __name__ == '__main__': unittest.main()
