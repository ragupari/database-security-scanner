import unittest
from utils.hash_detector import detect_hash, HashType

class TestHashDetector(unittest.TestCase):
    def test_md5(self):
        s = "5f4dcc3b5aa765d61d8327deb882cf99"
        res = detect_hash(s)
        self.assertEqual(res.type, HashType.MD5)

    def test_bcrypt(self):
        s = "$2a$10$MMyJCQFszVDqLnehrB05Qu2wgoxIucL/gWmX.tfSoEHCrI4zYEKLG"
        res = detect_hash(s)
        self.assertEqual(res.type, HashType.BCRYPT)

    def test_unknown(self):
        s = "password123"
        res = detect_hash(s)
        self.assertEqual(res.type, HashType.UNKNOWN)

if __name__ == "__main__":
    unittest.main()
