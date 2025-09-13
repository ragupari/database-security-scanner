import unittest
from services.RemoteConfigFileLoader import RemoteConfigFileLoader  # adjust import
import config

class TestRemoteConfigFileLoaderReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # SSH connection info for the test server
        cls.host = config.TEST_SSH_HOST
        cls.username = config.TEST_SSH_USER
        cls.password = config.TEST_SSH_PASSWORD

        cls.loader = RemoteConfigFileLoader(cls.host, cls.username, cls.password)
        try:
            cls.loader.connect()
        except Exception as e:
            print(e)

    @classmethod
    def tearDownClass(cls):
        cls.loader.disconnect()
    
    def test_find_config_files(self):
        keywords = ["postgresql", "my.cnf"]
        files = self.loader.find_config_files(keywords)
        self.assertTrue(len(files) > 0, "Should find at least one config file")
        print("Found config files:", files)

    def test_load_file_content(self):
        # Pick a file that exists on your test server
        test_file = "/etc/hosts"  # safe file everyone can read
        content = self.loader.load_file_content(test_file)
        self.assertIn("localhost", content)

    def test_load_file_content_sudo(self):
        # Test a file that requires sudo
        test_file = "/etc/shadow"  # or any file only root can read
        content = self.loader.load_file_content(test_file, password=self.password)
        self.assertIsNotNone(content)
        print(f"Content of {test_file[:20]}...:\n", content[:200])


if __name__ == "__main__":
    unittest.main()
