import unittest
from utils.Pii_Detector import detect_pii

class TestPIIDetector(unittest.TestCase):
    def test_simple_text(self):
        sample_text = "My name is John Doe, my phone number is 212-555-1234, and my email is john@example.com."
        pii_entities = detect_pii(sample_text)

        print("detection from test_simple_text:")
        for ent in pii_entities:
            print(ent)

        entity_types = {ent["entity_type"] for ent in pii_entities}

        # Assert that key PII types are detected
        self.assertIn("PERSON", entity_types)
        self.assertIn("PHONE_NUMBER", entity_types)
        self.assertIn("EMAIL_ADDRESS", entity_types)

        # Optional: ensure we detected at least 3 entities
        self.assertGreaterEqual(len(pii_entities), 3)

    def test_json_string(self):
        sample_json = '{"name": "Alice Smith", "phone_number": "415-555-9876", "email": "alice@example.com"}'
        pii_entities = detect_pii(sample_json)

        print("detection from test_json_string:")
        for ent in pii_entities:
            print(ent)

        self.assertTrue(any(e["entity_type"] == "PHONE_NUMBER" for e in pii_entities))
        self.assertTrue(any(e["entity_type"] == "EMAIL_ADDRESS" for e in pii_entities))

if __name__ == "__main__":
    unittest.main()
