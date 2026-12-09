
import sys
import os
import unittest

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "backend")
)

from redactor import redact_sensitive_data


class TestRedaction(unittest.TestCase):


    def test_api_key_redaction(self):
        text = "API_KEY=sk_test_123456"
        result = redact_sensitive_data(text)

        self.assertNotIn("sk_test_123456", result["sanitized_text"])
        self.assertIn("API_KEY=[API_KEY_1]", result["sanitized_text"])

    def test_password_redaction(self):
        text = "PASSWORD=MySecret123"
        result = redact_sensitive_data(text)

        self.assertNotIn("MySecret123", result["sanitized_text"])
        self.assertIn("PASSWORD=[PASSWORD_1]", result["sanitized_text"])

    def test_aws_key_redaction(self):
        text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        result = redact_sensitive_data(text)

        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", result["sanitized_text"])
        self.assertIn("AWS_KEY_1", result["sanitized_text"])

    def test_email_placeholder_order(self):
        text = "admin@example.com contacted user@example.com"

        result = redact_sensitive_data(text)

        self.assertIn(
            "[EMAIL_1] contacted [EMAIL_2]",
            result["sanitized_text"]
        )


    def test_email_redaction(self):
        text = "Contact user@example.com"
        result = redact_sensitive_data(text)

        self.assertNotIn("user@example.com", result["sanitized_text"])
        self.assertIn("[EMAIL_1]", result["sanitized_text"])

    def test_repeated_email(self):
        text = "user@example.com logged in. user@example.com logged out."
        result = redact_sensitive_data(text)

        self.assertEqual(
            result["sanitized_text"].count("[EMAIL_1]"),
            2
        )

    def test_phone_redaction(self):
        text = "Call 9876543210"
        result = redact_sensitive_data(text)

        self.assertNotIn("9876543210", result["sanitized_text"])
        self.assertIn("[PHONE_1]", result["sanitized_text"])

    def test_no_sensitive_data(self):
        text = "Application started successfully"
        result = redact_sensitive_data(text)

        self.assertEqual(result["sanitized_text"], text)
        self.assertEqual(result["total_unique_values"], 0)


if __name__ == "__main__":
    unittest.main()
