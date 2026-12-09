
import sys
import os
import json
import unittest

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "backend")
)

from lambda_function import lambda_handler


class TestLambdaHandler(unittest.TestCase):

    def test_valid_request(self):
        event = {
            "body": json.dumps({
                "log_text": "User user@example.com logged in"
            })
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 200)

        body = json.loads(response["body"])

        self.assertNotIn(
            "user@example.com",
            body["sanitized_text"]
        )

    def test_empty_request(self):
        event = {
            "body": json.dumps({
                "log_text": ""
            })
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 400)

    def test_invalid_json(self):
        event = {
            "body": "{invalid json"
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 400)

    def test_large_request(self):
        event = {
            "body": json.dumps({
                "log_text": "A" * 100001
            })
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 413)

    def test_options_request(self):
        event = {
            "requestContext": {
                "http": {
                    "method": "OPTIONS"
                }
            }
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 200)

    def test_method_not_allowed(self):
        event = {
            "requestContext": {
                "http": {
                    "method": "GET"
                }
            }
        }

        response = lambda_handler(event, None)

        self.assertEqual(response["statusCode"], 405)


if __name__ == "__main__":
    unittest.main()
