
import json
import os
import base64

from redactor import redact_sensitive_data


MAX_INPUT_SIZE = 100_000

# Configure this later with your deployed frontend URL.
ALLOWED_ORIGIN = os.environ.get(
    "FRONTEND_ORIGIN",
    "http://localhost:5500"
)


def lambda_handler(event, context):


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


    method = (
        event.get("requestContext", {})
        .get("http", {})
        .get("method")
        or event.get("httpMethod", "POST")
    )

    # Handle browser preflight requests.
    if method == "OPTIONS":
        return response(200, {"message": "OK"})

    if method != "POST":
        return response(405, {"error": "Method not allowed"})

    try:
        body = event.get("body")

        # Handle base64-encoded API Gateway requests.
        if event.get("isBase64Encoded"):
            body = base64.b64decode(body).decode("utf-8")

        if isinstance(body, str):
            body = json.loads(body)

        if not isinstance(body, dict):
            return response(400, {"error": "Invalid request body"})

        log_text = body.get("log_text")

        if not isinstance(log_text, str) or not log_text.strip():
            return response(400, {"error": "Please provide valid log text"})

        if len(log_text.encode("utf-8")) > MAX_INPUT_SIZE:
            return response(413, {"error": "Log input is too large"})

        result = redact_sensitive_data(log_text)

        return response(200, result)

    except (ValueError, TypeError, UnicodeDecodeError):
        return response(400, {"error": "Invalid request format"})

    except Exception:
        # Never include raw logs or sensitive input in error messages.
        return response(500, {"error": "Unable to process the logs"})


def response(status_code, data):

    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Allow-Methods": "OPTIONS,POST",
            "Vary": "Origin"
        },
        "body": json.dumps(data)
    }
