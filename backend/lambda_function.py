
import json

from redactor import redact_sensitive_data


def lambda_handler(event, context):

    try:
        # Read the request body
        body = event.get("body")

        if isinstance(body, str):
            body = json.loads(body)

        if not isinstance(body, dict):
            return response(400, {
                "error": "Invalid request body"
            })

        # Get the original log text
        log_text = body.get("log_text")

        if not isinstance(log_text, str) or not log_text.strip():
            return response(400, {
                "error": "Please provide valid log text"
            })

        # Prevent excessively large requests
        if len(log_text.encode("utf-8")) > 100_000:
            return response(413, {
                "error": "Log input is too large"
            })

        # Run the redaction engine
        result = redact_sensitive_data(log_text)

        return response(200, result)

    except (ValueError, TypeError):
        return response(400, {
            "error": "Invalid request format"
        })

    except Exception:
        # Do not expose original log contents in errors
        return response(500, {
            "error": "Unable to process the logs"
        })


def response(status_code, data):

    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Allow-Methods": "OPTIONS,POST"
        },
        "body": json.dumps(data)
    }
