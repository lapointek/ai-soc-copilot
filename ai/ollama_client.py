import requests
import json
from datetime import datetime

OLLAMA_URL = "http://localhost:11434/api/chat"
OLLAMA_MODEL = "qwen3.5:4b"


def generate_report(investigations):
    investigation_json = json.dumps(investigations, indent=2, default=json_serializer)
    user_prompt = f"""
    Analyze the following Wazuh investigation results. Use only the supplied evidence.

    Investigation results:
    {investigation_json}
    """

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": "You are a cybersecurity SOC analyst."},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
    }

    response = requests.post(OLLAMA_URL, json=payload)
    # Check HTTP status code and request succeeded otherwise raise exception
    response.raise_for_status()
    # Parse response body from JSON into a Python dictionary
    result = response.json()

    ai_response = result["message"]["content"]
    return ai_response


def json_serializer(value):
    if isinstance(value, set):
        return sorted(value)
    elif isinstance(value, datetime):
        return value.isoformat()
    else:
        raise TypeError(f"Type {type(value).__name__} is not JSON serializable")
