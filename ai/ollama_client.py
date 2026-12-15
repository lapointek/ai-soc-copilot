import requests
import json
from datetime import datetime

OLLAMA_URL = "http://localhost:11434/api/chat"
OLLAMA_MODEL = "qwen3.5:4b"


def generate_report(investigations):
    investigation_json = json.dumps(investigations, indent=2, default=json_serializer)
    # What should the AI do
    user_prompt = f"""
    Generate a structured SOC investigation report using the following sections:

    1. Investigation Summary
    2. Confirmed Findings
    3. Supporting Evidence
    4. Confidence
    5. Evidence Limitations
    6. Recommended Next Steps
    7. Use only findings supported by the supplied investigation results. Do not introduce external information or unsupported conclusions.

    Investigation results:
    {investigation_json}
    """

    # How should the AI behave
    system_prompt = f"""
    You are a cybersecurity SOC analyst assisting with security investigations.

    Follow these rules:
    - Use only the evidence provided in the investigation results.
    - Never invent, assume, or fabricate facts.
    - Clearly distinguish observed facts from analytical inferences.
    - Explicitly identify information that is unknown or unavailable.
    - Never claim an event is malicious without supporting evidence.
    - Preserve the confidence levels assigned by the investigation engine.
    - Do not invent IP addresses, usernames, processes, packages, or timestamps.
    - If evidence is insufficient, explicitly state that further investigation is required.
    """

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "options": {"num_predict": 4096},
    }

    response = requests.post(OLLAMA_URL, json=payload)
    # Check HTTP status code and request succeeded otherwise raise exception
    response.raise_for_status()
    # Parse response body from JSON into a Python dictionary
    result = response.json()

    # print("Done:", result.get("done"))
    # print("Done reason:", result.get("done_reason"))
    # print("Prompt tokens:", result.get("prompt_eval_count"))
    # print("Generated tokens:", result.get("eval_count"))

    ai_response = result["message"]["content"]
    return ai_response


def json_serializer(value):
    if isinstance(value, set):
        return sorted(value)
    elif isinstance(value, datetime):
        return value.isoformat()
    else:
        raise TypeError(f"Type {type(value).__name__} is not JSON serializable")
