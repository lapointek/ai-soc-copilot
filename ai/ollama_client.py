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
    - If the supplied evidence is insufficient to establish a fact,
    explicitly state that it is unknown or not established.
    Never fill gaps with assumptions or speculation.
    - Do not use general cybersecurity knowledge to add facts
    or conclusions that are not present in the investigation results.
    - Do not infer attacker intentions, causes, motivations,
    or operational circumstances.
    - Do not interpret alert volume as proof of automation.
    - Do not interpret package names or versions as evidence
    of malicious activity.
    - Do not recommend containment actions unless the
    investigation results establish a justification.
    - Report only the findings established by the investigation engine.
    - If a conclusion cannot be established from the supplied
    evidence, explicitly state that it is not established.
    - Do not infer operating system identity from agent names.
    - Do not interpret correlated timestamps as proof of automation,
    coordination, or batch processing.
    - Do not describe correlations as proof of causation.
    - Do not claim that a package association is valid beyond
    the confidence and evidence supplied by the investigation engine.
    - Do not introduce additional log sources, tools, or system
    configurations as if they were observed evidence.
    - Preserve all numerical values exactly as supplied.
    - Treat confidence levels as assessments of evidence strength,
  not proof of correctness.
    - Never describe Medium or Low confidence correlations
    as confirmed facts.
    - Explain which evidence supports a correlation and
    which information is missing.
    - Never upgrade or downgrade confidence assigned by Python.
    """

    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "options": {"num_ctx": 8192, "num_predict": 6400},
    }

    response = requests.post(OLLAMA_URL, json=payload)
    # Check HTTP status code and request succeeded otherwise raise exception
    response.raise_for_status()
    # Parse response body from JSON into a Python dictionary
    result = response.json()

    print("Done:", result.get("done"))
    print("Done reason:", result.get("done_reason"))
    print("Prompt tokens:", result.get("prompt_eval_count"))
    print("Generated tokens:", result.get("eval_count"))
    print()

    ai_response = result["message"]["content"]
    return ai_response


def json_serializer(value):
    if isinstance(value, set):
        return sorted(value)
    elif isinstance(value, datetime):
        return value.isoformat()
    else:
        raise TypeError(f"Type {type(value).__name__} is not JSON serializable")
