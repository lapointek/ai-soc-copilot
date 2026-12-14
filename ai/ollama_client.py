import requests

OLLAMA_URL = "http://localhost:11434/api/chat"
OLLAMA_MODEL = "qwen3.5:4b"

payload = {
    "model": OLLAMA_MODEL,
    "messages": [
        {"role": "system", "content": "You are a cybersecurity SOC analyst."},
        {"role": "user", "content": "Analyze these investigation results."},
    ],
    "stream": False,
}

response = requests.post(OLLAMA_URL, json=payload)
# Check HTTP status code and request succeeded otherwise raise exception
response.raise_for_status()
# Parse response body from JSON into a Python dictionary
result = response.json()

ai_response = result["message"]["content"]
print(ai_response)
print("Model:", result["model"])
