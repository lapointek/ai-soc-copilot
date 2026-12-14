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
