from investigator import investigate_alerts
from ai.ollama_client import generate_report

investigations = investigate_alerts("kali", 2904)
report = generate_report(investigations)
print(report)
