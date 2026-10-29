import json
import sqlite3
import os
from getpass import getpass
from dotenv import load_dotenv

import requests

load_dotenv(".env")

# Connect to the Wazuh Indexer API
search_url = os.getenv("INDEXER_URL").rstrip("/")
username = os.getenv("USERNAME")
password = os.getenv("PASSWORD")
# password = getpass("Indexer password: ")

query = {"size": 100, "sort": [{"@timestamp": {"order": "desc"}}]}

response = requests.post(
    search_url, auth=(username, password), json=query, verify=False, timeout=10
)

print("HTTP status:", response.status_code)
response.raise_for_status()

data = response.json()

# Get the latest alert
alerts = data["hits"]["hits"]

# Connect to SQLite
connection = sqlite3.connect("alerts.db")
cursor = connection.cursor()

print("Alerts returned:", len(alerts))

if not alerts:
    print("No alerts found.")
    raise SystemExit(0)

# Create the alerts table if needed
cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        alert_key TEXT PRIMARY KEY,
        index_name TEXT NOT NULL,
        document_id TEXT NOT NULL,
        timestamp TEXT,
        agent_id TEXT,
        agent_name TEXT,
        rule_id TEXT,
        rule_level INTEGER,
        description TEXT,
        raw_json TEXT
    )
""")

connection.commit()
print("Alerts table is ready")


if cursor.rowcount == 1:
    print("New alert inserted successfully")
else:
    print("Alert already exists; skipped duplicate")

# Read saved alerts back from SQLite
cursor.execute("""
    SELECT agent_name, rule_id, rule_level, description
    FROM alerts
    ORDER BY timestamp DESC
    LIMIT 100
""")

rows = cursor.fetchall()


new_alerts = 0
duplicates = 0
# Process all alerts
for alert in alerts:
    source = alert["_source"]

    # Extract the alert information
    index_name = alert["_index"]
    document_id = alert["_id"]
    alert_key = f"{index_name}:{document_id}"

    agent = source["agent"]
    rule = source["rule"]

    record = {
        "alert_key": alert_key,
        "index_name": index_name,
        "document_id": document_id,
        "timestamp": source["@timestamp"],
        "agent_id": agent["id"],
        "agent_name": agent["name"],
        "rule_id": rule["id"],
        "rule_level": rule["level"],
        "description": rule["description"],
        "raw_json": json.dumps(source),
    }
    print("Processing alert:", record["alert_key"])

    # Insert the alert
    cursor.execute(
        """
        INSERT OR IGNORE INTO alerts (
            alert_key,
            index_name,
            document_id,
            timestamp,
            agent_id,
            agent_name,
            rule_id,
            rule_level,
            description,
            raw_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            record["alert_key"],
            record["index_name"],
            record["document_id"],
            record["timestamp"],
            record["agent_id"],
            record["agent_name"],
            record["rule_id"],
            record["rule_level"],
            record["description"],
            record["raw_json"],
        ),
    )
    if cursor.rowcount == 1:
        new_alerts += 1
    else:
        duplicates += 1

connection.commit()

print("Alerts returned:", len(alerts))
print("New alerts saved:", new_alerts)
print("Duplicates skipped:", duplicates)

cursor.execute("SELECT COUNT(*) FROM alerts")
print("Total alerts in database:", cursor.fetchone()[0])

connection.close()
