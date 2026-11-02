import json
import sqlite3
import os
from getpass import getpass
from dotenv import load_dotenv
from datetime import datetime, timedelta, timezone

import requests

load_dotenv(".env")

# Connect to the Wazuh Indexer API
search_url = os.getenv("INDEXER_URL").rstrip("/")
username = os.getenv("USERNAME")
password = os.getenv("PASSWORD")
# password = getpass("Indexer password: ")

# Connect to SQLite
connection = sqlite3.connect("alerts.db")
cursor = connection.cursor()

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

# Timestamp
cursor.execute("""
    SELECT MAX(timestamp)
    FROM alerts
""")
latest_timestamp = cursor.fetchone()[0]
print("Latest saved timestamp:", latest_timestamp)

# Calculate a 5 min overlap window
if latest_timestamp is not None:
    latest_datetime = datetime.fromisoformat(latest_timestamp.replace("Z", "+00:00"))
    overlap = timedelta(minutes=5)
    start_timestamp = latest_datetime - overlap
    start_timestamp = start_timestamp.isoformat()

else:
    start_timestamp = None


batch_size = 100
offset = 0
# API query
while True:
    query = {
        "from": offset,
        "size": batch_size,
        "sort": [{"@timestamp": {"order": "desc"}}],
    }

    if start_timestamp is not None:
        query["query"] = {"range": {"@timestamp": {"gte": start_timestamp}}}

    # API connection to Indexer
    response = requests.post(
        search_url, auth=(username, password), json=query, verify=False, timeout=10
    )
    data = response.json()

    # Get the latest alert
    alerts = data["hits"]["hits"]
    alerts_returned = len(alerts)
    print("Alerts returned:", alerts_returned)

    if alerts_returned < batch_size:
        print("No more batches available")
    break

# Print number of alerts returned
# print("Alerts returned:", len(alerts))

if not alerts:
    print("No alerts found.")
    raise SystemExit(0)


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
# Process all alerts in for loop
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

cursor.execute("""
    SELECT alert_key, timestamp, agent_name, description
    FROM alerts
    ORDER BY timestamp DESC
    LIMIT 5
""")

for row in cursor.fetchall():
    print(row)

cursor.execute("""
    SELECt MAX(timestamp)
    FROM alerts
""")

# get latest timestamp
print("Latest timestamp:", cursor.fetchone()[0])

print("Alerts returned:", len(alerts))
print("New alerts saved:", new_alerts)
print("Duplicates skipped:", duplicates)

cursor.execute("SELECT COUNT(*) FROM alerts")
print("Total alerts in database:", cursor.fetchone()[0])


connection.close()
