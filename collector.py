import json
import sqlite3
import os
from getpass import getpass
from dotenv import load_dotenv
from datetime import datetime, timedelta, timezone

import requests

load_dotenv(".env")

# Project directory and database path
PROJECT_DIR = Path(__file__).resolve().parent
DB_PATH = PROJECT_DIR / "data" / "alerts.db"

# Connect to the Wazuh Indexer API
INDEXER_URL = os.getenv("INDEXER_URL").strip("/")
search_url = INDEXER_URL + "/wazuh-alerts-*/_search"
scroll_url = INDEXER_URL + "/_search/scroll"

# Get the username and password from environment variables
username = os.getenv("USERNAME")
password = os.getenv("PASSWORD")

# Create the data directory if it doesn't exist
if not os.path.exists(PROJECT_DIR / "data"):
    os.makedirs(PROJECT_DIR / "data")

# Connect to SQLite
connection = sqlite3.connect(DB_PATH)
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
new_alerts = 0
duplicates = 0
total_alerts_returned = 0
scroll_id = None

query = {"size": batch_size, "sort": ["_doc"]}

if start_timestamp is not None:
    query["query"] = {"range": {"@timestamp": {"gte": start_timestamp}}}

try:
    # API connection to Indexer
    response = requests.post(
        search_url,
        auth=(username, password),
        json=query,
        params={"scroll": "2m"},
        verify=False,
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()
    scroll_id = data["_scroll_id"]
    alerts = data["hits"]["hits"]
    # Get the latest alert
    alerts_returned = len(alerts)

    # API query
    while alerts:

        total_alerts_returned += alerts_returned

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

        # Get the next batch of alerts using the scroll API
        response = requests.post(
            scroll_url,
            auth=(username, password),
            json={"scroll": "2m", "scroll_id": scroll_id},
            verify=False,
            timeout=30,
        )

        response.raise_for_status()
        data = response.json()

        scroll_id = data["_scroll_id"]
        alerts = data["hits"]["hits"]

finally:
    if scroll_id is not None:
        requests.delete(
            scroll_url,
            auth=(username, password),
            json={"scroll_id": scroll_id},
            verify=False,
            timeout=10,
        )

# Commit the changes to the database
connection.commit()

# Print the total number of alerts returned from the API
print("Total alerts returned:", total_alerts_returned)

# Print the latest timestamp after saving new alerts
cursor.execute("""
    SELECT MAX(timestamp)
    FROM alerts
""")
print("Latest timestamp:", cursor.fetchone()[0])

# Print the number of new alerts saved and duplicates skipped
print("New alerts saved:", new_alerts)
print("Duplicates skipped:", duplicates)

# Print the total number of alerts in the database
cursor.execute("SELECT COUNT(*) FROM alerts")
print("Total alerts in database:", cursor.fetchone()[0])

# Close the database connection
connection.close()
