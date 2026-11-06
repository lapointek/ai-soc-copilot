import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Project directory and database path
PROJECT_DIR = Path(__file__).resolve().parent
DB_PATH = PROJECT_DIR / "data" / "alerts.db"


def get_recent_alerts(limit=10):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?
    """,
        (limit,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_by_severity(rule_level):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT * FROM alerts WHERE rule_level >= ? ORDER BY timestamp DESC
    """,
        (rule_level,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_by_agent(agent_name):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT * FROM alerts WHERE agent_name = ? ORDER BY timestamp DESC
    """,
        (agent_name,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_by_agent_and_severity(agent_name, min_level):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT * FROM alerts WHERE agent_name = ? AND rule_level >= ? ORDER BY timestamp DESC
    """,
        (agent_name, min_level),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_from_last_hours(hours):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    current_time = datetime.now(timezone.utc)
    start_time = current_time - timedelta(hours=hours)
    # Convert datetime into a string
    start_timestamp = start_time.isoformat()

    cursor.execute(
        """
        SELECT * FROM alerts WHERE julianday(timestamp) >= julianday(?) ORDER BY timestamp DESC
        """,
        (start_timestamp,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alert_counts_by_agent():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT agent_name, COUNT(*) AS alert_count
        FROM alerts
        GROUP BY agent_name
    """)

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_by_agent_and_time(agent_name, minutes):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    current_time = datetime.now(timezone.utc)
    start_time = current_time - timedelta(minutes=minutes)
    end_time = current_time

    # Convert datetime into a string
    start_timestamp = start_time.isoformat()
    end_timestamp = end_time.isoformat()

    cursor.execute(
        """
        SELECT *
        FROM alerts
        WHERE agent_name = ?
        AND timestamp >= ?
        AND timestamp <= ?
        ORDER BY timestamp DESC
    """,
        (agent_name, start_timestamp, end_timestamp),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alerts_by_rule(agent_name, rule_id):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM alerts
        WHERE agent_name = ? AND rule_id = ?
        ORDER BY timestamp DESC
    """,
        (agent_name, rule_id),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_alert_counts_rule_id():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT rule_id COUNT(*) AS alert_count
        FROM alerts
        GROUP BY rule_id
        ORDER BY alert_count DESC
    """)

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def get_rule_activity_summary(rule_id):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
        rule_id,
        description,
        COUNT(*) AS alert_count,
        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen
        FROM alerts
        WHERE rule_id = ?
        GROUP BY rule_id, description;

    """,
        (rule_id,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


if __name__ == "__main__":

    # Print statement for recent alerts
    # alerts = get_recent_alerts()
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # Print statement for alerts by agent
    # alerts = get_alerts_by_agent("kali")
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # Print statement for severity alerts
    # alerts = get_alerts_by_severity(3)
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # alerts = get_alerts_by_agent_and_severity("kali", 8)
    # for alert in alerts:
    #     print(alert["agent_name"], alert["rule_level"], alert["description"])

    # current_time = datetime.now(timezone.utc)
    # one_hour_ago = current_time - timedelta(hours=1)
    # print("Current UTC time:", current_time)
    # print("One hour ago:", one_hour_ago)

    # alerts = get_alerts_from_last_hours(96)

    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # alerts = get_alert_counts_by_agent()
    # for alert in alerts:
    #     print(alert["agent_name"], alert["alert_count"])

    # alerts = get_alerts_by_agent_and_time("kali", 60)
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # alerts = get_alerts_by_rule("kali", 2904)
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    # alerts = get_alert_counts_rule_id()
    # for alert in alerts:
    #     print("Rule ID:", alert["rule_id"])
    #     print("Alert Count:", alert["alert_count"])
    #     print("-" * 50)

    alerts = get_rule_activity_summary(2904)
    for alert in alerts:
        print("Rule ID:", alert["rule_id"])
        print("Alert Count:", alert["alert_count"])
        print("First seen:", alert["first_seen"])
        print("Last seen:", alert["last_seen"])
        print("Description:", alert["description"])
        print("-" * 50)

    print(f"Total alerts found: {len(alerts)}")
