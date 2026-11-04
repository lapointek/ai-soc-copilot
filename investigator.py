import sqlite3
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
        SELECT * FROM alerts WHERE rule_level = ? ORDER BY timestamp DESC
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
    alerts = get_alerts_by_agent("kali")
    for alert in alerts:
        print("Timestamp:", alert["timestamp"])
        print("Agent:", alert["agent_name"])
        print("Rule ID:", alert["rule_id"])
        print("Severity:", alert["rule_level"])
        print("Description:", alert["description"])
        print("-" * 50)

    # Print statement for severity alerts
    # alerts = get_alerts_by_severity(3)
    # for alert in alerts:
    #     print("Timestamp:", alert["timestamp"])
    #     print("Agent:", alert["agent_name"])
    #     print("Rule ID:", alert["rule_id"])
    #     print("Severity:", alert["rule_level"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)
