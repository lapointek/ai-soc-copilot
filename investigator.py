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


def get_alerts_by_agent(agent_name):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT * FROM alerts WHERE agent_name = ?
    """,
        (agent_name,),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


if __name__ == "__main__":

    alerts = get_recent_alerts()

    for alert in alerts:
        print("Timestamp:", alert["timestamp"])
        print("Agent:", alert["agent_name"])
        print("Rule ID:", alert["rule_id"])
        print("Severity:", alert["rule_level"])
        print("Description:", alert["description"])

        print("-" * 50)

        alerts = get_alerts_by_agent("kali")

    print("Kali alerts:", len(alerts))

    for alert in alerts:
        print(
            alert["timestamp"],
            alert["agent_name"],
            alert["rule_level"],
            alert["description"],
        )
