import sqlite3
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from pprint import pprint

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
        ORDER BY timestamp ASC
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


def detect_alert_bursts(
    agent_name, rule_id, window_minutes=5, threshold=10, gap_tolerance=10
):
    alerts = get_alerts_by_rule(agent_name, rule_id)
    if not alerts:
        return []
    description = alerts[0]["description"]
    last_burst_end = None
    gap = None
    bursts = []
    timestamps = []

    for alert in alerts:
        timestamp = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))
        alert_key = alert["alert_key"]
        timestamps.append({"timestamp": timestamp, "alert_key": alert_key})

    for alert_data in timestamps:
        window_start = alert_data["timestamp"]
        window_end = window_start + timedelta(minutes=window_minutes)
        count = 0
        window_timestamps = []
        windows_alert_keys = []
        if last_burst_end is not None:
            gap = (window_start - last_burst_end).total_seconds()

        for window_alert in timestamps:
            timestamp = window_alert["timestamp"]
            alert_key = window_alert["alert_key"]

            if window_start <= timestamp <= window_end:
                count += 1
                window_timestamps.append(timestamp)
                windows_alert_keys.append(alert_key)

        if count >= threshold:
            if last_burst_end is None:
                bursts.append(
                    {
                        "alert_keys": set(windows_alert_keys),
                        "agent_name": agent_name,
                        "rule_id": rule_id,
                        "description": description,
                        "window_start": window_start,
                        "window_end": window_end,
                        "alert_count": len(set(windows_alert_keys)),
                        "first_seen": min(window_timestamps),
                        "last_seen": max(window_timestamps),
                    }
                )
                last_burst_end = bursts[-1]["last_seen"]

            elif gap <= gap_tolerance:
                bursts[-1]["alert_keys"].update(windows_alert_keys)
                bursts[-1]["alert_count"] = len(bursts[-1]["alert_keys"])
                bursts[-1]["last_seen"] = max(
                    bursts[-1]["last_seen"], max(window_timestamps)
                )
                bursts[-1]["window_end"] = max(bursts[-1]["window_end"], window_end)
                last_burst_end = bursts[-1]["last_seen"]

            else:
                bursts.append(
                    {
                        "alert_keys": set(windows_alert_keys),
                        "agent_name": agent_name,
                        "rule_id": rule_id,
                        "description": description,
                        "window_start": window_start,
                        "window_end": window_end,
                        "alert_count": len(set(windows_alert_keys)),
                        "first_seen": min(window_timestamps),
                        "last_seen": max(window_timestamps),
                    }
                )
                last_burst_end = bursts[-1]["last_seen"]

    print("-" * 50)
    print("Total timestamps:", len(timestamps))
    return bursts


def get_alerts_between(agent_name, start_time, end_time):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    start_time = start_time.isoformat()
    end_time = end_time.isoformat()

    cursor.execute(
        """
        SELECT *
        FROM alerts
        WHERE agent_name = ?
        AND timestamp >= ?
        AND timestamp <= ?
        ORDER BY timestamp DESC
    """,
        (agent_name, start_time, end_time),
    )

    alerts = cursor.fetchall()
    connection.close()
    return alerts


def group_alerts_by_rule(alerts):
    grouped = {}

    for alert in alerts:
        rule_id = int(alert["rule_id"])
        if rule_id in grouped:
            grouped[rule_id].append(alert)
        else:
            grouped[rule_id] = [alert]

    return grouped


def investigate_alerts(agent_name, rule_id):
    bursts = detect_alert_bursts(agent_name, rule_id)
    investigations = []
    max_time_difference = 300
    related_rules = {2904: [2901, 2902]}

    for burst in bursts:
        alerts = get_alerts_between(
            burst["agent_name"], burst["first_seen"], burst["last_seen"]
        )
        grouped_alerts = group_alerts_by_rule(alerts)
        correlation_results = []

        supporting_rule_ids = related_rules.get(burst["rule_id"], [])

        packages_by_rule = {}

        for rule_id, alerts in grouped_alerts.items():
            if rule_id == burst["rule_id"] or rule_id in supporting_rule_ids:
                packages = {}
                for alert in alerts:
                    raw_alert = json.loads(alert["raw_json"])
                    package = raw_alert["data"].get("package")

                    if package:
                        if package not in packages:
                            packages[package] = []

                        packages[package].append(alert)

                packages_by_rule[rule_id] = packages

                description = alerts[0]["description"]
                levels = [alert["rule_level"] for alert in alerts]
                highest_severity = max(levels)
                timestamps = [alert["timestamp"] for alert in alerts]
                first_seen = min(timestamps)
                last_seen = max(timestamps)
                correlation_results.append(
                    {
                        "rule_id": rule_id,
                        "highest_severity": highest_severity,
                        "alert_count": len(alerts),
                        "description": description,
                        "first_seen": first_seen,
                        "last_seen": last_seen,
                    }
                )
                matching_packages = (
                    packages_by_rule.get(2901, {}).keys()
                    & packages_by_rule.get(2902, {}).keys()
                )

            correlation = []
            for package in matching_packages:

                versions_2901 = set()
                versions_2902 = set()
                architectures_2901 = set()
                architectures_2902 = set()
                alerts_2901 = packages_by_rule[2901][package]
                alerts_2902 = packages_by_rule[2902][package]

                timestamps_2901 = []
                for alert in alerts_2901:
                    raw_alert = json.loads(alert["raw_json"])
                    timestamp = datetime.fromisoformat(
                        raw_alert["@timestamp"].replace("Z", "+00:00")
                    )
                    timestamps_2901.append(timestamp)
                    version = raw_alert["data"].get("version")
                    architecture = raw_alert["data"].get("arch")

                    if version and version != "<none>":
                        versions_2901.add(version)
                    if architecture:
                        architectures_2901.add(architecture)

                timestamps_2902 = []
                for alert in alerts_2902:
                    raw_alert = json.loads(alert["raw_json"])
                    timestamp = datetime.fromisoformat(
                        raw_alert["@timestamp"].replace("Z", "+00:00")
                    )
                    timestamps_2902.append(timestamp)
                    version = raw_alert["data"].get("version")
                    architecture = raw_alert["data"].get("arch")

                    if version and version != "<none>":
                        versions_2902.add(version)
                    if architecture:
                        architectures_2902.add(architecture)

                closest_difference = None
                closest_pair = None
                version_match = None
                architecture_match = None
                confidence = None
                reason = None
                # versions_2901 = {"2.0.2"}
                # versions_2902 = {"2.0.2"}
                # architectures_2901 = {"amd64"}
                # architectures_2902 = set()
                matching_versions = versions_2901 & versions_2902
                matching_architecture = architectures_2901 & architectures_2902
                if timestamps_2901 and timestamps_2902:
                    for timestamp_2901 in timestamps_2901:
                        for timestamp_2902 in timestamps_2902:
                            difference = abs(
                                timestamp_2901 - timestamp_2902
                            ).total_seconds()
                            if closest_difference is None:
                                closest_difference = difference
                                closest_pair = (timestamp_2901, timestamp_2902)
                            elif difference < closest_difference:
                                closest_difference = difference
                                closest_pair = (timestamp_2901, timestamp_2902)

                    if closest_pair is not None:
                        if closest_difference <= max_time_difference:
                            if architectures_2901 and architectures_2902:
                                if matching_architecture:
                                    architecture_match = True
                                else:
                                    architecture_match = False
                            else:
                                architecture_match = None

                            if versions_2901 and versions_2902:
                                if matching_versions:
                                    version_match = True
                                else:
                                    version_match = False
                            else:
                                version_match = None

                            if (
                                version_match is True
                                and architecture_match is True
                                and closest_difference <= max_time_difference
                            ):
                                confidence = "High"
                            elif (
                                version_match is None
                                or architecture_match is None
                                and closest_difference <= max_time_difference
                            ):
                                confidence = "Medium"
                            else:
                                confidence = "Low"

                            if confidence == "High":
                                reason = "Package names match. Architecture matches. Versions match. Alerts occurred within five minutes."

                            elif confidence == "Medium":
                                if version_match is None and architecture_match is True:
                                    if not versions_2901:
                                        reason = "Package and architecture match; timestamps are within five minutes, but Rule 2901 version information is unavailable."
                                    elif not versions_2902:
                                        reason = "Package and architecture match; timestamps are within five minutes, but Rule 2902 version information is unavailable."

                                elif (
                                    architecture_match is None and version_match is True
                                ):
                                    if not architectures_2901:
                                        reason = "Package and version match; timestamps are within five minutes, but Rule 2901 architecture information is unavailable."

                                    elif not architectures_2902:
                                        reason = "Package and version match; timestamps are within five minutes, but Rule 2902 architecture information is unavailable."

                                elif (
                                    version_match is None and architecture_match is None
                                ):
                                    reason = "Package names match and timestamps are within five minutes, but version and architecture information are unavailable."

                            elif confidence == "Low":
                                if version_match is False:
                                    reason = "Package versions do not match."
                                elif architecture_match is False:
                                    reason = "No matching architecture was found."
                                elif closest_difference > max_time_difference:
                                    reason = (
                                        "Alerts occured more than five minutes apart."
                                    )
                                else:
                                    reason = "Package correlation has insufficient supporting evidence."

                            correlation.append(
                                {
                                    "package": package,
                                    "time_difference": closest_difference,
                                    "architecture_match": architecture_match,
                                    "architecture_2901": (
                                        architectures_2901
                                        if architectures_2901
                                        else "Unavailable"
                                    ),
                                    "architecture_2902": (
                                        architectures_2902
                                        if architectures_2902
                                        else "Unavailable"
                                    ),
                                    "version_match": version_match,
                                    "versions_2901": (
                                        versions_2901
                                        if versions_2901
                                        else "Unavailable"
                                    ),
                                    "versions_2902": (
                                        versions_2902
                                        if versions_2902
                                        else "Unavailable"
                                    ),
                                    "confidence": confidence,
                                    "reason": reason,
                                }
                            )

        investigations.append(
            {
                "burst": burst,
                "correlated_rules": correlation_results,
                "package_correlations": correlation,
            }
        )

    return investigations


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

    # alerts = get_alerts_by_agent_and_severity("kali", 8)
    # for alert in alerts:
    #     print(alert["agent_name"], alert["rule_level"], alert["description"])

    # current_time = datetime.now(timezone.utc)
    # one_hour_ago = current_time - timedelta(hours=1)
    # print("Current UTC time:", current_time)
    # print("One hour ago:", one_hour_ago)

    # alerts = get_alerts_from_last_hours(96)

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

    # alerts = get_rule_activity_summary(2904)
    # for alert in alerts:
    #     print("Rule ID:", alert["rule_id"])
    #     print("Alert Count:", alert["alert_count"])
    #     print("First seen:", alert["first_seen"])
    #     print("Last seen:", alert["last_seen"])
    #     print("Description:", alert["description"])
    #     print("-" * 50)

    investigations = investigate_alerts("kali", 2904)
    for i, investigation in enumerate(investigations, start=1):
        burst = investigation["burst"]
        package_correlations = investigation["package_correlations"]
        print("\nCORRELATED PACKAGES")
        print("-" * 50)
        for package_data in package_correlations:
            versions_2901 = package_data["versions_2901"]
            versions_2902 = package_data["versions_2902"]
            architecture_2901 = package_data["architecture_2901"]
            architecture_2902 = package_data["architecture_2902"]
            print("Package:", package_data["package"])
            print("Time Difference:", package_data["time_difference"])

            if isinstance(architecture_2901, set):
                architecture_2901 = ", ".join(architecture_2901)
            if isinstance(architecture_2902, set):
                architecture_2902 = ", ".join(architecture_2902)
            print("Rule 2901 Architecture:", architecture_2901)
            print("Rule 2902 Architecture:", architecture_2902)

            if package_data["architecture_match"] is None:
                print("Architecture Match: Unable to verify")
            else:
                print("Architecture Match:", package_data["architecture_match"])

            if isinstance(versions_2901, set):
                versions_2901 = ", ".join(sorted(versions_2901))
            if isinstance(versions_2902, set):
                versions_2902 = ", ".join(sorted(versions_2902))
            print("Rule 2901 Version:", versions_2901)
            print("Rule 2902 Version:", versions_2902)
            if package_data["version_match"] is None:
                print("Version Match: Unable to verify")
            else:
                print("Version Match:", package_data["version_match"])

            print("Confidence:", package_data["confidence"])
            print("Reason:", package_data["reason"])
            print("-" * 50)

        print("=" * 50)
        print(f"INVESTIGATION {i}")
        print("=" * 50)

        print("\nPRIMARY BURST")
        print("-" * 50)
        print("Primary Rule:", burst["rule_id"])
        print("Description:", burst["description"])
        print("Alert Count:", burst["alert_count"])
        print("Burst Alert Count:", burst["alert_count"])
        print("First Seen:", burst["first_seen"])
        print("Last Seen:", burst["last_seen"])

        print("\nRELATED RULES")
        print("-" * 50)

        for rule in investigation["correlated_rules"]:
            if rule["rule_id"] == burst["rule_id"]:
                continue
            print("Related Rule:", rule["rule_id"])
            print("Description:", rule["description"])
            print("Alert Count:", rule["alert_count"])
            print("Highest Severity:", rule["highest_severity"])
            print("First Seen:", rule["first_seen"])
            print("Last Seen:", rule["last_seen"])

            print("-" * 50)

    print("Number of investigations:", len(investigations))
    # print(f"Total alerts found: {len(alerts)}")
    alerts = get_alerts_by_rule("kali", 2901)

    # if alerts:
    #     sample_alert = json.loads(alerts[0]["raw_json"])
    #     print(json.dumps(sample_alert, indent=4))
