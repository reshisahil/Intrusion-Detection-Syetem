def detect_threats(data):

    threats = []

    # Port scans require unique destination ports aggregated over a time
    # window. Destination Port and Flow Duration describe only one flow, so
    # they cannot faithfully implement that rule.

    # Excessive connections and failure rate require connection-level
    # aggregation. Packet and TCP flag counts are not equivalent measures.

    # Total Length of Fwd Packets measures bytes sent in the forward
    # direction; its unit is bytes, so the existing 10 MB threshold remains.
    if (
        "Total Length of Fwd Packets" in data
        and data["Total Length of Fwd Packets"] >= 10_000_000
    ):
        threats.append({
            "attack_type": "High Traffic",
            "severity": "Medium",
            "score": 50,
            "reason": (
                "Forward traffic volume is at least 10 MB "
                "for this flow"
            )
        })

    return threats
