from detection_rules import detect_threats


def test_high_forward_traffic_detection():
    results = detect_threats({"Total Length of Fwd Packets": 10_000_000})

    assert len(results) == 1
    assert results[0]["attack_type"] == "High Traffic"


def test_unsupported_aggregate_rules_are_disabled():
    record = {
        "Destination Port": 443,
        "Flow Duration": 5_000_000,
        "Total Fwd Packets": 80,
        "SYN Flag Count": 80,
        "RST Flag Count": 70,
        "Total Length of Fwd Packets": 100,
        "unique_ports": 25,
        "connection_attempts": 80,
        "failed_connections": 70,
        "bytes_sent": 15_000_000,
    }

    assert detect_threats(record) == []


def test_no_threat_for_empty_record():
    assert detect_threats({}) == []
