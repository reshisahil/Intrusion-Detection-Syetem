from detection_service import analyze_record


def test_detection_pipeline(test_db):
    sample_record = {
        "Total Length of Fwd Packets": 15_000_000
    }

    result = analyze_record(sample_record, record_index=1)

    assert result["record_index"] == 1
    assert result["detections_found"] > 0
    assert len(result["alerts"]) > 0

    for alert in result["alerts"]:
        assert alert["alert_id"] > 0
