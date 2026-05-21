import json

from footprint.reports import monthly_report
from footprint.searches import generate_india_queries
from footprint.safety import network_calls_enabled_by_default, plugins_enabled_by_default


def test_generated_queries_include_india_platforms_and_do_not_need_network() -> None:
    queries = generate_india_queries({"legal_name": "Asha Sharma", "email_addresses": ["asha@example.com"]})
    text = json.dumps(queries)

    assert "Naukri" in text
    assert "Justdial" in text
    assert "site:naukri.com" in text
    assert network_calls_enabled_by_default() is False
    assert plugins_enabled_by_default() is False


def test_monthly_report_is_redacted() -> None:
    report = monthly_report(
        {
            "profile": {"aadhaar_full": "1234 5678 9012", "pan_full": "ABCDE1234F"},
            "records": [{"id": "src_1", "risk_level": "critical", "risk_score": 90, "category": "aadhaar_exposure", "title": "1234 5678 9012"}],
        },
        redacted=True,
    )

    assert "1234 5678 9012" not in report
    assert "ABCDE1234F" not in report
    assert "XXXX-XXXX-9012" in report
