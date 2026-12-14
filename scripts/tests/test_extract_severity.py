"""Tests for extract_severity in sync_vulns.py (#3)."""

import pytest

from sync_vulns import extract_severity


def _cvss(kind: str, vector: str) -> dict:
    return {"severity": [{"type": kind, "score": vector}]}


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        # 9.8: network-exploitable, no privileges, full impact.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical"),
        # 7.5: network, high availability impact only.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "high"),
        # 5.3: network, low confidentiality impact.
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "medium"),
        # 3.8: physical access with high confidentiality impact.
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:H/I:N/A:N", "low"),
    ],
)
def test_cvss_v3_is_rated_by_its_base_score(vector, expected):
    assert extract_severity(_cvss("CVSS_V3", vector)) == expected


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "critical"),
        ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "low"),
    ],
)
def test_cvss_v4_is_rated_by_its_base_score(vector, expected):
    assert extract_severity(_cvss("CVSS_V4", vector)) == expected


def test_v4_is_preferred_over_v3():
    vuln = {
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:H/I:N/A:N",
            },
            {
                "type": "CVSS_V4",
                "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            },
        ]
    }
    assert extract_severity(vuln) == "critical"


def test_database_specific_severity_is_the_first_fallback():
    vuln = {
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"ecosystem_specific": {"severity": "HIGH"}}],
    }
    assert extract_severity(vuln) == "moderate"


def test_ecosystem_specific_severity_is_the_second_fallback():
    vuln = {"affected": [{"ecosystem_specific": {"severity": "HIGH"}}]}
    assert extract_severity(vuln) == "high"


@pytest.mark.parametrize(
    "vector",
    [
        "not a vector",
        "CVSS:3.1/AV:N",
        # A score of 0.0 carries no rating, so the fallbacks decide.
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    ],
)
def test_an_unusable_vector_falls_back(vector):
    vuln = {**_cvss("CVSS_V3", vector), "database_specific": {"severity": "LOW"}}
    assert extract_severity(vuln) == "low"


def test_no_severity_at_all():
    assert extract_severity({"id": "OSV-2026-1"}) is None
    assert extract_severity({"severity": [], "affected": [{}]}) is None
