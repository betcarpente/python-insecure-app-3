"""Tests du moteur de triage SCA (triage_engine.py)."""

import io
import json

import pytest

from triage_engine import (
    VulnerabilityAlert,
    evaluate_vulnerability,
    load_trivy_report,
    run_triage_engine,
)


def make_alert(context, cvss, exploitability, severity="HIGH", cve="CVE-0000-0001"):
    return VulnerabilityAlert(
        cve_id=cve,
        package="pkg",
        installed_version="1.0.0",
        asset_name="asset",
        asset_context=context,
        severity=severity,
        cvss_score=cvss,
        exploitability=exploitability,
    )


@pytest.mark.parametrize(
    ("context", "cvss", "exploitability", "score", "priority", "sla"),
    [
        (
            "INTERNET_FACING_CRITICAL",
            10.0,
            "CISA_KEV_EXPLOITED",
            27,
            "P0",
            "< 24 Heures",
        ),
        ("INTERNAL_SENSITIVE", 9.8, "CISA_KEV_EXPLOITED", 18, "P0", "< 24 Heures"),
        ("INTERNAL_SENSITIVE", 9.8, "PUBLIC_POC", 12, "P1", "7 Jours"),
        ("INTERNET_FACING_CRITICAL", 7.4, "NO_KNOWN_EXPLOIT", 6, "P2", "30 Jours"),
        ("INTERNAL_SENSITIVE", 6.1, "NO_KNOWN_EXPLOIT", 2, "P3", "90 Jours"),
        ("INTERNAL_BATCH", 6.5, "NO_KNOWN_EXPLOIT", 1, "P4", "Aucun (Clôturé)"),
        ("INTERNET_FACING_CRITICAL", 9.8, "UNREACHABLE", 0, "P4", "Aucun (Clôturé)"),
    ],
)
def test_score_priority_and_sla(context, cvss, exploitability, score, priority, sla):
    result = evaluate_vulnerability(make_alert(context, cvss, exploitability))
    assert (result.score, result.priority, result.sla) == (score, priority, sla)


def test_cvss_score_takes_precedence_over_label():
    alert = make_alert("INTERNAL_BATCH", 9.1, "NO_KNOWN_EXPLOIT", severity="HIGH")
    assert evaluate_vulnerability(alert).severity_weight == 3
    alert.cvss_score = None
    assert evaluate_vulnerability(alert).severity_weight == 2


def test_unknown_scale_value_is_rejected():
    with pytest.raises(ValueError, match="exploitability"):
        evaluate_vulnerability(make_alert("INTERNAL_BATCH", 5.0, "MAYBE"))


def test_run_triage_engine_sorts_by_descending_score():
    alerts = [
        make_alert("INTERNAL_BATCH", 6.5, "NO_KNOWN_EXPLOIT", cve="CVE-LOW"),
        make_alert(
            "INTERNET_FACING_CRITICAL", 10.0, "CISA_KEV_EXPLOITED", cve="CVE-P0"
        ),
        make_alert("INTERNET_FACING_CRITICAL", 7.4, "NO_KNOWN_EXPLOIT", cve="CVE-P2"),
    ]
    output = io.StringIO()
    results = run_triage_engine(alerts, output=output)
    assert [r.alert.cve_id for r in results] == ["CVE-P0", "CVE-P2", "CVE-LOW"]
    assert "P0=1 | P1=0 | P2=1 | P3=0 | P4=1" in output.getvalue()


def test_load_trivy_json_with_kev_and_override(tmp_path):
    report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-43804",
                        "PkgName": "urllib3",
                        "InstalledVersion": "1.26.5",
                        "Severity": "HIGH",
                        "SeveritySource": "ghsa",
                        "CVSS": {
                            "ghsa": {"V3Score": 5.9, "V40Score": 7.4},
                            "nvd": {"V3Score": 8.1},
                        },
                    },
                    {
                        "VulnerabilityID": "CVE-2021-44228",
                        "PkgName": "log4j-core",
                        "InstalledVersion": "2.14.1",
                        "Severity": "CRITICAL",
                        "CVSS": {"nvd": {"V3Score": 10.0}},
                    },
                    {
                        "VulnerabilityID": "CVE-2023-35116",
                        "PkgName": "jackson-databind",
                        "InstalledVersion": "2.14.0",
                        "Severity": "CRITICAL",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    },
                ]
            }
        ],
    }
    path = tmp_path / "trivy-report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    overrides = {
        "CVE-2021-44228": "PUBLIC_POC",
        "CVE-2023-35116": {
            "exploitability": "UNREACHABLE",
            "justification": "Non appelé.",
        },
    }

    alerts = load_trivy_report(
        path,
        "app",
        "INTERNET_FACING_CRITICAL",
        {"CVE-2021-44228", "CVE-2023-35116"},
        overrides,
    )
    by_cve = {a.cve_id: evaluate_vulnerability(a) for a in alerts}

    assert by_cve["CVE-2023-43804"].alert.cvss_score == 7.4
    assert by_cve["CVE-2023-43804"].priority == "P2"
    assert by_cve["CVE-2021-44228"].alert.exploitability == "CISA_KEV_EXPLOITED"
    assert by_cve["CVE-2021-44228"].priority == "P0"
    assert by_cve["CVE-2023-35116"].alert.exploitability == "UNREACHABLE"
    assert by_cve["CVE-2023-35116"].priority == "P4"
    assert by_cve["CVE-2023-35116"].alert.justification == "Non appelé."


def test_load_trivy_sarif(tmp_path):
    report = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "CVE-2025-66418",
                                "properties": {"security-severity": "8.0"},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2025-66418",
                        "message": {
                            "text": "Package: urllib3\nInstalled Version: 1.26.5\n"
                            "Vulnerability CVE-2025-66418\nSeverity: HIGH\n"
                            "Fixed Version: 2.6.0"
                        },
                    }
                ],
            }
        ]
    }
    path = tmp_path / "trivy-results.sarif"
    path.write_text(json.dumps(report), encoding="utf-8")

    (alert,) = load_trivy_report(path, "app", "INTERNET_FACING_CRITICAL")

    assert (alert.package, alert.installed_version) == ("urllib3", "1.26.5")
    assert (alert.severity, alert.cvss_score) == ("HIGH", 8.0)
    assert evaluate_vulnerability(alert).priority == "P2"
