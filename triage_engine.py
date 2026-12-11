#!/usr/bin/env python3
"""Moteur de triage SCA automatisé (TP DevSecOps Partie 8).

Score = Contexte de l'actif (1-3) x Sévérité CVSS (1-3) x Exploitabilité (0-3)
Le score (0 à 27) est classé de P0 à P4 avec le SLA contractuel associé.

Usage :
    python triage_engine.py                          # jeu de données de simulation
    python triage_engine.py trivy-report.json        # rapport Trivy JSON natif
    python triage_engine.py trivy-results.sarif      # rapport Trivy SARIF
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ASSET_CONTEXT_WEIGHTS = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_LABEL_WEIGHTS = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 1}

EXPLOITABILITY_WEIGHTS = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

# (score minimal, priorité, icône, SLA, action attendue), du plus au moins urgent.
PRIORITY_SCALE = (
    (
        18,
        "P0",
        "🚨",
        "< 24 Heures",
        "Déclenchement de l'astreinte, blocage de la CI/CD, "
        "WAF virtuel ou patch d'urgence.",
    ),
    (
        12,
        "P1",
        "🔥",
        "7 Jours",
        "Intégration obligatoire dans le sprint de développement en cours.",
    ),
    (
        6,
        "P2",
        "⚠️",
        "30 Jours",
        "Remédiation planifiée pour la prochaine release logicielle majeure.",
    ),
    (
        2,
        "P3",
        "💤",
        "90 Jours",
        "Traitement lors d'un sprint d'assainissement de dette technique.",
    ),
    (
        0,
        "P4",
        "✅",
        "Aucun (Clôturé)",
        "Faux positif ou composant non atteignable : "
        "ticket archivé avec justification.",
    ),
)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass
class VulnerabilityAlert:
    cve_id: str
    package: str
    installed_version: str
    asset_name: str
    asset_context: str
    severity: str
    cvss_score: float | None
    exploitability: str
    justification: str = ""


@dataclass
class TriageResult:
    alert: VulnerabilityAlert
    context_weight: int
    severity_weight: int
    exploitability_weight: int
    score: int
    priority: str
    icon: str
    sla: str
    action: str


# Jeu de données de simulation (Étape 3.4 du TP). Les contextes et niveaux
# d'exploitabilité sont des hypothèses de scénario, pas un inventaire réel.
SIMULATION_DATASET = [
    VulnerabilityAlert(
        cve_id="CVE-2021-44228",
        package="log4j-core",
        installed_version="2.14.1",
        asset_name="api-paiement",
        asset_context="INTERNET_FACING_CRITICAL",
        severity="CRITICAL",
        cvss_score=10.0,
        exploitability="CISA_KEV_EXPLOITED",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2022-22965",
        package="spring-beans",
        installed_version="5.3.17",
        asset_name="backoffice-credit",
        asset_context="INTERNAL_SENSITIVE",
        severity="CRITICAL",
        cvss_score=9.8,
        exploitability="PUBLIC_POC",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2020-8203",
        package="lodash",
        installed_version="4.17.15",
        asset_name="portail-client",
        asset_context="INTERNET_FACING_CRITICAL",
        severity="HIGH",
        cvss_score=7.4,
        exploitability="NO_KNOWN_EXPLOIT",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2024-22195",
        package="jinja2",
        installed_version="3.0.0",
        asset_name="python-insecure-app",
        asset_context="INTERNET_FACING_CRITICAL",
        severity="MEDIUM",
        cvss_score=5.4,
        exploitability="NO_KNOWN_EXPLOIT",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2023-32681",
        package="requests",
        installed_version="2.25.1",
        asset_name="crm-interne",
        asset_context="INTERNAL_SENSITIVE",
        severity="MEDIUM",
        cvss_score=6.1,
        exploitability="NO_KNOWN_EXPLOIT",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2023-45857",
        package="axios",
        installed_version="1.5.0",
        asset_name="batch-reporting-rh",
        asset_context="INTERNAL_BATCH",
        severity="MEDIUM",
        cvss_score=6.5,
        exploitability="NO_KNOWN_EXPLOIT",
        justification="Batch interne isolé, sans exposition réseau entrante.",
    ),
    VulnerabilityAlert(
        cve_id="CVE-2023-35116",
        package="jackson-databind",
        installed_version="2.14.0",
        asset_name="api-paiement",
        asset_context="INTERNET_FACING_CRITICAL",
        severity="CRITICAL",
        cvss_score=9.8,
        exploitability="UNREACHABLE",
        justification=(
            "Méthode vulnérable jamais appelée dans le graphe d'exécution "
            "(Reachability négative)."
        ),
    ),
]


def _weight(scale: dict[str, int], value: str, field: str) -> int:
    try:
        return scale[value.upper()]
    except KeyError:
        allowed = ", ".join(scale)
        raise ValueError(f"{field} inconnu : {value!r} (valeurs : {allowed})") from None


def severity_weight(alert: VulnerabilityAlert) -> int:
    """Pondère selon la plage CVSS du TP ; le libellé ne sert qu'à défaut de score."""
    if alert.cvss_score is not None:
        if alert.cvss_score >= 9.0:
            return 3
        if alert.cvss_score >= 7.0:
            return 2
        return 1
    return SEVERITY_LABEL_WEIGHTS.get(alert.severity.upper(), 1)


def evaluate_vulnerability(vuln: VulnerabilityAlert) -> TriageResult:
    context = _weight(ASSET_CONTEXT_WEIGHTS, vuln.asset_context, "asset_context")
    severity = severity_weight(vuln)
    exploitability = _weight(
        EXPLOITABILITY_WEIGHTS, vuln.exploitability, "exploitability"
    )
    score = context * severity * exploitability
    for minimum, priority, icon, sla, action in PRIORITY_SCALE:
        if score >= minimum:
            return TriageResult(
                alert=vuln,
                context_weight=context,
                severity_weight=severity,
                exploitability_weight=exploitability,
                score=score,
                priority=priority,
                icon=icon,
                sla=sla,
                action=action,
            )
    raise AssertionError("Le palier P4 (score >= 0) couvre tous les scores.")


def _display_width(text: str) -> int:
    """Largeur affichée en terminal (emojis = 2 colonnes) pour aligner le tableau."""
    width = 0
    for index, char in enumerate(text):
        if char == "\ufe0f" or unicodedata.combining(char):
            continue
        followed_by_emoji_selector = text[index + 1 : index + 2] == "\ufe0f"
        wide = unicodedata.east_asian_width(char) in ("W", "F")
        width += 2 if wide or followed_by_emoji_selector else 1
    return width


def _pad(text: str, width: int) -> str:
    return text + " " * max(width - _display_width(text), 0)


def format_triage_table(results: list[TriageResult]) -> str:
    headers = (
        "CVE",
        "PACKAGE",
        "ACTIF",
        "CVSS",
        "CALCUL",
        "SCORE",
        "PRIORITÉ",
        "SLA",
        "ACTION INDUSTRIELLE",
    )
    rows = [
        (
            r.alert.cve_id,
            f"{r.alert.package}@{r.alert.installed_version}",
            r.alert.asset_name,
            "n/a" if r.alert.cvss_score is None else f"{r.alert.cvss_score:.1f}",
            f"{r.context_weight}x{r.severity_weight}x{r.exploitability_weight}",
            str(r.score),
            f"{r.icon} {r.priority}",
            r.sla,
            r.action,
        )
        for r in results
    ]
    widths = [
        max(_display_width(row[i]) for row in (headers, *rows))
        for i in range(len(headers) - 1)
    ]

    def render(row: tuple[str, ...]) -> str:
        cells = [_pad(cell, widths[i]) for i, cell in enumerate(row[:-1])]
        return " | ".join([*cells, row[-1]])

    lines = [render(headers), *(render(row) for row in rows)]
    rule_width = max(_display_width(line) for line in lines)
    title = "🛡️  MOTEUR DE TRIAGE AUTOMATISÉ DEVSECOPS (SCA RISK ENGINE)"
    return "\n".join(
        [
            "=" * rule_width,
            title,
            "=" * rule_width,
            lines[0],
            "-" * rule_width,
            *lines[1:],
            "=" * rule_width,
        ]
    )


def run_triage_engine(
    alerts: list[VulnerabilityAlert], output=None
) -> list[TriageResult]:
    """Évalue, trie par score décroissant et affiche le tableau de triage."""
    output = output or sys.stdout
    results = sorted(
        (evaluate_vulnerability(alert) for alert in alerts),
        key=lambda r: (-r.score, -(r.alert.cvss_score or 0.0), r.alert.cve_id),
    )
    if not results:
        print("Aucune vulnérabilité à trier.", file=output)
        return results

    print(format_triage_table(results), file=output)
    counts = Counter(r.priority for r in results)
    summary = " | ".join(f"{p}={counts.get(p, 0)}" for _, p, *_ in PRIORITY_SCALE)
    print(f"Synthèse : {summary}", file=output)

    justified = [r for r in results if r.alert.justification]
    if justified:
        print("\nJustifications :", file=output)
        for r in justified:
            print(
                f"  - {r.alert.cve_id} ({r.priority}) : {r.alert.justification}",
                file=output,
            )
    return results


_SARIF_MESSAGE = re.compile(
    r"Package:\s*(?P<package>\S+)\s+Installed Version:\s*(?P<version>\S+)"
)
_SARIF_SEVERITY = re.compile(r"Severity:\s*(?P<severity>[A-Z]+)")


def _cvss_from_trivy(vuln: dict) -> float | None:
    """Score de la source qui a fixé la sévérité Trivy (v4 puis v3), pour rester
    cohérent avec le libellé HIGH/CRITICAL affiché par Trivy."""
    cvss = vuln.get("CVSS") or {}
    sources = [vuln.get("SeveritySource"), "nvd", "ghsa", *cvss]
    for source in sources:
        entry = cvss.get(source) if source else None
        if not entry:
            continue
        for key in ("V40Score", "V3Score"):
            if entry.get(key):
                return float(entry[key])
    return None


def parse_trivy_json(report: dict) -> list[dict]:
    findings = []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            findings.append(
                {
                    "cve_id": vuln["VulnerabilityID"],
                    "package": vuln.get("PkgName", "?"),
                    "installed_version": vuln.get("InstalledVersion", "?"),
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "cvss_score": _cvss_from_trivy(vuln),
                }
            )
    return findings


def parse_trivy_sarif(report: dict) -> list[dict]:
    findings = []
    for run in report.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = {rule.get("id"): rule for rule in driver.get("rules") or []}
        for result in run.get("results") or []:
            rule_id = result.get("ruleId", "")
            properties = rules.get(rule_id, {}).get("properties") or {}
            text = (result.get("message") or {}).get("text", "")
            package_match = _SARIF_MESSAGE.search(text)
            severity_match = _SARIF_SEVERITY.search(text)
            score = properties.get("security-severity")
            findings.append(
                {
                    "cve_id": rule_id,
                    "package": package_match["package"] if package_match else "?",
                    "installed_version": (
                        package_match["version"] if package_match else "?"
                    ),
                    "severity": (
                        severity_match["severity"] if severity_match else "UNKNOWN"
                    ),
                    "cvss_score": float(score) if score not in (None, "") else None,
                }
            )
    return findings


def load_trivy_report(
    path: str | Path,
    asset_name: str,
    asset_context: str,
    kev_ids: set[str] | None = None,
    overrides: dict | None = None,
) -> list[VulnerabilityAlert]:
    """Convertit un rapport Trivy (JSON natif ou SARIF) en alertes à trier.

    Exploitabilité : UNREACHABLE (surcharge) > CISA KEV > surcharge > NO_KNOWN_EXPLOIT.
    """
    report = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if "runs" in report:
        print(
            "[INFO] SARIF : un seul score par CVE (CVSS v3, ou valeur par défaut "
            "Trivy si seul le v4 existe). Préférez le JSON natif (--format json).",
            file=sys.stderr,
        )
        findings = parse_trivy_sarif(report)
    elif "Results" in report or "SchemaVersion" in report:
        findings = parse_trivy_json(report)
    else:
        raise ValueError(f"{path} n'est ni un rapport Trivy JSON ni un SARIF.")

    kev_ids = kev_ids or set()
    overrides = overrides or {}
    alerts: list[VulnerabilityAlert] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        key = (finding["cve_id"], finding["package"], finding["installed_version"])
        if key in seen:
            continue
        seen.add(key)

        override = overrides.get(finding["cve_id"]) or {}
        if isinstance(override, str):
            override = {"exploitability": override}
        exploitability = override.get("exploitability", "NO_KNOWN_EXPLOIT").upper()
        justification = override.get("justification", "")
        # Une non-atteignabilité démontrée prime ; sinon on garde le niveau le
        # plus élevé, pour qu'un PUBLIC_POC documenté ne masque pas un ajout au KEV.
        if exploitability != "UNREACHABLE" and finding["cve_id"].upper() in kev_ids:
            exploitability = "CISA_KEV_EXPLOITED"

        alerts.append(
            VulnerabilityAlert(
                asset_name=asset_name,
                asset_context=asset_context,
                exploitability=exploitability,
                justification=justification,
                **finding,
            )
        )
    return alerts


def load_cisa_kev(source: str) -> set[str]:
    """Charge les CVE du catalogue CISA KEV depuis une URL HTTPS ou un fichier local."""
    if source.startswith("https://"):
        # Schéma restreint à https:// ci-dessus : pas de file:// ni d'URL arbitraire.
        with urllib.request.urlopen(source, timeout=20) as response:  # nosec B310
            catalog = json.load(response)
    else:
        catalog = json.loads(Path(source).read_text(encoding="utf-8-sig"))
    return {entry["cveID"].upper() for entry in catalog.get("vulnerabilities", [])}


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Triage SCA P0-P4 : Contexte x Sévérité CVSS x Exploitabilité."
    )
    parser.add_argument(
        "report",
        nargs="?",
        help="Rapport Trivy (JSON natif ou SARIF). Sans argument : jeu de simulation.",
    )
    parser.add_argument("--asset-name", default="python-insecure-app")
    parser.add_argument(
        "--asset-context",
        default="INTERNET_FACING_CRITICAL",
        choices=list(ASSET_CONTEXT_WEIGHTS),
        help="Contexte d'exposition de l'actif scanné (défaut : API FastAPI publique).",
    )
    parser.add_argument(
        "--kev",
        default=CISA_KEV_URL,
        help="Catalogue CISA KEV : URL HTTPS ou fichier JSON local.",
    )
    parser.add_argument(
        "--no-kev", action="store_true", help="Ne pas consulter le catalogue CISA KEV."
    )
    parser.add_argument(
        "--overrides",
        help=(
            'JSON {"CVE-ID": "UNREACHABLE"} ou '
            '{"CVE-ID": {"exploitability": "...", "justification": "..."}}.'
        ),
    )
    parser.add_argument(
        "--fail-on",
        choices=[priority for _, priority, *_ in PRIORITY_SCALE],
        help="Code de sortie 1 si une alerte atteint cette priorité ou plus urgente.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = _parse_args(argv)

    if args.report:
        kev_ids: set[str] = set()
        if not args.no_kev:
            try:
                kev_ids = load_cisa_kev(args.kev)
            except (OSError, ValueError) as error:
                print(
                    f"[WARN] Catalogue CISA KEV indisponible ({error}) : "
                    "exploitabilité par défaut NO_KNOWN_EXPLOIT.",
                    file=sys.stderr,
                )
        overrides = (
            json.loads(Path(args.overrides).read_text(encoding="utf-8-sig"))
            if args.overrides
            else {}
        )
        alerts = load_trivy_report(
            args.report, args.asset_name, args.asset_context, kev_ids, overrides
        )
    else:
        alerts = SIMULATION_DATASET

    results = run_triage_engine(alerts)

    if args.fail_on:
        threshold = int(args.fail_on[1])
        if any(int(r.priority[1]) <= threshold for r in results):
            print(f"\n❌ Quality Gate : alerte(s) {args.fail_on} ou plus urgente(s).")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
