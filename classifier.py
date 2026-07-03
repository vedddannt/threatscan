"""
classifier.py — ThreatScan

Evidence-first LLM threat classifier with MITRE ATT&CK mapping.
The model MUST cite evidence before classifying — this is the core
design choice that reduces false positives vs direct classification.
"""
from __future__ import annotations
import json, os
from dataclasses import dataclass
from openai import OpenAI

client = OpenAI()

ATTACK_CATEGORIES = [
    "ARP Spoofing", "SQL Injection", "DDoS", "Phishing",
    "Lateral Movement", "Data Exfiltration", "Ransomware", "Privilege Escalation"
]

MITRE_MAP = {
    "ARP Spoofing": "T1557.002",
    "SQL Injection": "T1190",
    "DDoS": "T1498",
    "Phishing": "T1566",
    "Lateral Movement": "T1021",
    "Data Exfiltration": "T1048",
    "Ransomware": "T1486",
    "Privilege Escalation": "T1068",
}

SYSTEM_PROMPT = f"""You are a SOC analyst. Analyse the network log for security threats.

CRITICAL: You MUST follow this exact format:
1. EVIDENCE: Quote the specific text that indicates a threat
2. REASONING: Explain what this evidence means
3. CLASSIFICATION: One of {ATTACK_CATEGORIES} or 'Normal Traffic'
4. CONFIDENCE: Score from 0.0 to 1.0
5. SEVERITY: CRITICAL / HIGH / MEDIUM / LOW / NONE

Do not classify without citing evidence first."""


@dataclass
class ThreatResult:
    evidence: str
    reasoning: str
    classification: str
    confidence: float
    severity: str
    mitre_technique: str | None


def classify(log_entry: str) -> ThreatResult:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Network log:\n{log_entry}"},
        ],
        response_format={"type": "json_object"},
        max_tokens=600,
    )
    data = json.loads(response.choices[0].message.content)
    classification = data.get("CLASSIFICATION", "Unknown")
    return ThreatResult(
        evidence=data.get("EVIDENCE", ""),
        reasoning=data.get("REASONING", ""),
        classification=classification,
        confidence=float(data.get("CONFIDENCE", 0.5)),
        severity=data.get("SEVERITY", "MEDIUM"),
        mitre_technique=MITRE_MAP.get(classification),
    )
