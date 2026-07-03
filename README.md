# ThreatScan — LLM-Powered SOC Threat Classifier

> Paste a network log. Get a chain-of-thought threat analysis with MITRE ATT&CK mapping in seconds.

## What it does

ThreatScan classifies network security events across 8 attack categories using an evidence-first LLM architecture — the model must cite its source before classifying, significantly reducing false positives compared to direct classification.

## Attack Categories

| Category | MITRE Technique | Example Signal |
|---|---|---|
| ARP Spoofing | T1557.002 | Gratuitous ARP flood, MAC conflicts |
| SQL Injection | T1190 | `UNION SELECT`, `information_schema` in logs |
| DDoS | T1498 | Packet rate spike >10K/sec |
| Phishing | T1566 | Suspicious domains, credential harvesting URLs |
| Lateral Movement | T1021 | Unusual internal SSH/RDP patterns |
| Data Exfiltration | T1048 | DNS query entropy spike, large outbound transfers |
| Ransomware | T1486 | `vssadmin`, shadow copy deletion, mass encryption |
| Privilege Escalation | T1068 | Unexpected sudo/admin commands |

## Architecture

```
Network Log → Evidence Extractor → LLM Classifier → MITRE Mapper → CVE Cross-Reference → Report
```

**Key design choice — Evidence-First Prompting:**
```python
system_prompt = """
You MUST cite specific evidence from the log before classifying.
Format: EVIDENCE: [exact quote] → CLASSIFICATION: [attack type] → CONFIDENCE: [0-1]
"""
```
This prevents the model from pattern-matching on surface features — it has to show its work.

## Tech Stack

- **LangChain** — prompt management and chain composition
- **GPT-4o** — classification with chain-of-thought reasoning
- **Scapy** — live packet capture and feature extraction
- **ChromaDB + RAG** — 15,000 CVE knowledge base for cross-referencing
- **PostgreSQL** — alert history and threat timeline storage

## Setup

```bash
git clone https://github.com/vedantkamble/threatscan
cd threatscan
pip install -r requirements.txt
cp .env.example .env
python app.py
```

## What I learned

Evidence-first prompting was the key insight. When I tested direct classification ("what attack is this?") vs evidence-first ("cite the evidence, then classify"), the false positive rate dropped significantly. The model is much harder to fool with ambiguous logs when it has to commit to evidence first.
