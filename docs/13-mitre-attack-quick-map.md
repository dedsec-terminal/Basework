# 13 - MITRE ATT&CK Quick Map

Cross-reference index of every ATT&CK technique cited in this repository, organized by tactic.

> **Note on versioning:** Technique IDs use the current sub-technique numbering introduced in ATT&CK v7. Legacy IDs (e.g., T1085 for Rundll32, T1086 for PowerShell) are deprecated. This table reflects IDs verified in August 2026.

---

## Fundamentals
The MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) framework is a globally accessible knowledge base of adversary tactics and techniques based on real-world observations. It provides a structured taxonomy for understanding and describing cyber adversary behavior.

---

## Initial Access

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1566 | Phishing | doc 14 |
| T1566.001 | Phishing: Spearphishing Attachment | doc 06 |

---

## Execution

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1059.001 | Command and Scripting Interpreter: PowerShell | docs 06, 07 |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | doc 06 |
| T1047 | Windows Management Instrumentation | docs 04, 06 |
| T1218.002 | System Binary Proxy Execution: Control Panel | docs 03, 06 |
| T1218.005 | System Binary Proxy Execution: Mshta | docs 03, 06 |
| T1218.010 | System Binary Proxy Execution: Regsvr32 | doc 06 |
| T1218.011 | System Binary Proxy Execution: Rundll32 | docs 03, 06 |
| T1620 | Reflective Code Loading | docs 04, 05 |
| T1053 | Scheduled Task/Job | doc 16 |

---

## Persistence

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | docs 06, 10 |
| T1547.009 | Boot or Logon Autostart Execution: Shortcut Modification | docs 03, 06 |
| T1197 | BITS Jobs | doc 06 |
| T1546.003 | Event Triggered Execution: Windows Management Instrumentation Event Subscription | doc 08 |
| T1053 | Scheduled Task/Job | doc 16 |

---

## Privilege Escalation

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1548.001 | Abuse Elevation Control Mechanism: Setuid and Setgid | doc 01 |
| T1134.004 | Access Token Manipulation: Parent PID Spoofing | docs 05, 06 |
| T1053 | Scheduled Task/Job | doc 16 |

---

## Defense Evasion

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1036 | Masquerading | docs 03, 06 |
| T1055 | Process Injection | docs 04, 05 |
| T1055.001 | Process Injection: Dynamic-link Library Injection | docs 04, 05 |
| T1055.003 | Process Injection: Thread Execution Hijacking | docs 04, 05 |
| T1055.004 | Process Injection: Asynchronous Procedure Call | docs 04, 05 |
| T1055.012 | Process Injection: Process Hollowing | docs 04, 05 |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | doc 07 |
| T1574.001 | Hijack Execution Flow: DLL Search Order Hijacking | doc 04 |
| T1574.002 | Hijack Execution Flow: DLL Side-Loading | docs 04, 06 |

---

## Credential Access

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1140 | Deobfuscate/Decode Files or Information | doc 06 |

---

## Discovery

No techniques from this repository are currently mapped to the Discovery tactic.

---

## Lateral Movement

No techniques from this repository are currently mapped to the Lateral Movement tactic.

---

## Command and Control

| Technique ID | Technique Name | Referenced In |
|--------------|----------------|---------------|
| T1105 | Ingress Tool Transfer | doc 06 |
| T1197 | BITS Jobs | doc 06 |

> **Placement note for T1105:** In ATT&CK, T1105 (Ingress Tool Transfer) is categorized under the Command and Control tactic. It appears in this repository primarily in the context of downloading or decoding payloads.

---

## Further Reading
- [MITRE ATT&CK Enterprise Matrix](https://attack.mitre.org/tactics/enterprise/)
- [MITRE ATT&CK Tactics Overview](https://attack.mitre.org/tactics/enterprise/)
