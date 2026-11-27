from typing import Any, Dict, List

CATEGORY_DEFAULT_TECHNIQUES: Dict[str, List[Dict[str, str]]] = {
    "Ransomware": [
        {
            "technique_id": "T1486",
            "name": "Data Encrypted for Impact",
            "tactic": "Impact",
            "mitigation": "Isolate affected host from SMB/network shares and verify immutable offline backups.",
        },
        {
            "technique_id": "T1490",
            "name": "Inhibit System Recovery",
            "tactic": "Impact",
            "mitigation": "Audit shadow copy deletion commands and restrict administrative volume recovery privileges.",
        },
    ],
    "Command_and_Control": [
        {
            "technique_id": "T1071.001",
            "name": "Application Layer Protocol: Web Protocols",
            "tactic": "Command and Control",
            "mitigation": "Block destination IP/domain at perimeter firewall and inspect outbound TLS/HTTP proxy logs.",
        },
        {
            "technique_id": "T1573",
            "name": "Encrypted Channel",
            "tactic": "Command and Control",
            "mitigation": "Enforce SSL/TLS inspection and terminate unauthorized non-standard outbound ports.",
        },
    ],
    "Vulnerability_Exploit": [
        {
            "technique_id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
            "mitigation": "Apply emergency vendor security patch and enable virtual patching rules on WAF.",
        },
    ],
    "Credential_Harvesting": [
        {
            "technique_id": "T1003.001",
            "name": "OS Credential Dumping: LSASS Memory",
            "tactic": "Credential Access",
            "mitigation": "Enable Credential Guard, force password resets for exposed accounts, and revoke active sessions.",
        },
    ],
    "Phishing": [
        {
            "technique_id": "T1566.001",
            "name": "Phishing: Spearphishing Attachment",
            "tactic": "Initial Access",
            "mitigation": "Purge matching message IDs across mail tenants and block sender domain/hashes.",
        },
    ],
    "Benign_Operational": [],
}

KEYWORD_TECHNIQUE_RULES: List[Dict[str, str]] = [
    {
        "keyword": "powershell",
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "mitigation": "Enforce Constrained Language Mode and review Script Block Logging events.",
    },
    {
        "keyword": "dns",
        "technique_id": "T1071.004",
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "mitigation": "Sinkhole suspicious external domains and block direct outbound DNS bypassing internal resolvers.",
    },
    {
        "keyword": "kerberoasting",
        "technique_id": "T1558.003",
        "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "tactic": "Credential Access",
        "mitigation": "Enforce AES encryption for service tickets and rotate service account credentials.",
    },
    {
        "keyword": "ntds.dit",
        "technique_id": "T1003.003",
        "name": "OS Credential Dumping: NTDS",
        "tactic": "Credential Access",
        "mitigation": "Audit Domain Controller Volume Shadow Copy activity and rotate KRBTGT twice.",
    },
    {
        "keyword": "certutil",
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "mitigation": "Restrict living-off-the-land binary network access via application control policies.",
    },
    {
        "keyword": "smb",
        "technique_id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "mitigation": "Segment east-west SMB traffic and disable administrative share access for standard accounts.",
    },
]


def map_mitre_techniques(category: str, log_text: str) -> List[Dict[str, Any]]:
    if category == "Benign_Operational":
        return []

    mapped: Dict[str, Dict[str, Any]] = {}

    for item in CATEGORY_DEFAULT_TECHNIQUES.get(category, []):
        mapped[item["technique_id"]] = dict(item)

    lowered_text = (log_text or "").lower()
    for rule in KEYWORD_TECHNIQUE_RULES:
        if rule["keyword"] in lowered_text and rule["technique_id"] not in mapped:
            mapped[rule["technique_id"]] = {
                "technique_id": rule["technique_id"],
                "name": rule["name"],
                "tactic": rule["tactic"],
                "mitigation": rule["mitigation"],
            }

    return list(mapped.values())
