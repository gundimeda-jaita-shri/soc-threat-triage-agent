from typing import Dict, List


SAMPLE_ALERTS: List[Dict[str, str]] = [
    {
        "id": "INC-2026-1041",
        "label": "Ransomware — Shadow Copy Deletion & Cobalt Strike C2",
        "category": "Ransomware",
        "log_text": (
            "EDR Critical Alert on HOST-FIN-09: Process vssadmin.exe delete shadows /all /quiet spawned by "
            "encoded PowerShell payload (SHA256: 4a8f9b2c1d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a). "
            "Subsequent SMB lateral movement detected toward DC-01 followed by encrypted outbound HTTPS beacon "
            "to 185[.]220[.]101[.]42 and hxxps://cdn-update-sync[.]net/stage2/payload.bin."
        ),
    },
    {
        "id": "INC-2026-1042",
        "label": "Exploitation — Public Web Server RCE via CVE-2021-44228",
        "category": "Exploitation",
        "log_text": (
            "WAF & IDS Perimeter Alert on DMZ-WEB-02: Inbound JNDI LDAP lookup string detected in User-Agent header "
            "attempting remote code execution exploiting CVE-2021-44228 from source IP 91[.]241[.]19[.]84. "
            "Child process /bin/sh spawned under tomcat9 service establishing reverse shell to 45[.]133[.]1[.]99."
        ),
    },
    {
        "id": "INC-2026-1043",
        "label": "Credential Access — LSASS Memory Dump & Kerberoasting",
        "category": "Credential_Access",
        "log_text": (
            "Sysmon Event ID 10 on WKSTN-EXEC-14: Unsigned binary rundll32.exe accessed lsass.exe with "
            "PROCESS_VM_READ (0x1010) rights to dump NTLM hashes (MD5: 5d41402abc4b2a76b9719d911017c592). "
            "Followed by anomalous TGS-REQ Kerberoasting spike across 42 service principal names."
        ),
    },
    {
        "id": "INC-2026-1044",
        "label": "Data Exfiltration — High-Volume Cloud Staging Archive",
        "category": "Data_Exfiltration",
        "log_text": (
            "DLP & Proxy Alert on SRV-DB-03: Rclone CLI utility compressed 14.8 GB of finance SQL backups into "
            "encrypted 7z archives and initiated sustained outbound TLS transfer to unauthorized storage endpoint "
            "hxxps://s3-mirror-drop[.]org/upload/batch09 (IP: 198[.]51[.]100[.]77)."
        ),
    },
    {
        "id": "INC-2026-1045",
        "label": "Phishing — Spearphishing Macro Dropper & Suspicious Domain",
        "category": "Phishing",
        "log_text": (
            "Secure Email Gateway & Endpoint Alert for user a.sharma@agency.gov: Opened attachment "
            "Invoice_Q4_Reconciliation.xlsm spawning mshta.exe to fetch remote VBS script from "
            "hxxp://gov-portal-verify[.]com/auth/login.php (103[.]21[.]244[.]15)."
        ),
    },
    {
        "id": "INC-2026-1046",
        "label": "Benign Operational — Authorized Nessus Vulnerability Scan",
        "category": "Benign_Operational",
        "log_text": (
            "SIEM Informational Event on SCANNER-OPS-01: Scheduled Nessus enterprise vulnerability assessment "
            "completed across internal VLAN 10.24.0.0/22 under approved change ticket CHG-2026-8812. "
            "All service account authentications verified against baseline."
        ),
    },
]


def get_alert_by_label(label: str) -> Dict[str, str]:
    for alert in SAMPLE_ALERTS:
        if alert["label"] == label:
            return alert
    return SAMPLE_ALERTS[0]