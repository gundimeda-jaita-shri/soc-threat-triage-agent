import csv
import random
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_PATH = BASE_DIR / "data" / "sample_threats.csv"

SAMPLES = [
    ("Ransomware", "High", "Volume shadow copies deleted via vssadmin.exe followed by rapid encryption of shared network drives with .locked extension."),
    ("Ransomware", "High", "Suspicious PowerShell execution spawning cipher.exe and dropping ransom note README_RESTORE.txt across file server."),
    ("Ransomware", "High", "Endpoint detection alert: unauthorized modification of boot configuration data and mass file renaming on finance workstation."),
    ("Ransomware", "High", "Outbound SMB lateral movement detected from compromised host 10.24.18.92 preceding automated backup service termination."),
    ("Ransomware", "High", "Process hollowing observed in lsass.exe followed by encrypted archive staging and Tor proxy initialization."),
    ("Command_and_Control", "High", "Periodic HTTPS beaconing every 60 seconds to uncategorized external host 185.220.101.42 over non-standard port 8443."),
    ("Command_and_Control", "High", "DNS tunneling detected with high-entropy subdomain queries directed toward ns1.c2-relay-node.xyz."),
    ("Command_and_Control", "High", "Cobalt Strike beacon signature matched in memory of svchost.exe communicating with http://198.51.100.77/update.bin."),
    ("Command_and_Control", "Medium", "Anomalous outbound SSH session initiated from internal database server to external IP 203.0.113.88."),
    ("Command_and_Control", "High", "Encoded base64 payload retrieved from hxxp://dropper-cdn[.]top/stage2.ps1 via living-off-the-land binary certutil.exe."),
    ("Vulnerability_Exploit", "High", "Inbound HTTP POST request containing JNDI lookup payload targeting Apache Log4j vulnerability CVE-2021-44228."),
    ("Vulnerability_Exploit", "High", "Unauthenticated remote code execution attempt detected against perimeter VPN appliance matching CVE-2024-3400."),
    ("Vulnerability_Exploit", "High", "SQL injection union select sequence observed in web application firewall logs targeting authentication endpoint."),
    ("Vulnerability_Exploit", "Medium", "Directory traversal attempt using encoded path sequences against legacy internal portal."),
    ("Vulnerability_Exploit", "High", "Buffer overflow shellcode pattern identified in incoming SMBv1 traffic from external scanner."),
    ("Credential_Harvesting", "High", "LSASS memory dump attempt detected using rundll32.exe and comsvcs.dll MiniDump function."),
    ("Credential_Harvesting", "High", "Kerberoasting activity identified: spike in TGS service ticket requests with RC4 encryption from single user account."),
    ("Credential_Harvesting", "Medium", "Multiple failed LDAP bind attempts across 45 domain accounts indicating password spraying attack."),
    ("Credential_Harvesting", "High", "Unauthorized export of NTDS.dit Active Directory database file initiated on domain controller."),
    ("Credential_Harvesting", "Medium", "Browser credential store sqlite database accessed by unsigned binary in user AppData directory."),
    ("Phishing", "Medium", "Inbound email with macro-enabled attachment Invoice_2026.xlsm attempting to spawn cmd.exe upon opening."),
    ("Phishing", "Medium", "User reported credential harvesting link hxxps://sso-portal-verify[.]biz/login mimicking corporate identity provider."),
    ("Phishing", "Medium", "SPF and DMARC authentication failure on executive impersonation email requesting urgent wire transfer."),
    ("Phishing", "Low", "Bulk unsolicited marketing message containing tracking pixel quarantined by mail gateway."),
    ("Phishing", "Medium", "HTML smuggling attachment detected delivering password-protected ZIP archive to human resources mailbox."),
    ("Benign_Operational", "Low", "Scheduled vulnerability scanner Nessus authorized sweep completed across internal subnet 10.10.0.0/16."),
    ("Benign_Operational", "Low", "Routine Windows Update service downloaded signed cumulative patch from official Microsoft CDN."),
    ("Benign_Operational", "Low", "Automated nightly database backup job transferred encrypted snapshot to internal storage array."),
    ("Benign_Operational", "Low", "Administrator executed standard gpupdate /force command during scheduled maintenance window."),
    ("Benign_Operational", "Low", "Monitoring agent heartbeat check returned HTTP 200 OK from internal health endpoint."),
]


def build_dataset(rows_per_template: int = 8, seed: int = 42) -> None:
    random.seed(seed)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    records = []
    for idx in range(rows_per_template):
        for category, severity, description in SAMPLES:
            variant_text = f"[Alert-{idx + 100}] {description}"
            records.append(
                {
                    "alert_id": f"SOC-{len(records) + 1001}",
                    "category": category,
                    "severity": severity,
                    "log_text": variant_text,
                }
            )

    random.shuffle(records)

    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["alert_id", "category", "severity", "log_text"])
        writer.writeheader()
        writer.writerows(records)

    print(f"Generated {len(records)} labeled SOC threat records at {OUTPUT_PATH}")


if __name__ == "__main__":
    build_dataset()