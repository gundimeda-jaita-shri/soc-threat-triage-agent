import ipaddress
import re
from typing import Dict, List

IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|ru|cn|xyz|top|info|biz)\b",
    re.IGNORECASE,
)
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def normalize_defanged_text(text: str) -> str:
    normalized = text.replace("[.]", ".").replace("(.)", ".")
    normalized = re.sub(r"hxxps://", "https://", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"hxxp://", "http://", normalized, flags=re.IGNORECASE)
    normalized = normalized.replace("[:]", ":")
    return normalized


def _dedupe(items: List[str]) -> List[str]:
    return sorted(list(set(items)))


def _filter_valid_ipv4(candidates: List[str]) -> List[str]:
    valid_ips: List[str] = []
    for candidate in candidates:
        try:
            ip_obj = ipaddress.IPv4Address(candidate)
            valid_ips.append(str(ip_obj))
        except ValueError:
            continue
    return _dedupe(valid_ips)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    if not text:
        return {
            "ipv4": [],
            "domains": [],
            "urls": [],
            "md5": [],
            "sha256": [],
            "cves": [],
        }

    clean_text = normalize_defanged_text(text)

    return {
        "ipv4": _filter_valid_ipv4(IPV4_PATTERN.findall(clean_text)),
        "domains": _dedupe(DOMAIN_PATTERN.findall(clean_text)),
        "urls": _dedupe(URL_PATTERN.findall(clean_text)),
        "md5": _dedupe(MD5_PATTERN.findall(clean_text)),
        "sha256": _dedupe(SHA256_PATTERN.findall(clean_text)),
        "cves": _dedupe([c.upper() for c in CVE_PATTERN.findall(clean_text)]),
    }


def count_total_iocs(iocs: Dict[str, List[str]]) -> int:
    return sum(len(values) for values in iocs.values())