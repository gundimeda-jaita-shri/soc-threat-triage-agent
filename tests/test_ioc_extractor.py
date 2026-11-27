from src.ioc_extractor import count_total_iocs, extract_iocs


def test_extract_standard_iocs():
    sample_log = (
        "Alert: Outbound C2 connection to 185.220.101.42 via http://malicious-c2.xyz/payload.exe "
        "exploiting CVE-2024-3094. File SHA256: "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    result = extract_iocs(sample_log)

    assert "185.220.101.42" in result["ipv4"]
    assert "malicious-c2.xyz" in result["domains"]
    assert "http://malicious-c2.xyz/payload.exe" in result["urls"]
    assert "CVE-2024-3094" in result["cves"]
    assert len(result["sha256"]) == 1
    assert count_total_iocs(result) == 5


def test_extract_defanged_and_reject_invalid_ipv4():
    defanged_log = (
        "Phishing email delivered link hxxps://login-verify[.]biz/auth "
        "from relay 999.888.777.666 and 10[.]10[.]14[.]5"
    )
    result = extract_iocs(defanged_log)

    assert result["ipv4"] == ["10.10.14.5"]
    assert "999.888.777.666" not in result["ipv4"]
    assert "https://login-verify.biz/auth" in result["urls"]
    assert "login-verify.biz" in result["domains"]


def test_extract_empty_input():
    result = extract_iocs("")
    assert count_total_iocs(result) == 0