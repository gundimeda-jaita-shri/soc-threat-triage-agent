from src.mitre_mapper import map_mitre_techniques


def test_map_ransomware_with_keyword_enrichment():
    log = "Suspicious PowerShell execution and outbound SMB lateral movement preceding volume encryption."
    techniques = map_mitre_techniques("Ransomware", log)
    ids = {item["technique_id"] for item in techniques}

    assert "T1486" in ids
    assert "T1490" in ids
    assert "T1059.001" in ids
    assert "T1021.002" in ids


def test_map_benign_returns_empty():
    log = "Routine PowerShell administrative script executed during approved maintenance window."
    techniques = map_mitre_techniques("Benign_Operational", log)

    assert techniques == []


def test_map_deduplicates_techniques():
    log = "Credential dumping attempt targeting NTDS.dit on domain controller."
    techniques = map_mitre_techniques("Credential_Harvesting", log)
    ids = [item["technique_id"] for item in techniques]

    assert len(ids) == len(set(ids))
    assert "T1003.001" in ids
    assert "T1003.003" in ids