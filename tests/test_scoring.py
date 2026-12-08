from vapt.scoring import prioritise


def test_kev_is_always_p1():
    assert prioritise(severity="medium", category="sca", kev=True, cve="CVE-1")[0] == "P1"


def test_high_epss_raises():
    assert prioritise(severity="high", category="sca", epss=0.7, cve="CVE-1")[0] == "P1"


def test_low_epss_lowers_unexposed_high():
    p, reason = prioritise(severity="high", category="sca", epss=0.001, cve="CVE-1")
    assert p == "P3" and "EPSS below 1%" in reason


def test_secret_is_at_least_p2():
    assert prioritise(severity="low", category="secret")[0] == "P2"


def test_confirmed_and_exposed_dast():
    assert prioritise(severity="medium", category="dast", confirmed=True, internet_facing=True)[0] == "P1"


def test_low_criticality_lowers():
    assert prioritise(severity="medium", category="sast", criticality="low")[0] == "P4"


def test_bounds():
    assert prioritise(severity="info", category="iac", criticality="low")[0] == "P4"
    assert prioritise(severity="critical", category="sast", criticality="high")[0] == "P1"
