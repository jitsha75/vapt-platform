from vapt.normalize import RawFinding, redact
from vapt.normalize import parsers
from vapt.scanners.runtime import posture_checks


def test_trivy_vuln_and_dedupe_key():
    data = {"Results": [{"Target": "/src/requirements.txt", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2023-30861", "PkgName": "flask", "InstalledVersion": "0.12.2",
        "FixedVersion": "2.2.5", "Severity": "HIGH", "Title": "session cookie", "CweIDs": ["CWE-539"],
        "CVSS": {"nvd": {"V3Score": 7.5}}}]}]}
    [f] = parsers.parse_trivy(data, base="/src")
    assert f.location == "requirements.txt" and f.cvss == 7.5 and f.severity == "high"
    assert f.owasp.startswith("A03")
    twin = RawFinding(category="sca", tool="grype", rule_id="x", title="t", severity="high",
                      cve="CVE-2023-30861", package="flask", installed_version="0.12.2")
    assert twin.fingerprint() == f.fingerprint()


def test_gitleaks_never_stores_plain_secret():
    secret = "abcd" + "efgh1234567890XYZ"
    [f] = parsers.parse_gitleaks([{"RuleID": "generic-api-key", "Description": "Generic", "File": "/s/a.js",
                                   "StartLine": 3, "Secret": secret}], base="/s")
    assert secret not in f.evidence and f.evidence.startswith("abcd")
    assert redact("short") == "*****"


def test_same_weakness_from_two_sast_tools_merges():
    a = RawFinding(category="sast", tool="semgrep", rule_id="r1", title="t", severity="high", cwe="CWE-89",
                   location="app/main.py:20")
    b = RawFinding(category="sast", tool="bandit", rule_id="B608", title="t", severity="medium",
                   cwe="CWE-89", location="app/main.py:20")
    assert a.fingerprint() == b.fingerprint()


def test_zap_alert():
    data = {"site": [{"@name": "http://localhost:3000", "alerts": [{
        "pluginid": "10038", "name": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
        "desc": "<p>CSP missing</p>", "solution": "<p>Set CSP</p>", "cweid": "693",
        "reference": "<p>https://owasp.org/csp</p>",
        "instances": [{"uri": "http://localhost:3000/?a=1", "method": "GET"}]}]}]}
    [f] = parsers.parse_zap(data)
    assert f.severity == "medium" and f.location == "GET http://localhost:3000/" and f.confirmed
    assert f.description == "CSP missing" and f.cwe == "CWE-693"


def test_nuclei_row():
    rows = parsers.load_jsonl('noise\n{"template-id":"git-config","info":{"name":"Git Config Disclosure",'
                              '"severity":"medium","classification":{"cwe-id":["cwe-200"]}},'
                              '"matched-at":"http://localhost:3000/.git/config"}\n')
    [f] = parsers.parse_nuclei(rows)
    assert f.cwe == "CWE-200" and f.owasp.startswith("A01") and f.category == "dast"


def test_posture_checks_flag_dangerous_settings_without_leaking_env():
    attrs = {"Config": {"User": "", "Env": ["DB_PASSWORD=hunter2", "PATH=/bin"]},
             "HostConfig": {"Privileged": True, "CapAdd": ["SYS_ADMIN"], "NetworkMode": "host",
                            "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}},
             "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True}]}
    found = {f.rule_id: f for f in posture_checks(attrs, "web")}
    assert found["CIS-5.4"].severity == "critical"
    assert "CIS-4.1" in found and "CIS-5.3" in found and "CIS-5.9" in found and "CIS-5.13" in found
    assert found["CIS-5.5"].severity == "critical"
    assert "DB_PASSWORD" in found["SEC-ENV"].evidence and "hunter2" not in found["SEC-ENV"].evidence
