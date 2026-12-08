import ipaddress
from datetime import date, timedelta
from types import SimpleNamespace

import pytest

from vapt import scope
from vapt.blocklist import blocked_rule

PUBLIC = lambda host: [ipaddress.ip_address("93.184.216.34")]  # noqa: E731
NO_REVERSE = lambda host: []  # noqa: E731


def auth(pattern, method="dns-txt", verified=True, days=30, aid=1):
    return SimpleNamespace(id=aid, host_pattern=pattern, method=method, verified=verified,
                           valid_from=date.today() - timedelta(days=1), valid_until=date.today() + timedelta(days=days))


def check(url, auths=(), allow_local=False, resolve=PUBLIC, reverse=NO_REVERSE):
    return scope.check_active_target(url, list(auths), allow_local=allow_local, resolve=resolve, reverse=reverse)


@pytest.mark.parametrize("host", [
    "uidai.gov.in", "www.india.gov.in", "x.nic.in", "army.mil.in", "sbi.bank.in", "netbanking.hdfc.bank.in",
    "retail.onlinesbi.sbi", "netbanking.hdfcbank.com", "www.rbi.org.in", "npci.org.in", "www.irctc.co.in",
    "ongcindia.com", "www.gov.uk", "www.whitehouse.gov", "ministry.go.jp", "WWW.NSEINDIA.COM.", "licindia.in",
])
def test_blocklist_hits(host):
    assert blocked_rule(host)


@pytest.mark.parametrize("host", ["example.com", "dpdpindia.in", "vapt.dpdpindia.in", "golang.org",
                                  "notongcindia.com", "bank.example.in", "localhost"])
def test_blocklist_misses(host):
    assert blocked_rule(host) is None


def test_block_beats_any_authorisation():
    d = check("https://uidai.gov.in/", [auth("uidai.gov.in", method="letter")])
    assert not d.allowed and "permanent block list" in d.reason


def test_block_follows_cname_and_ptr():
    d = check("https://innocent.example.com/", [auth("innocent.example.com")],
              reverse=lambda h: ["onlinesbi.sbi"])
    assert not d.allowed and "maps to onlinesbi.sbi" in d.reason


def test_requires_authorisation_for_public_hosts():
    assert not check("https://app.example.com/").allowed
    assert check("https://app.example.com/", [auth("app.example.com")]).allowed
    assert check("https://api.example.com/", [auth("*.example.com")]).allowed
    assert not check("https://app.example.com/", [auth("app.example.com", verified=False)]).allowed
    assert not check("https://app.example.com/", [auth("other.example.com")]).allowed


def test_expired_authorisation_is_ignored():
    a = auth("app.example.com", days=-2)
    assert not check("https://app.example.com/", [a]).allowed


def test_local_targets_follow_installation_setting():
    local = lambda h: [ipaddress.ip_address("127.0.0.1")]  # noqa: E731
    assert check("http://localhost:3000/", allow_local=True, resolve=local).allowed
    assert not check("http://localhost:3000/", allow_local=False, resolve=local).allowed
    private = lambda h: [ipaddress.ip_address("10.1.2.3")]  # noqa: E731
    assert not check("http://intranet.corp/", allow_local=False, resolve=private).allowed


def test_metadata_address_always_refused():
    meta = lambda h: [ipaddress.ip_address("169.254.169.254")]  # noqa: E731
    assert not check("http://metadata.example/", allow_local=True, resolve=meta).allowed


def test_rejects_non_http():
    with pytest.raises(scope.ScopeError):
        check("ftp://example.com/")
