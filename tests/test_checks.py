from sshdaudit.checks import _seconds, audit, fix_snippet
from sshdaudit.parser import parse

GOOD = """PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowGroups sshusers
AllowTcpForwarding no
"""


def rules(res):
    return {f.rule: f for f in res.findings}


def run(write, text):
    return audit(parse(write(text)))


def test_hardened_example_scores_a(examples):
    res = audit(parse(examples / "hardened_sshd_config"))
    assert res.findings == []
    assert res.score == 100 and res.grade == "A"


def test_legacy_example_fails(examples):
    res = audit(parse(examples / "legacy_sshd_config"))
    r = rules(res)
    assert res.grade == "F"
    for rule in ("root-login", "weak-ciphers", "weak-macs", "weak-kex", "dsa-hostkey", "shadowed-setting"):
        assert rule in r, rule
    # the cloud-init drop-in turned passwords off before the main file's "yes"
    assert all(not (f.rule == "password-auth" and not f.context) for f in res.findings)


def test_good_baseline_is_clean(write):
    assert run(write, GOOD).findings == []


def test_root_login_and_empty_passwords(write):
    r = rules(run(write, GOOD.replace("PermitRootLogin no", "PermitRootLogin yes") + "PermitEmptyPasswords yes\n"))
    assert r["root-login"].severity == "high"
    assert r["empty-passwords"].severity == "critical"


def test_default_password_auth_is_flagged(write):
    res = run(write, GOOD.replace("PasswordAuthentication no\n", ""))
    f = rules(res)["password-auth"]
    assert f.severity == "high" and f.where == "default"


def test_match_block_password_auth_is_medium_with_context(write):
    res = run(write, GOOD + "Match User deploy\n  PasswordAuthentication yes\n")
    hits = [f for f in res.findings if f.rule == "password-auth"]
    assert len(hits) == 1
    assert hits[0].severity == "medium" and hits[0].context == "Match User deploy"


def test_weak_crypto(write):
    r = rules(run(write, GOOD + "Ciphers aes128-ctr,aes256-cbc\nMACs hmac-sha1\nKexAlgorithms diffie-hellman-group1-sha1\n"))
    assert "aes256-cbc" in r["weak-ciphers"].title
    assert r["weak-macs"].severity == "medium"
    assert r["weak-kex"].severity == "high"


def test_removal_lists_are_not_flagged(write):
    res = run(write, GOOD + "Ciphers -aes256-cbc,3des-cbc\n")
    assert "weak-ciphers" not in rules(res)


def test_limits(write):
    text = (GOOD.replace("MaxAuthTries 3", "MaxAuthTries 10").replace("LoginGraceTime 30", "LoginGraceTime 2m")
            .replace("ClientAliveInterval 300\n", "") + "LogLevel QUIET\nStrictModes no\n")
    r = rules(run(write, text))
    for rule in ("max-auth-tries", "login-grace", "idle-timeout", "log-level", "strict-modes"):
        assert rule in r, rule


def test_time_parsing():
    assert _seconds("2m") == 120
    assert _seconds("1h30m") == 5400
    assert _seconds("45") == 45


def test_shadowed_setting_names_both_lines(write):
    r = rules(run(write, GOOD + "PermitRootLogin yes\n"))
    f = r["shadowed-setting"]
    assert f.severity == "info"
    assert "PermitRootLogin yes is ignored" == f.title
    assert "root-login" not in r


def test_score_and_grade(write):
    res = run(write, GOOD + "PermitEmptyPasswords yes\n")
    assert res.grade == "F"          # any critical is an F
    assert res.score == 70


def test_fix_snippet_contents(examples):
    snippet = fix_snippet([audit(parse(examples / "legacy_sshd_config"))])
    assert snippet.startswith("# Hardening drop-in")
    body = [l for l in snippet.splitlines() if l and not l.startswith("#")]
    keys = [l.split()[0].lower() for l in body]
    assert len(keys) == len(set(keys)), "each keyword once"
    assert "permitrootlogin" in keys and "ciphers" in keys
    assert not any(l.startswith("Remove") for l in body)
