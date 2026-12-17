import json

from sshdaudit.checks import audit
from sshdaudit.cli import main
from sshdaudit.parser import parse
from sshdaudit.report import to_markdown, to_sarif


def test_exit_codes(examples, tmp_path, capsys):
    assert main([str(examples / "hardened_sshd_config")]) == 0
    assert main([str(examples / "legacy_sshd_config")]) == 1
    assert main([str(tmp_path / "missing")]) == 2
    assert "sshdaudit:" in capsys.readouterr().err


def test_fail_on_and_min_score(examples):
    bastion = str(examples / "sshd_T_bastion.txt")
    assert main([bastion, "--fail-on", "critical"]) == 0
    assert main([bastion, "--fail-on", "critical", "--min-score", "90"]) == 1


def test_json_output_and_fix_snippet_file(examples, tmp_path, capsys):
    snip = tmp_path / "00-hardening.conf"
    main([str(examples / "legacy_sshd_config"), "--format", "json", "--fix-snippet", str(snip)])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["grade"] == "F"
    assert snip.read_text().startswith("# Hardening drop-in")


def test_sarif_structure(examples):
    res = audit(parse(examples / "legacy_sshd_config"))
    sarif = json.loads(to_sarif([res]))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "sshdaudit"
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning", "note"}
    assert "error" in levels
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
    assert any(u.endswith("legacy_sshd_config") for u in uris)


def test_markdown_summary_for_several_configs(examples):
    results = [audit(parse(examples / n)) for n in ("hardened_sshd_config", "legacy_sshd_config")]
    md = to_markdown(results)
    assert "| " in md and "F" in md and "A" in md
