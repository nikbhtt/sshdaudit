import pytest

from sshdaudit.parser import ParseError, looks_like_sshd_t, parse


def test_first_value_wins_and_duplicate_recorded(write):
    cfg = parse(write("PermitRootLogin no\nPermitRootLogin yes\n"))
    assert cfg.value("permitrootlogin") == "no"
    assert len(cfg.duplicates) == 1
    first, later = cfg.duplicates[0]
    assert first.line == 1 and later.line == 2


def test_keys_are_case_insensitive_and_comments_ignored(write):
    cfg = parse(write("# comment\n  passwordAuthentication   No  # trailing\n\n"))
    assert cfg.value("passwordauthentication").lower() == "no"


def test_equals_separator(write):
    cfg = parse(write("MaxAuthTries=3\n"))
    assert cfg.value("maxauthtries") == "3"


def test_accumulating_keys_collect_every_line(write):
    cfg = parse(write("Port 22\nPort 2222\nHostKey /a\nHostKey /b\n"))
    assert [s.value for s in cfg.all("port")] == ["22", "2222"]
    assert len(cfg.all("hostkey")) == 2
    assert cfg.duplicates == []


def test_include_is_read_in_place_and_wins_when_first(write, tmp_path):
    write("PasswordAuthentication no\n", "conf.d/10-a.conf")
    root = write("Include conf.d/*.conf\nPasswordAuthentication yes\n")
    cfg = parse(root)
    s = cfg.get("passwordauthentication")
    assert s.value == "no"
    assert "10-a.conf" in s.source
    assert len(cfg.files) == 2


def test_match_block_settings_are_separate(write):
    cfg = parse(write("PasswordAuthentication no\nMatch User deploy\n  PasswordAuthentication yes\nMatch all\nX11Forwarding no\n"))
    assert cfg.value("passwordauthentication") == "no"
    assert len(cfg.matches) == 1
    assert cfg.matches[0].criteria == "User deploy"
    assert cfg.matches[0].settings["passwordauthentication"].value == "yes"
    # after "Match all" we are back at the top level
    assert cfg.value("x11forwarding") == "no"


def test_missing_file_raises(tmp_path):
    with pytest.raises(ParseError):
        parse(tmp_path / "nope")


def test_include_loop_is_stopped(write):
    root = write("Include sshd_config\n")
    with pytest.raises(ParseError):
        parse(root)


def test_sshd_t_detection(examples):
    assert looks_like_sshd_t((examples / "sshd_T_bastion.txt").read_text())
    assert not looks_like_sshd_t((examples / "legacy_sshd_config").read_text())
