"""Hardening checks for an OpenSSH server configuration.

Defaults are those of OpenSSH 8.x/9.x, used when a keyword is not set. The
guidance follows the OpenSSH release notes, Mozilla's OpenSSH guidelines and
the CIS benchmarks' SSH section. Each finding carries a fix line that can go in
a drop-in file such as /etc/ssh/sshd_config.d/99-hardening.conf.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .parser import Setting, SshdConfig

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
WEIGHT = {"info": 0, "low": 3, "medium": 8, "high": 15, "critical": 30}

DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "pubkeyauthentication": "yes",
    "hostbasedauthentication": "no",
    "ignorerhosts": "yes",
    "x11forwarding": "no",
    "allowtcpforwarding": "yes",
    "allowagentforwarding": "yes",
    "permituserenvironment": "no",
    "permittunnel": "no",
    "gatewayports": "no",
    "strictmodes": "yes",
    "maxauthtries": "6",
    "logingracetime": "120",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
    "loglevel": "INFO",
    "maxsessions": "10",
}

WEAK_CIPHERS = ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc",
                "cast128-cbc", "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se")
WEAK_MACS = ("hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
             "hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com",
             "umac-64@openssh.com", "umac-64-etm@openssh.com", "hmac-ripemd160",
             "hmac-ripemd160@openssh.com")
WEAK_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-", "gss-gex-sha1-")
WEAK_HOSTKEY_ALGS = ("ssh-dss", "ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com")

CANONICAL = {k.lower(): k for k in (
    "PermitRootLogin", "PasswordAuthentication", "KbdInteractiveAuthentication",
    "ChallengeResponseAuthentication", "PermitEmptyPasswords", "PubkeyAuthentication",
    "HostbasedAuthentication", "IgnoreRhosts", "X11Forwarding", "AllowTcpForwarding",
    "AllowAgentForwarding", "PermitUserEnvironment", "PermitTunnel", "GatewayPorts", "StrictModes",
    "MaxAuthTries", "LoginGraceTime", "ClientAliveInterval", "ClientAliveCountMax", "LogLevel",
    "MaxSessions", "Ciphers", "MACs", "KexAlgorithms", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms",
    "AuthenticationMethods", "UsePAM", "Protocol", "PermitTTY", "Banner", "MaxStartups")}


def canonical(key: str) -> str:
    return CANONICAL.get(key.lower(), key)


RECOMMENDED = {
    "ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
    "macs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
    "kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512",
}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    detail: str
    fix: str
    where: str = "default"
    context: str = ""          # e.g. "Match User deploy"

    def sort_key(self):
        return (-SEVERITY_ORDER.index(self.severity), self.rule, self.context)


@dataclass
class Result:
    path: str
    findings: list[Finding] = field(default_factory=list)
    effective: bool = False

    @property
    def score(self) -> int:
        lost = sum(WEIGHT[f.severity] for f in self.findings)
        return max(0, 100 - lost)

    @property
    def grade(self) -> str:
        s = self.score
        worst = self.worst
        if worst == "critical":
            return "F"
        for g, cut in (("A", 90), ("B", 80), ("C", 65), ("D", 50)):
            if s >= cut:
                return g
        return "F"

    @property
    def worst(self) -> str:
        if not self.findings:
            return "none"
        return max((f.severity for f in self.findings), key=SEVERITY_ORDER.index)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


def _val(cfg_settings: dict[str, Setting], key: str) -> tuple[str, str]:
    s = cfg_settings.get(key)
    if s is None:
        return DEFAULTS.get(key, ""), "default"
    return s.value, s.where


def _int(v: str, fallback: int) -> int:
    try:
        return int(v.strip().rstrip("sS"))
    except ValueError:
        return fallback


def _seconds(v: str) -> int:
    """sshd time format: 90, 2m, 1h30m."""
    v = v.strip().lower()
    if v.isdigit():
        return int(v)
    total, num = 0, ""
    for ch in v:
        if ch.isdigit():
            num += ch
        elif ch in "smhdw" and num:
            total += int(num) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[ch]
            num = ""
    return total + (int(num) if num else 0)


def _algos(value: str) -> list[str]:
    v = value.strip()
    if v[:1] in "+-^":
        v = v[1:]
    return [a.strip().lower() for a in v.split(",") if a.strip()]


def _weak(items: list[str], weak: tuple[str, ...]) -> list[str]:
    return [a for a in items if any(a == w or a.startswith(w) for w in weak)]


def check_auth(s: dict[str, Setting], ctx: str = "") -> list[Finding]:
    out: list[Finding] = []
    v, w = _val(s, "permitrootlogin")
    v = v.lower()
    if v == "yes":
        out.append(Finding("root-login", "high", "Root can log in with a password",
                           "PermitRootLogin yes lets anyone who guesses or phishes the root password get full control.",
                           "PermitRootLogin no", w, ctx))
    elif v in ("prohibit-password", "without-password") and not ctx:
        out.append(Finding("root-login-key", "low", "Root can log in with a key",
                           "Direct root login with keys is allowed. Logging in as a named user and using sudo leaves an audit trail.",
                           "PermitRootLogin no", w, ctx))
    elif v == "forced-commands-only" and not ctx:
        out.append(Finding("root-login-key", "info", "Root login limited to forced commands",
                           "Acceptable for automation keys; make sure each root key has a command= restriction.",
                           "PermitRootLogin no", w, ctx))

    pv, pw = _val(s, "passwordauthentication")
    if pv.lower() == "yes":
        out.append(Finding("password-auth", "high" if not ctx else "medium",
                           "Password logins are allowed" + ("" if pw != "default" else " (default)"),
                           "Passwords can be brute-forced or reused from other breaches. Use keys or certificates.",
                           "PasswordAuthentication no", pw, ctx))
    kv, kw = _val(s, "kbdinteractiveauthentication")
    if "challengeresponseauthentication" in s and "kbdinteractiveauthentication" not in s:
        kv, kw = s["challengeresponseauthentication"].value, s["challengeresponseauthentication"].where
    if kv.lower() == "yes" and pv.lower() == "no" and not ctx:
        out.append(Finding("kbd-interactive", "medium", "Keyboard-interactive login still on",
                           "With UsePAM, keyboard-interactive can still ask for a password even though PasswordAuthentication is no.",
                           "KbdInteractiveAuthentication no", kw, ctx))
    ev, ew = _val(s, "permitemptypasswords")
    if ev.lower() == "yes":
        out.append(Finding("empty-passwords", "critical", "Accounts with empty passwords can log in",
                           "Any account without a password is open to anyone who can reach the port.",
                           "PermitEmptyPasswords no", ew, ctx))
    hv, hw = _val(s, "hostbasedauthentication")
    if hv.lower() == "yes":
        out.append(Finding("hostbased-auth", "medium", "Host-based authentication is on",
                           "Trust is based on the client host, so one compromised host can log in elsewhere.",
                           "HostbasedAuthentication no", hw, ctx))
    iv, iw = _val(s, "ignorerhosts")
    if iv.lower() == "no":
        out.append(Finding("rhosts", "high", ".rhosts files are honoured",
                           "Users' .rhosts and .shosts files can grant logins without a key or password.",
                           "IgnoreRhosts yes", iw, ctx))
    return out


def check_forwarding(s: dict[str, Setting], ctx: str = "") -> list[Finding]:
    out = []
    xv, xw = _val(s, "x11forwarding")
    if xv.lower() == "yes":
        out.append(Finding("x11-forwarding", "low", "X11 forwarding is on",
                           "Servers rarely need it, and a compromised server can attack the client's X display.",
                           "X11Forwarding no", xw, ctx))
    for key, sev, title in (("permituserenvironment", "medium", "Users can set environment variables for sshd"),
                            ("gatewayports", "low", "Forwarded ports can listen on all interfaces"),
                            ("permittunnel", "low", "Tunnel devices can be created")):
        v, w = _val(s, key)
        if v.lower() not in ("no", ""):
            fix = {"permituserenvironment": "PermitUserEnvironment no", "gatewayports": "GatewayPorts no",
                   "permittunnel": "PermitTunnel no"}[key]
            detail = {"permituserenvironment": "~/.ssh/environment can set LD_PRELOAD and similar to bypass restrictions.",
                      "gatewayports": "Remote forwards become reachable by other hosts on the network.",
                      "permittunnel": "tun/tap forwarding creates a VPN-like path around network controls."}[key]
            out.append(Finding(key, sev, title, detail, fix, w, ctx))
    if not ctx:
        tv, tw = _val(s, "allowtcpforwarding")
        if tv.lower() in ("yes", "all"):
            out.append(Finding("tcp-forwarding", "info", "TCP forwarding is allowed for everyone",
                               "Fine for admin hosts; on bastions or SFTP-only servers restrict it per Match block.",
                               "AllowTcpForwarding no  # or set it per Match block", tw, ctx))
    return out


def check_crypto(cfg: SshdConfig) -> list[Finding]:
    out = []
    for key, rule, weak, sev, label in (("ciphers", "weak-ciphers", WEAK_CIPHERS, "high", "ciphers"),
                                        ("macs", "weak-macs", WEAK_MACS, "medium", "MACs"),
                                        ("kexalgorithms", "weak-kex", WEAK_KEX, "high", "key exchange algorithms")):
        st = cfg.get(key)
        if st is None:
            continue
        if st.value.startswith("-"):
            continue  # removing algorithms from the default list only makes it stronger
        bad = _weak(_algos(st.value), weak)
        if bad:
            out.append(Finding(rule, sev, f"Weak {label} enabled: {', '.join(bad)}",
                               "These are broken or deprecated and allow downgrade or decryption attacks.",
                               f"{canonical(key)} {RECOMMENDED[key]}", st.where))
    for key in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
        st = cfg.get(key)
        if st is None or st.value.startswith("-"):
            continue
        bad = _weak(_algos(st.value), WEAK_HOSTKEY_ALGS)
        if bad:
            out.append(Finding(f"weak-{key}", "medium", f"SHA-1 or DSA signatures accepted: {', '.join(bad)}",
                               "ssh-rsa signs with SHA-1 and ssh-dss is limited to 1024-bit keys; both are disabled by default since OpenSSH 8.8.",
                               "Remove ssh-rsa and ssh-dss; keep rsa-sha2-512, rsa-sha2-256 and ssh-ed25519", st.where))
    for hk in cfg.all("hostkey"):
        if "dsa" in hk.value.lower() and "ecdsa" not in hk.value.lower():
            out.append(Finding("dsa-hostkey", "medium", f"DSA host key in use: {hk.value}",
                               "DSA keys are 1024-bit and no longer supported by current OpenSSH clients.",
                               f"Remove 'HostKey {hk.value}' and use ssh_host_ed25519_key", hk.where))
    proto = cfg.get("protocol")
    if proto and "1" in proto.value.split(","):
        out.append(Finding("protocol-1", "critical", "SSH protocol 1 is enabled",
                           "Protocol 1 is fundamentally broken. Modern sshd ignores it, so this config may also be running on a very old server.",
                           "Remove the Protocol line and upgrade OpenSSH", proto.where))
    return out


def check_limits(cfg: SshdConfig) -> list[Finding]:
    s = cfg.settings
    out = []
    v, w = _val(s, "maxauthtries")
    if _int(v, 6) > 4:
        out.append(Finding("max-auth-tries", "low", f"MaxAuthTries is {v}",
                           "More attempts per connection make guessing cheaper and noisier logs harder to read.",
                           "MaxAuthTries 3", w))
    v, w = _val(s, "logingracetime")
    secs = _seconds(v)
    if secs == 0 or secs > 60:
        out.append(Finding("login-grace", "low", f"LoginGraceTime is {v}" + (" (unlimited)" if secs == 0 else ""),
                           "Unauthenticated connections are held open long enough to exhaust MaxStartups.",
                           "LoginGraceTime 30", w))
    iv, iw = _val(s, "clientaliveinterval")
    cv, _ = _val(s, "clientalivecountmax")
    interval = _seconds(iv)
    if interval == 0:
        out.append(Finding("idle-timeout", "low", "No idle timeout",
                           "Forgotten sessions stay open indefinitely, e.g. on an unlocked laptop.",
                           "ClientAliveInterval 300\nClientAliveCountMax 2", iw))
    elif interval * max(_int(cv, 3), 1) > 1800:
        out.append(Finding("idle-timeout", "low", f"Idle sessions last {interval * max(_int(cv, 3), 1) // 60} minutes",
                           "Idle sessions stay open longer than 30 minutes.",
                           "ClientAliveInterval 300\nClientAliveCountMax 2", iw))
    lv, lw = _val(s, "loglevel")
    if lv.upper() in ("QUIET", "FATAL", "ERROR"):
        out.append(Finding("log-level", "medium", f"LogLevel {lv} hides failed logins",
                           "Authentication failures and key fingerprints are not logged, so brute force goes unseen.",
                           "LogLevel VERBOSE", lw))
    sv, sw = _val(s, "strictmodes")
    if sv.lower() == "no":
        out.append(Finding("strict-modes", "medium", "StrictModes is off",
                           "sshd accepts world-writable home directories and authorized_keys files.",
                           "StrictModes yes", sw))
    if not any(cfg.all(k) for k in ("allowusers", "allowgroups")):
        out.append(Finding("no-allowlist", "info", "No AllowUsers or AllowGroups",
                           "Every local account with a shell can try to log in. An allow-list limits exposure.",
                           "AllowGroups ssh-users", "default"))
    return out


def check_duplicates(cfg: SshdConfig) -> list[Finding]:
    out = []
    for first, later in cfg.duplicates:
        if first.value.lower() != later.value.lower():
            out.append(Finding("shadowed-setting", "info",
                               f"{canonical(later.key)} {later.value} is ignored",
                               f"sshd uses the first value it reads, so {canonical(first.key)} {first.value} at "
                               f"{first.where} wins. Files pulled in by an Include are read where the Include line "
                               "sits, which is a common reason a hardening line seems to have no effect.",
                               f"Delete the ignored line, or move the setting you want above {first.where}",
                               later.where))
    return out


def audit(cfg: SshdConfig) -> Result:
    res = Result(cfg.path, effective=cfg.effective)
    res.findings += check_auth(cfg.settings)
    res.findings += check_forwarding(cfg.settings)
    res.findings += check_crypto(cfg)
    res.findings += check_limits(cfg)
    res.findings += check_duplicates(cfg)
    for m in cfg.matches:
        ctx = f"Match {m.criteria}"
        # inside a Match block only explicit settings matter; inherit the rest
        merged = dict(cfg.settings)
        merged.update(m.settings)
        for f in check_auth(merged, ctx) + check_forwarding(merged, ctx):
            if f.where != "default" and any(f.where == st.where for st in m.settings.values()):
                res.findings.append(f)
    res.findings.sort(key=Finding.sort_key)
    return res


def fix_snippet(results: list[Result]) -> str:
    lines = ["# Hardening drop-in generated by sshdaudit.",
             "# Put it FIRST: sshd uses the first value it reads, so include it before other settings,",
             "# e.g. as /etc/ssh/sshd_config.d/00-hardening.conf with 'Include /etc/ssh/sshd_config.d/*.conf' at the top.",
             "# Test with 'sshd -t' and keep a second session open before reloading.", ""]
    seen = set()
    for r in results:
        for f in r.findings:
            if f.context or f.severity == "info" or f.rule.startswith("dsa-") or f.rule == "protocol-1":
                continue
            for line in f.fix.split("\n"):
                key = line.split()[0].lower()
                if key not in seen and not line.startswith(("Remove", "#")):
                    seen.add(key)
                    lines.append(line)
    return "\n".join(lines) + "\n"
