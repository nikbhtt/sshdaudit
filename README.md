# sshdaudit

Audit `sshd_config` files (or saved `sshd -T` output) against SSH hardening guidance, and get a scored report you can read, diff, or feed into a CI security gate.

Most SSH hardening checklists are a list of lines to grep for. That misses how sshd actually reads its config: **the first value wins**, `Include` files are read where the `Include` line sits, and `Match` blocks override settings for some users or networks. A server can have `PasswordAuthentication no` in the main file and still accept passwords because a cloud-init drop-in or a `Match User deploy` block says otherwise. sshdaudit follows the same rules sshd does, then checks the settings that are really in effect.

## What it checks

| Area | Examples |
|---|---|
| Authentication | root login, password and keyboard-interactive logins, empty passwords, host-based auth, `.rhosts` |
| Crypto | CBC/3DES/arcfour ciphers, SHA-1/MD5 MACs, SHA-1 key exchange, `ssh-rsa`/`ssh-dss` signatures, DSA host keys, protocol 1 |
| Forwarding | X11, `PermitUserEnvironment`, `GatewayPorts`, tunnels, TCP forwarding |
| Limits and logging | `MaxAuthTries`, `LoginGraceTime`, idle timeout, `LogLevel`, `StrictModes`, no `AllowUsers`/`AllowGroups` |
| Config mistakes | settings that are silently ignored because an earlier line or an included file already set them |
| Match blocks | password and root logins re-enabled for particular users or networks |

Missing settings are judged against OpenSSH 8/9 defaults, so a config that never mentions `PasswordAuthentication` is still flagged.

Each finding has a severity (critical, high, medium, low, info), the file and line it came from, and the exact line to fix it. The score starts at 100 and drops per finding; any critical finding is an F.

## Install

```bash
pip install git+https://github.com/nikbhtt/sshdaudit
```

Python 3.10+, no dependencies.

## Usage

```bash
# one server, Markdown report
sshdaudit /etc/ssh/sshd_config

# a fleet: save `sudo sshd -T` from each host, audit them together
sshdaudit web1.txt web2.txt bastion.txt --format json --out report.json

# CI gate: SARIF for GitHub code scanning, fail on high or worse
sshdaudit sshd_config --format sarif --out sshd.sarif --fail-on high --min-score 80

# write a drop-in that fixes what it found
sshdaudit /etc/ssh/sshd_config --fix-snippet 00-hardening.conf
```

`sshd -T` output is the most accurate input because it is what sshd itself resolved; sshdaudit detects it automatically.

Exit codes: `0` clean, `1` a finding at or above `--fail-on` (default `high`) or a score under `--min-score`, `2` the file could not be read.

The fix snippet is meant to go **first** (for example `/etc/ssh/sshd_config.d/00-hardening.conf` with `Include /etc/ssh/sshd_config.d/*.conf` at the top of the main file). Test it with `sshd -t` and keep a second session open before reloading.

## Example

`examples/legacy_sshd_config` is an old server config with two drop-ins in `examples/sshd_config.d/`:

## examples/legacy_sshd_config

Score **2/100**, grade **F**.

| Severity | Finding | Where | Fix |
|---|---|---|---|
| HIGH | Root can log in with a password | examples/legacy_sshd_config:10 | `PermitRootLogin no` |
| HIGH | Root can log in with a password (Match Address 10.0.0.0/8) | examples/legacy_sshd_config:33 | `PermitRootLogin no` |
| HIGH | Weak ciphers enabled: aes128-cbc, 3des-cbc | examples/legacy_sshd_config:23 | `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr` |
| HIGH | Weak key exchange algorithms enabled: diffie-hellman-group14-sha1, diffie-hellman-group1-sha1 | examples/legacy_sshd_config:25 | `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512` |
| MEDIUM | DSA host key in use: /etc/ssh/ssh_host_dsa_key | examples/legacy_sshd_config:7 | `Remove 'HostKey /etc/ssh/ssh_host_dsa_key' and use ssh_host_ed25519_key` |
| MEDIUM | Password logins are allowed (Match User deploy) | examples/legacy_sshd_config:30 | `PasswordAuthentication no` |
| MEDIUM | Users can set environment variables for sshd | examples/legacy_sshd_config:17 | `PermitUserEnvironment no` |
| MEDIUM | Weak MACs enabled: hmac-sha1, hmac-md5 | examples/legacy_sshd_config:24 | `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com` |
| LOW | No idle timeout | examples/legacy_sshd_config:20 | `ClientAliveInterval 300<br>ClientAliveCountMax 2` |
| LOW | LoginGraceTime is 2m | examples/legacy_sshd_config:18 | `LoginGraceTime 30` |
| INFO | No AllowUsers or AllowGroups | default | `AllowGroups ssh-users` |
| INFO | PasswordAuthentication yes is ignored | examples/legacy_sshd_config:11 | `Delete the ignored line, or move the setting you want above sshd_config.d/50-cloud-init.conf:2` |
| INFO | X11Forwarding yes is ignored | examples/legacy_sshd_config:16 | `Delete the ignored line, or move the setting you want above sshd_config.d/90-hardening.conf:3` |
| INFO | MaxAuthTries 10 is ignored | examples/legacy_sshd_config:19 | `Delete the ignored line, or move the setting you want above sshd_config.d/90-hardening.conf:4` |
| INFO | TCP forwarding is allowed for everyone | default | `AllowTcpForwarding no  # or set it per Match block` |

Note the three "ignored" lines: the drop-ins are included at the top, so `PasswordAuthentication yes` in the main file never takes effect, but the `Match User deploy` block turns passwords back on for that user.

`examples/hardened_sshd_config` scores 100/A with no findings. `examples/sshd_T_bastion.txt` shows `sshd -T` input.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Limits

- It reads configuration only. It does not connect to servers or check which host keys exist on disk.
- `Match` criteria are reported, not evaluated: a finding inside `Match Address 10.0.0.0/8` applies only to those clients.
- Recommendations follow current OpenSSH guidance; check algorithm lists against your oldest clients before rolling them out.

## License

MIT
