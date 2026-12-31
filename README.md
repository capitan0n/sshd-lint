# sshd-lint

Check an OpenSSH server configuration for insecure settings, conflicting
directives and missing include files. Runs offline with no root access,
network connection or running SSH server required.

## Quick start

Requires Python 3.10+ on Linux or BSD. Uses only the Python standard library.

```bash
pip install sshd-lint
sshd-lint /etc/ssh/sshd_config
```

If your distribution manages Python packages, use `pipx install sshd-lint`.

## Usage

```bash
sshd-lint                                # Check /etc/ssh/sshd_config
sshd-lint ./sshd_config                  # Check a local copy
sshd-lint ./sshd_config --compact        # Hide explanations and references
sshd-lint ./sshd_config --severity high  # Show only HIGH and CRITICAL
sshd-lint ./sshd_config --format json > report.json
```

## What it checks

- **Authentication and access** — root login, password authentication,
  login attempts and user or group restrictions.
- **Forwarding** — port forwarding, agent forwarding, X11 and tunnels.
- **Cryptography** — explicit ciphers, MACs, key exchange and signature algorithms.
- **Logging and sessions** — log levels, client keepalives and session limits.
- **Configuration errors** — unreadable includes, unrecognized values and
  duplicate settings that sshd would ignore.

A classical-only `KexAlgorithms` list or removal of all known hybrid defaults
triggers MEDIUM. Use `--openssh-version` to check removals against the target's
upstream defaults. For example, `KexAlgorithms -sntrup*` removes the only
hybrid default in 8.9–9.8. Starting in 9.9, ML-KEM remains available.
Without a version, the check considers all known hybrid defaults. The linter
cannot tell what a client actually negotiated.

Enabling `ssh-rsa` signatures (RSA/SHA-1) triggers HIGH. Existing RSA keys
can still use `rsa-sha2-256` or `rsa-sha2-512`.

## Reading a finding

Run this example from the repository root after installing `sshd-lint`.

```bash
sshd-lint samples/realistic.conf --severity high --compact
```

```text
[HIGH] PasswordAuthentication (line 26)
  Current value : yes
  Issue         : Password authentication is enabled.
```

Omit `--compact` to see why the setting matters and which references apply.
If a finding has no line number, check whether it refers to a default value.

For most directives, the first value in a given scope wins. If changing a
setting has no effect, check for an earlier assignment in an included file.
`--openssh-version` also accounts for the switch from last to first value
for `MaxStartups` (10.1), `IPQoS` (10.3) and `FingerprintHash` (10.7).
Without a version, these three use the older last-value behavior.

A finding under `Match User deploy` applies to that block. The linter shows
the condition but doesn't evaluate it for a specific connection.

## Checking a copied configuration

Copy the included files along with the main config. For example, if the
config contains `Include sshd_config.d/*.conf`, keep the `sshd_config.d/`
directory next to it.

By default, relative includes resolve from the main config's directory.
Use `--base-dir` if you stored the drop-ins elsewhere.

```bash
# Read relative includes from ./snapshot/etc/ssh/
sshd-lint ./sshd_config --base-dir ./snapshot/etc/ssh
```

**Absolute include paths still point to the local machine.** Check them
before auditing a copy from another host.

## Options

| Option | Purpose |
| --- | --- |
| `-s`, `--severity` | Minimum level to report, from `info` (default) through `low`, `medium`, `high` and `critical` |
| `-f`, `--format` | Output as `text` (default) or `json` |
| `-c`, `--compact` | Shorten text output |
| `--no-color` | Disable colors, also available via `NO_COLOR` |
| `--base-dir DIR` | Set the directory for relative includes |
| `--openssh-version VERSION` | Set the target OpenSSH version for version-aware checks, e.g. `8.9` |
| `-h`, `--help` | Show all options |
| `-V`, `--version` | Print the installed version |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above the selected severity |
| `1` | Only INFO, LOW or MEDIUM findings reported |
| `2` | At least one HIGH or CRITICAL finding |
| `64` | Invalid arguments |
| `66` | Missing, unreadable or invalid input file |
| `130` | Interrupted with Ctrl+C |
| `141` | Output pipe closed early |

## CI and JSON

To fail a CI job on HIGH or CRITICAL findings or execution errors, use
`--severity high`. To keep **all** findings in the report while allowing
lower-severity findings, handle exit code `1` explicitly.

```bash
code=0
sshd-lint ./sshd_config --format json > report.json || code=$?
if [ "$code" -ge 2 ]; then
  exit "$code"
fi
```

The report contains `exit_code`, a `summary` by severity and a `findings`
array. Argument and input errors produce no JSON report.

## Before deploying

The linter reads configuration files only. It doesn't test live connections
or check the server's compiled-in algorithm lists. Only some checks adjust
for the target OpenSSH version.

Validate the configuration on the target host before reloading sshd.

```bash
sshd -t -f /etc/ssh/sshd_config
```

[MIT License](https://github.com/capitan0n/sshd-lint/blob/main/LICENSE)
