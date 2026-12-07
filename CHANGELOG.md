# Changelog

Notable changes per release, newest first. The README describes each release
at more length under its number; the full history is in git.

## Unreleased (the first offline bundle is built from this)

The version number is still 0.4.2: nothing has been tagged since. Give the
first bundle handed to a customer a number of its own, so that it is not
taken for the 0.4.2 on PyPI, which does not have the fix below.

### Security
- **A testbed that pyATS refuses to load no longer has its password quoted
  back on the terminal.** `collect` reported the refusal in pyATS's own
  words, and pyATS says what it found wrong by repeating it: a password
  written as a list (`password: [x]`), a value set beside the credential sets
  instead of under one, an `%ENC{...}` it could not decode. The value went to
  the terminal, and from there into whatever keeps a terminal's output (a
  ticket, a scheduler's log). The message now has every value the export
  would replace taken out of it, a file that is not valid YAML is reported by
  the problem and its line only, and the original exception is no longer
  chained to the refusal. Nothing was written to a snapshot, a log file or an
  export by this path: a run that cannot load its testbed stops before it
  creates any. **If a `collect` ever failed with "could not load testbed" on a
  file that held a password in clear, treat that password as shown to whoever
  could read that output, and change it.**

### Added
- **Offline bundle** for hosts without network access (Linux x86_64, glibc
  2.28 or newer, Python 3.11 and 3.12): `tools/build_offline_bundle.sh`
  builds the wheel and a wheelhouse from hash-pinned locks
  (`constraints/bundle-py3.11.txt`, `bundle-py3.12.txt`, held to the versions
  the suite runs on), a CycloneDX SBOM per Python, `THIRD-PARTY-NOTICES.txt`,
  a pip-audit result and `SHA256SUMS`; `tools/sign_release.sh` signs it with
  the owner's GPG key. CI builds the bundle and installs it with the network
  off on every change. Publishing to PyPI is unchanged.
- `docs/INSTALL-OFFLINE.md` (verify, install, upgrade, rollback, uninstall)
  and `docs/SECURITY-POSTURE.md` (for a customer's security review).
- `tests/test_secret_paths.py`: one whole `collect` and `export` against
  unicon's mock device with a secret planted in the testbed, the environment
  and the device's configuration, and none of them found on the terminal, in
  any file written or in the archive.
- A lint (ruff) and a type check (mypy) run in CI before the suite on both
  Pythons. The source was brought to them by mechanical changes only; nothing
  the Collector does changed.

### Upgrading
- Snapshots, the estate database, pinned host keys and exports written by
  0.4.2 are read as they are. Nothing needs converting or cleaning up.

## 0.4.2 (2026-12-07)

Parser hardening: the readers were mutation-tested and fuzzed, and what that
found is fixed, each with a test that fails without the fix.

- Redaction: a `--More--` pager prompt after a line that ended in a lone
  carriage return hid the next line's SNMP community from every rule. It is
  now redacted.
- A long run of blanks in a line made redaction and the Junos readers
  quadratic in its length; they are linear again.
- A non-ASCII digit in an MTU, in a device name being sorted or in a
  `%{...}` index of the testbed no longer raises. A parse's `sn: true` is no
  longer taken as a serial.
- The short form of a logical interface (`Tu1`, `Nu0`, `Vl10`, `BV1`) is no
  longer counted as a physical port.
- Nothing the Collector sends to a device changed.

## 0.4.1 (2026-11-23)

- NX-OS devices are named by `show version`'s `Device name:`, so a
  non-default VDC matches what its neighbours report over CDP.

## 0.4.0 (2026-11-18)

- `netstate.collector.run_recollect`: read only named commands from named
  devices, each checked against the allowlist first.
- Every manifest records when each command was sent and when each device
  was first read, in UTC.
- Junos allowlist: `show interfaces extensive` added.

## 0.3.0 (2026-11-16)

- NX-OS multicast commands in the allowlist; PIM not being enabled is no
  longer reported as a gap.

## 0.2.1 (2026-11-16)

- NX-OS statuses the first field run found wrong.

## 0.2.0 (2026-11-13)

- First public release: `disconet-collector collect`, `export` and `verify`
  without DiscoNet; `disconet-ssh` for devices with a short RSA host key.
