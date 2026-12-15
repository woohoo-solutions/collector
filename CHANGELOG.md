# Changelog

Notable changes per release, newest first. The README describes each release
at more length under its number; the full history is in git.

## 0.5.0

### Added: the testbed is written for you
- **`disconet-collector init`** writes a pyATS testbed from management
  subnets (`--subnet`, repeatable) and/or a file of addresses
  (`--addresses`: text, CSV or `.xlsx`; optional name, `os` and protocol
  columns). Every address is asked on TCP/22, then on TCP/23 where 22 is
  silent, and written as `protocol: ssh` or `protocol: telnet` with the port
  that answered; an address from a file is probed like a swept one, and
  written, marked, even when it is silent. A line of the file that names no
  usable device (a hostname, an address or prefix out of range, IPv6) is
  printed with its line number and makes the exit status 1. `os` comes from the SSH banner
  where it names one, otherwise `--default-os`, marked as a guess. The code
  is DiscoNet's (`inventory`, `testbedgen`), moved into this package, with
  three changes: **no limit** on the size or number of ranges (the count is
  printed, then probed), what did not answer is reported as **refused,
  timed out or no route**, and a jump host that cannot run the sweep
  (`--jump-host`, a Linux host with `bash`) **stops the command** instead of
  becoming a sweep from this machine. The jump host's own address is never
  swept or written as a device, also when it is given by name. IPv4 only, and said where IPv6 is
  given.
- **`init --check`** logs in to each device once, in turn, sends nothing,
  and writes the `os` the prompt proved. It stops after **two password
  refusals in a row** for one credential and says so in one line, so a
  wrong password does not lock the account out.
- **`disconet-collector finalize`** reads the last collect run and writes
  back what it proved: hostname, platform, corrected `os`, the protocol and
  `ssh_options` the login needed, `double_enable` where the run used
  `--double-enable`; a device not reached is commented out with the reason.
  Without `--snapshot` it reads the newest run of the whole testbed and
  every run after it, and prints each. The previous file is kept as
  `<testbed>.bak`, and a backup already there is never overwritten (`.bak.1`,
  `.bak.2`, ...; `init --force` the same). Also a function,
  `netstate.testbedgen.finalize_run`.
- `netstate.credentials`: at a terminal, asks (passwords without echo) for
  the `DISCONET_*` variables a testbed refers to and the environment lacks,
  holds them in the process and writes them nowhere. Used by `init`; not
  yet by `collect`.
- With `--subnet` or `--addresses` given, `init` asks nothing. Without a
  terminal, a missing input is one line naming the flag, exit 2.

## 0.4.5

### Security
- **No parser sends anything to a device.** Each answer was parsed with
  Genie while the session was open, and some Genie 26.10 parsers send
  commands of their own while parsing, even when handed the output; those
  commands never passed through the allowlist. Every parse now runs with the
  device's routes to its session, and those that open or replace one,
  replaced by a stub that records the command and refuses it; the same on its
  connection manager, its connections, their subconnections (a dual-RP
  device's two supervisors) and their spawns. A connection whose spawn cannot
  be reached stops the parse, and a session that changed during one is
  recorded as a refusal. The real routes are put back afterwards whatever
  happens. A refused parse keeps its raw text, writes no state, and is
  `unparsed` with the detail `refused: parser tried to send '<command>'`,
  also when the parser swallowed the refusal and then failed. unicon's liveness check, a
  write of zero bytes, still passes. `tests/test_parse_guard.py` runs every
  allowlisted parse command on every OS through the guard, and reads every
  such parser's source for a route to the device its output does not close.
- IOS-XR `show bgp l2vpn evpn summary` was sent twice, the second time by
  Genie's parser, and parsed from the second answer. It is now parsed from
  the captured text by Genie's `ShowBgpInstanceSummary` for `l2vpn evpn`,
  the parser the original hands its second answer to: the same state shape.
- **In 0.4.4 and earlier, a command that answered empty was sent again by
  the parser, outside the allowlist check.** A Genie parser takes an empty
  string for no output and sends the command itself; about 30 allowlisted
  parsers on IOS-XE, IOS, IOS-XR and Junos do. It was the same allowlisted
  `show` command, so nothing new was read, but the gate was bypassed. An
  empty answer is now recorded `empty`, with an empty state and the detail
  "parser returned no data", without a parse.

### Fixed
- IOS `show ip ospf interface brief` sent nothing, but was read by the wrong
  parser: Genie's full-form one, with `brief` taken for an interface name,
  and recorded `empty`. Genie's IOS-XE brief parser reads the same table but
  drops every row whose area is written dotted, which IOS prints as
  configured. On IOS the command is now kept as text: `unparsed`, no state,
  the raw file as the record.
- A probe whose answer was empty now has the detail "parser returned no
  data", as an allowlisted or per-VRF command has.

### Known limits
- IOS `show ip ospf interface brief` is kept as text, so no parsed IOS OSPF
  interface table reaches the state, as in 0.4.4, which recorded it
  `empty`. On IOS-XE, Genie's brief parser drops every row whose area is
  written dotted, as it did before. The fix is a brief-table parser of the
  Collector's own for both, planned for 0.4.6.

## 0.4.4

### Security
- **A password a refused testbed reads from the environment is no longer
  quoted on the terminal.** 0.4.3 withheld the values written in the file
  when pyATS refused it, but pyATS resolves `%ENV{NAME}` before it checks the
  file, and quoted the resolved password, which the file does not hold: a
  testbed with a structural mistake (a password one level too high, for one)
  and its password in `DISCONET_PASSWORD` showed that password in "could not
  load testbed ...". The value of every variable the file names in
  `%ENV{...}` is now withheld as well. Terminal only, as before: such a run
  stops before it writes a snapshot, a log or an export. Found by DiscoNet's
  own guard test (`ATestbedRefusalAndThePasswordInIt`) when it was locked to
  0.4.3. **If such a refusal was shown on a testbed whose password came from
  the environment, treat that password as seen by whoever could read the
  output, and change it.**

### Changed
- `docs/INSTALL-OFFLINE.md` says to run the install from inside the unpacked
  bundle directory, and that `/opt/collector` has to be created once by an
  administrator (`/opt` belongs to root), or replaced by any directory the
  account may write to. Both were found by installing 0.4.3 as a customer
  would, on a fresh Ubuntu 24.04.
- `tools/bundle_wheelhouse.py` moves a wheel it built from an sdist into the
  bundle with a move instead of a rename, so that the build no longer fails
  with "Invalid cross-device link" where the temporary directory is on
  another file system (WSL's Ubuntu 26.04, for one).

## 0.4.3 (the first offline bundle)

The first release with an offline bundle. It carries the fixes below, which
the 0.4.2 on PyPI does not have.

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
- **What a library says when it fails no longer carries a secret into the
  manifest, `collect.log` or the terminal.** A parser that cannot read a line
  quotes the line, unicon quotes the buffer it timed out on, and a library
  prints the arguments it was handed; where that text held `snmp-server
  community ...`, a password or a key, the Collector reported it as written:
  in a command's `detail` and a device's `error` (both in `manifest.json`,
  which `export` packs), in `collect.log` (with the whole traceback of an
  unexpected error) and on the terminal. The line rules of the redaction
  read device output, and did not see a line inside quotes or in the middle
  of a sentence. Every such text now goes through `redact_message` first: a
  device line is cut as the redaction cuts it wherever it stands (after an
  escaped terminal sequence or backspace and inside brackets of any kind
  too), a value printed beside `password`, `secret`, `community` or `key` is
  replaced (with the word after an encoding number, and to the end of a list
  or mapping), and so are the testbed's own credentials. The type of the error, the device
  and what the library was doing are kept; a traceback keeps its frames.
  The limits are in `docs/SECURITY-POSTURE.md`, "Limits". **A snapshot or an
  export made by 0.4.2 or earlier in which a command failed or was
  unparsed may hold a secret in `manifest.json` or `collect.log`: search the
  `detail` and `error` fields and the log before sending one on (the two
  `grep` commands of the README, run over `manifest.json` and `collect.log`
  too), and change what you find.**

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
- `tests/test_failure_redaction.py`: every place the Collector reports a
  failure, held against libraries that quote a planted secret in what they
  raise and log.
- A lint (ruff) and a type check (mypy) run in CI before the suite on both
  Pythons. The source was brought to them by mechanical changes only; nothing
  the Collector does changed.

### Changed
- `docs/SECURITY-POSTURE.md` says what the redaction of failure text does and
  does not do, counts ten packages under copyleft or reciprocal terms (lxml's
  Linux wheel links GNU libiconv, LGPL-2.1-or-later, and is now listed), and
  says that four components have no licence field in the SBOMs and where
  their licences are. `docs/INSTALL-OFFLINE.md` gives the size of an
  installed environment as measured, about 0.7 GB, not 1.2 GB.
- `docs/INSTALL-OFFLINE.md` verifies the bundle with `gpgv` against a
  keyring that holds only our release key, instead of `gpg --verify`, which
  accepts a signature by any key in the reader's keyring. It prints the key's
  fingerprint and says to compare it with the Security page of
  woohoo-solutions.com rather than with the copies inside the bundle.
- `docs/SECURITY-POSTURE.md` no longer says that a collection binds no
  socket. On a host with IPv6, urllib3 (imported by pyATS through
  `requests`) binds one socket to `::1` port 0 when it is imported, to test
  for IPv6, and closes it at once; nothing listens and nothing is sent. The
  test of a whole collection allows exactly that bind and fails on any other.

### Upgrading
- Snapshots, the estate database, pinned host keys and exports written by
  0.4.2 are read as they are, and nothing needs converting. A snapshot of an
  earlier build is not redacted again by this one: see the second entry under
  "Security" before sending an old one on.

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
