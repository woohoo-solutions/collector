# DiscoNet Collector: security posture

For the person who reviews the Collector before it is allowed onto a network:
what it connects to, what it reads and writes, how it handles credentials,
what it depends on, and how to report a problem. It describes version 0.4.5
as built into the offline bundle, on Linux. Every statement here was checked
against the code or by observing a run; where a test holds it in place, the
test is named, and where something was not observed, that is said.

`README.md` (in the bundle) is the companion to this document. It lists the
read-only rules, exactly what is sent to a device, what redaction replaces
and what it cannot, and what an export holds. This document does not repeat
those lists; it covers what a reviewer needs when the software is installed
on a host of yours.

## Summary

| Question | Answer |
|---|---|
| Outbound network connections | `collect`: to the devices and jump hosts in your testbed, over SSH (Telnet only where the testbed says so or `--allow-telnet` is given), and to nothing else. `init`: one TCP connect to port 22, then 23, of every address in the subnets and the list you give it, from this machine or, with `--jump-host`, from that host over one SSH session; with `--check`, one login to each device found. `finalize`, `export`, `verify`: none. No listening ports |
| Processes started | The system's `ssh`, `ssh-keyscan` and, for Telnet devices, `telnet`; its own SSH client (the same Python) for a device with a short host key. The libraries under it run a few local lookups (`git version`, `uname`, `lsb_release`, `file`); see "Network" |
| Runs as | The engineer who runs the command. No root, no service, no daemon, no scheduled job |
| Device credentials | Read by pyATS from the testbed you write, which should refer to environment variables (`%ENV{...}`); typed into the SSH session. The Collector's own code writes them to no snapshot, log, database or export; where a transcript or a library's failure message repeats one, its value is replaced before the text is written (a value under four characters is not searched for) |
| SNMP communities, keys, passwords in device configurations | Replaced by `<REDACTED BY DISCONET>` as each answer arrives, before it is written to disk, and by the same patterns in what a library says when it fails on such an answer, before that is reported. Pattern-based: the limits are stated in `README.md`, "Redaction, and its limits", and under "Limits" below. The Collector itself speaks no SNMP |
| Secrets it holds | None of its own. Optionally one Ed25519 key of yours, to sign exports |
| Data that leaves the machine | To devices: the login and allowlisted `show` commands; a command a parser tries to send while parsing is refused (0.4.5). To us: nothing. An export leaves only when your engineer sends it |
| What it stores | Redacted device output, parsed state, a database of every run; in files and directories only the owner can read |
| Logs, telemetry, crash reports, update checks | None in the Collector's code. One redacted login transcript per device and one run log, inside the snapshot |
| Third-party code | 127 packages on Python 3.11, 129 on 3.12; most arrive with Cisco's pyATS. **Ten carry a copyleft or reciprocal licence, one of them GPL-3.0**; see "Dependencies" |
| Known vulnerabilities in dependencies | **Six advisories in three packages are accepted**, because pyATS pins those packages below the fixed releases and the Collector does not load the affected code; see "Vulnerability audit" |

## What the Collector is

A command-line tool for a network engineer, in one Python package
(`netstate`, distributed as `disconet-collector`, Apache-2.0, public at
github.com/woohoo-solutions/collector). `disconet-collector collect` logs in
to the devices named in a testbed file and records the output of an
allowlisted set of `show` commands, replacing secrets as it goes. `export`
packs one collection into an archive; `verify` checks such an archive.
`init` writes the testbed file from a management range or a list of
addresses, and `finalize` corrects it from what a collection proved (0.5.0).
It writes no documents and uses no language model.

It never configures a device. It supports Cisco IOS-XE, IOS, IOS-XR, NX-OS
and ASA and Juniper Junos.

Status, plainly: the command line has run against fixtures, test doubles and
unicon's mock devices in this repository's test suite; the engine under it is
the one DiscoNet's service collects with. Export and verify have been tested
on fixtures and on a synthetic demonstration network and have not yet run on
a collection from a customer's network (`README.md`, "Status"). No
independent party has assessed the Collector.

## Network

### Where the code can open a connection

Of the package's twenty-three source files, four import a module that can open a
connection or start a process:

- `netstate/collector.py` imports `subprocess` and uses it for one thing:
  `ssh -Q <family>`, which asks the local SSH client which algorithms it
  knows and contacts nothing. The same file drives the device sessions
  through pyATS and unicon, which it imports inside the functions that log
  in.
- `netstate/hostkeys.py` imports `subprocess` to run `ssh-keyscan` against a
  device's address and port, to read the host key an engineer is then asked
  to compare.
- `netstate/legacyssh.py` imports `asyncio` and `asyncssh`: the Collector's
  own SSH client, used only for a device whose RSA host key is under 1024
  bits.
- `netstate/probe.py` imports `socket` for one TCP connection to one port of
  one address, which reads at most one banner line and sends nothing. `collect`
  makes it to port 23 of a device's own address, only when SSH could not work
  and the question is whether Telnet could. `init` makes it to port 22, then
  23, of every address it was given (`netstate/inventory.py` decides which;
  the socket is opened here).

`netstate/logincheck.py` (0.5.0) imports pyATS inside the two functions that
log in for `init`: to the jump host for a sweep, and to each device for
`init --check`. It imports none of the modules above.

No other file imports `socket`, `ssl`, `http`, `urllib`, `requests`, `httpx`,
`aiohttp`, `paramiko`, `subprocess`, `asyncio` or any other module of that
kind, and the package contains no HTTP client and no model client.
`tests/test_security_posture.py` (`TheCollectorReachesOutFromFourFiles`)
reads every source file and fails if this stops being true.

### `collect`

Connects to each device in the testbed, through the jump host the testbed
names if any, with the system's OpenSSH client, which unicon starts in a
terminal of its own and the Collector drives. What is sent, and what never
is, is in `README.md`, "The read-only rules": the login, a fixed terminal
setup, and commands from an allowlist of `show` commands that is checked when
it loads and again before each command is sent. Each answer is parsed from
the text already captured, with every route from the parser to the session
replaced by a stub that refuses and records: a Genie parser that tries to
send a command of its own while parsing is refused, nothing reaches the
device, and the manifest records the command `unparsed` with the detail
`refused: parser tried to send '<command>'` (0.4.5; before it, such a
parser's command went out without passing the allowlist, see `README.md`,
"No parse-time commands"). In 0.4.4 and earlier, a command that answered
empty was sent again by the parser, outside the allowlist check: it was the
same allowlisted `show` command, so nothing new was read, but the gate was
bypassed. From 0.4.5 an empty answer is recorded `empty` without a parse. The routes are closed on
the device, its connection manager, its connections, a dual-RP device's two
supervisors and every spawn that writes to a terminal; a connection whose
spawn cannot be reached stops the parse instead. `tests/test_parse_guard.py`
checks this on unicon's mock IOS-XR device and mock dual-supervisor ASR, and
for every allowlisted parse command against the installed Genie. Host keys are pinned in one
`known_hosts` file beside the testbed, and a new key is accepted only by an
engineer at the terminal.

What widens that, each only where you ask for it or the testbed says so:

| | Connects to |
|---|---|
| a device the testbed declares as Telnet, or `--allow-telnet` after SSH could not work | that device, port 23, with the system's `telnet`; the login crosses the network in clear |
| a device with an RSA host key under 1024 bits (on by default) | that device, through the Collector's own client instead of OpenSSH, held to the same pinned key |
| `--crawl` with `--crawl-scope` | switches the collected devices name over CDP or LLDP, only inside the subnets you gave, with the same login and the same allowlist |
| `--verify-reachability` | nothing from this host: the device is asked to `ping` addresses it learned itself |

Nothing else is contacted: no vendor server, no licence check, no telemetry,
no update check. DNS is used if the testbed names a device by name instead of
by address.

How this was verified for this document:

- by reading the code, as above;
- by test: `tests/test_security_posture.py`
  (`AWholeCollectionReachesNothingButItsDevice`) runs the installed command
  line against unicon's mock device (a local program standing in for a
  router: login, enable, `show` commands, a real Genie parse) in an
  interpreter that records every socket and process event Python reports,
  and fails if the run connects, resolves anything, or binds anything except
  the one probe described below;
- by observation: the same run under `strace -f` on 2026-12-07 (Python 3.12,
  pyATS 26.10) made no `connect`, `bind`, `sendto` or `listen` system call to
  any network address, in the Collector or in any process it started. The
  only socket calls were lookups of the local name service socket
  (`/var/run/nscd/socket`).

One bind is not the Collector's and does not reach the network: urllib3,
which pyATS imports through `requests`, checks when it is imported whether
the host supports IPv6 by binding a socket to the IPv6 loopback address `::1`
on port 0 and closing it at once. It never listens on it, and nothing is sent
or received. On a host without IPv6 the socket cannot be created and there is
no bind at all, which is why the observation above did not show it; a host
with IPv6 that audits socket calls will see this one bind to `::1` per
`collect`. The test above allows exactly that event and no other.

That observation also shows what the libraries under the Collector start on
their own while a collection runs. None of it is the Collector's code and
none of it leaves the machine, but a host that records process starts will
show it: `git version` (twice; GitPython, which pyATS imports), `uname -rs`
and `lsb_release -a` (the `distro` package), `file -b <the Python binary>`
(Python's `platform` module), and, where a compiler is installed, `ldconfig
-p`, `gcc` and `ld` looking for an optional library by name (Python's
`ctypes.util.find_library`). They run with the environment of the command,
which includes the device passwords if you exported them as the quick start
shows; they are the system's own binaries, found on your `PATH`.

What was not observed: a session through the real `ssh` to a real device or
through a jump host (the mock device is a local program, so `ssh`,
`ssh-keyscan` and name resolution were not exercised in that run), and
pyATS's behaviour on other versions. If your review needs it, run a
collection against a lab device with the host's outbound traffic logged.

### `init`

Builds the testbed file, and contacts only what it is pointed at:

- **The sweep.** For every host address of each `--subnet`, and every
  address in the `--addresses` file, one TCP connect to port 22 and, where
  22 did not answer, one to port 23. Nothing is sent on either; one banner
  line is read from an SSH listener. There is no limit on the size of a
  range: the number of addresses is printed before the first is tried. A
  sweep of a large range is a port scan of two ports to anything watching
  the network, and is the operator's to announce.
- **With `--jump-host`**, the sweep is run from that host instead: one SSH
  session to it, with the account in `--jump-user` or
  `DISCONET_JUMP_USERNAME` and the password in `DISCONET_JUMP_PASSWORD`,
  held to the pinned host key like every other session. Two strings are
  sent to its shell, both fixed in `netstate/inventory.py`: a check that it
  has `bash` and `timeout`, and the probe, in which only the list of
  addresses varies and every address has been through Python's `ipaddress`
  first. If the jump host cannot be logged in to or cannot run the probe,
  the command stops and writes nothing; it does not sweep from this machine
  unless `--sweep-from local` was given. A jump host given by name is
  looked up once with the system resolver, so that its own address is left
  out of the sweep and never sent a device's login.
- **With `--check`**, one login to each device written, one device at a
  time, through the same code path as `collect`. No command is sent after
  the login. After two devices in a row refuse the password of one
  credential, no further device is tried with it.

Not verified: `init` has run against stand-ins in the test suite and against
closed ports of this machine; the sweep, the jump host probe and the login
check have not yet run against a device or a jump host.

### `finalize`

Reads the manifests of the runs it applies and the testbed file, and
rewrites the testbed. It opens no connection and loads no pyATS.

### `export`, `verify`

Work on files on the machine and open no connection. The same recorded run
shows `export` touching no socket and starting no process at all
(`test_export_touches_no_socket_and_starts_no_process`); `verify` needs
neither pyATS nor a device.

### How to make sure nothing leaves

There is no setting to turn off, because there is no outbound call other
than to the devices. A firewall rule that allows the host only SSH (and
Telnet, if you use it) to the management addresses is consistent with
everything the Collector does. An export is a file; moving it is your
engineer's act, and the Collector tells them to encrypt it first.

## What it reads

- The testbed you name, and the files beside it that it wrote itself
  (`known_hosts`).
- The allowlist installed with the package (`netstate/commands.yaml`), or the
  one `--commands` names.
- Environment variables: the ones your testbed refers to with `%ENV{...}`
  (read by pyATS, not by the Collector's code), and `TERM` in the short-key
  client. `init` reads `DISCONET_JUMP_USERNAME` and `DISCONET_JUMP_PASSWORD`
  itself to log in to a jump host, and with `--check` looks whether the
  variables the new testbed names are set; one that is not is asked for at
  the terminal (`netstate/credentials.py`), put in the process's environment
  and written nowhere. It reads no `.env` file and has no configuration file
  of its own.
- The file `init --addresses` names: text, CSV or `.xlsx` (read as a zip of
  XML with the standard library).
- Its own snapshots and database; an archive given to `verify`; the signing
  key, if `export --sign` is used.
- pyATS looks for its own optional configuration in `/etc/pyats.conf`,
  `~/.pyats/pyats.conf` and `pyats.conf` in the installation's directory
  (seen in the traced run). None is needed and the Collector creates none.
- The SSH client is started with the testbed's own `known_hosts` file and
  strict host key checking; it also reads its usual configuration
  (`~/.ssh/config`, the system `ssh_config`).

## What it writes

Everything goes under the directory the command is run in, or where
`--base-dir` and `--output` say (`INSTALL-OFFLINE.md`, "Where the Collector
keeps its data"). The command sets its umask to 077 before it does anything
else (`tests/test_cli.py`,
`test_main_sets_the_umask_to_077_before_anything_runs`). The directories and
files below are in addition created with explicit modes, so they do not
depend on the umask:

| Path | Mode | Content |
|---|---|---|
| the snapshots directory, each snapshot and every directory below | 0700 | |
| `<snapshot>/<device>/raw/*.txt`, `state/*.json` | 0600 | `show` output with secrets replaced; the same, parsed |
| `<snapshot>/<device>/connect.log` | 0600 | the SSH login dialog, redacted |
| `<snapshot>/session.log` (`--session-log` only) | 0600 | every device's dialog joined, redacted |
| `<snapshot>/manifest.json`, `collect.log` | 0600 | what was collected and how, every failure with its text redacted (see "Limits") |
| `disconet.db` in the snapshots directory, and SQLite's files beside it | 0600 | every run of every device |
| `known_hosts` beside the testbed | 0600 | the host keys an engineer accepted |
| the testbed `init` writes | 0600 | device addresses and names, `%ENV{...}` references, a jump host user name if `--jump-user` gave one; no password |
| `<testbed>.bak`, then `.bak.1`, `.bak.2` (`init --force`, `finalize`) | 0600 | the testbed as it was before it was replaced or corrected; an existing backup is never overwritten |
| `<id>.export.tar.gz` | 0600 | one snapshot packed to send; never a log, `known_hosts` or the database |
| `~/.config/disconet/export_ed25519.pem` (`export --sign` only) | 0600, directory 0700 | your export signing key |

Observed for this document, and repeated by the test suite on every change
(`tests/test_secret_paths.py`, `AWholeRunKeepsEverySecretToItself`): `collect
-v --session-log` and `export` through the command line against the mock
device, with the shell's umask at 022 and the home and temporary directories
pointed at empty ones, wrote every directory with mode 700 and every file
with mode 600, and left the home and temporary directories empty. The modes
of the snapshot and the database are also asserted one by one in
`tests/test_private_modes.py`.

Outside those places the Collector writes nothing that stays. While `export`
writes an archive, a scratch file of mode 600 stands beside the destination
and is renamed into place. In the system temporary directory the traced run
showed only the scratch files of the library lookup named under "Network"
(the compiler's own, holding nothing of the run) and unnamed files Python's
`tempfile` removed again; unicon's session log is directed into the snapshot,
and a `<device>-*.log` an interrupted session left in the temporary
directory is removed at the start of the next `collect`.

### Limits you should know

- **Redaction is a set of patterns.** A secret typed where no keyword
  precedes it survives, user names and what operators wrote in descriptions
  are kept, and a platform outside the support list is not covered.
  `README.md` lists the limits and gives two `grep` commands for reading a
  snapshot before it is sent anywhere. Treat a snapshot as you would a
  configuration backup.
- **While a session runs, its transcript is in the clear.** unicon writes
  the login dialog as it happens, to `connect.log.tmp`, a mode-600 file
  inside the snapshot. A device does not echo a password typed at a password
  prompt, but one sent when the device was not asking for it is echoed, and
  is then in that file until the session ends and the file is redacted and
  removed. A process killed outright (`kill -9`, power loss) leaves the clear
  file behind; the next `collect` with the same `--base-dir` redacts and
  removes what it finds, and until then look for `connect.log.tmp` in the
  snapshot and delete it.
- **A testbed you write has the mode you gave it, and a password written
  into it is as safe as that file.** The Collector does not check or warn.
  Use `%ENV{...}`.
- **A password in an environment variable is visible to what you start from
  that shell**, the lookups named under "Network" among it.
- **`-v` prints the SSH login dialog to the terminal**, with the same
  redaction as the transcript. Do not paste it into a ticket without reading
  it.
- **What a failure says is redacted by the same patterns, and by no more.**
  A parser that cannot read a line quotes it, unicon quotes the buffer it
  was waiting on, and a library prints the arguments it was given. Every
  such text the Collector reports (a command's `detail` and a device's
  `error` in the manifest, which an export carries; `collect.log`,
  including the traceback of an unexpected error; the terminal, including
  what pyATS, unicon and Genie log there and the traceback of a defect that
  stops the command) first loses: what the redaction would replace in a
  device line, wherever in the text a word can begin: in quotes or brackets
  of any kind, after a colon, in the middle of a sentence, after the sign of
  a diff, or in a buffer printed with its line breaks, backspaces and
  terminal sequences escaped (`\r\n`, `\x08`, `\x1b[K`); a value
  printed beside a name ending in `password`, `passwd`, `passphrase`,
  `secret`, `community`, `psk` or `key`, with the word after it where the
  value only names an encoding (`password: 7 ...`), to its closing bracket
  where it is a list or a mapping, and to the end of the line where its
  quote is never closed; the content of an `%ENC{...}`; and
  the values of the testbed's credentials, while a collection runs. Held by
  `tests/test_failure_redaction.py`, whose cases fail on the build before
  this one, where such text was reported as the library wrote it
  (`CHANGELOG.md`). What this does not do: it knows no syntax the patterns
  do not know; a secret a library repeats with no keyword and no name beside
  it (`sendline(x)`) is found only if it is a credential of the testbed, of
  four characters or more; a value printed beside its name is taken as one
  word unless it is quoted or bracketed, so an unquoted value with a space
  in it keeps its second word, and one printed on the line after its name,
  or between tags (`<password>x</password>`), is not found; a name the list
  above does not end in (`token`, `pwd`, `enable=`) marks nothing; a
  traceback's source lines and file names are
  printed as they are; the messages of `export` and `verify`, which read the
  already redacted snapshot, and of a signing key or a file that cannot be
  read, are the operating system's or the library's own words and are not
  passed through it; and it has been run against made-up failures and
  unicon's mock device, not against the failures of a real device. It can
  also cut more than it needs to: a device line quoted without quotation
  marks takes the rest of its line with it, and a sentence that uses
  `password`, `secret` or `key` as plain words can lose what follows them.
- **A testbed that will not load is reported without its credentials, by
  the rules the export uses.** The message has every value an export would
  replace taken out (`tests/test_secret_paths.py`,
  `PyatsItselfRefusingATestbedLeaksNothing`); a password stored under a key
  whose name says nothing of a secret is not recognised there either. Before
  the build this document describes, the message could quote a password
  (`CHANGELOG.md`).
- **An existing directory of your own is used as it is.** A snapshots
  directory found open to other accounts is set to 0700 with a warning; files
  already inside keep their modes. A working directory or an `--output`
  directory you created is left alone.
- **Root on the machine is not defended against**, and neither is another
  process running as the same user. Nothing is encrypted at rest, and the
  Collector does not encrypt the archive: you do, to the recipient's key.
- **Windows and macOS** are outside this document.

## Credentials and keys

| Secret | Where | Protection |
|---|---|---|
| Device user name, password, enable password; jump host credentials | Wherever your testbed says: environment variables through `%ENV{NAME}` (recommended), a prompt through `%ASK{}`, or the testbed file itself. A testbed `init` writes always refers to `DISCONET_*` variables; for `init --check` and the jump host sweep, a variable that is not set is asked for at the terminal without echo and held in that process only | Read by pyATS and typed into the session. The Collector passes them to no command line and writes them to no file. In the transcript and in `-v` output, what is typed at a password prompt is replaced, and the values of the testbed's credentials are replaced wherever they appear. `export` replaces every credential in the copy of the testbed it packs, and `verify` refuses an archive whose testbed holds one |
| SSH host keys of devices | `known_hosts` beside the testbed, mode 600 | Pinned on first use only when an engineer compares the fingerprint and types `y`; a changed key is refused |
| Export signing key (optional, `export --sign`) | `~/.config/disconet/export_ed25519.pem`, or the file `--key` names | Ed25519, created on first use with mode 600 in a directory of mode 700; a key file that other accounts can read is refused (`netstate/signing.py`) |
| Secrets in device output (passwords, keys, SNMP communities) | Replaced before the answer is written | See "Limits" above |

How the first and last rows were checked: `tests/test_secret_paths.py` plants
a made-up login password in the testbed, an enable password in the
environment, and passwords, a community string and a routing key in the
configuration the mock device shows, runs `collect -v --session-log` and
`export`, and fails if any of them is on the terminal, in any file the run
wrote, or in the archive. In that run nothing fails; the case in which a
library fails and quotes what it was reading is held separately, by
`tests/test_failure_redaction.py`, with a stand-in device whose every error
quotes a planted secret, through `run_collect` to the manifest, `collect.log`
and what is logged. What neither covers: a real device's dialog, a jump
host, and secrets in syntax the redaction patterns do not know.

No credential is in the repository or the bundle. The repository holds no
private key, and `tests/test_hygiene.py` fails if a public address or a
name outside the made-up convention is ever tracked.

## What data is stored and what leaves the machine

Stored: the table under "What it writes". All of it describes your network;
none of it is encrypted at rest. It stays until you delete it.

Leaves the machine:

- to your devices: the login and the allowlisted commands; from `init`, a
  TCP connect to ports 22 and 23 of each address, and with `--check` a
  login with no command after it;
- to a jump host given to `init`: the login, and the probe described under
  "Network";
- an export archive, when your engineer sends it. `export` writes a file; it
  transmits nothing. The archive holds the manifest, the redacted raw text
  and parsed state, and the testbed with every credential replaced
  (`README.md`, "What the export holds").

The Collector sends nothing to its vendor, in any mode.

## Dependencies

Installed by the offline bundle, with exact versions and file hashes in
`requirements-py3.11.txt` (127 third-party packages) and
`requirements-py3.12.txt` (129) and in the SBOMs (`sbom-py3.11.cdx.json`,
`sbom-py3.12.cdx.json`, CycloneDX 1.6). `THIRD-PARTY-NOTICES.txt` gives the
licence, the source location and the licence text of each; the bundle build
fails if a package's licence cannot be determined. The notices are the
complete record of licences, the SBOMs are not: four components (cookiecutter,
protobuf, pyftpdlib, setuptools) have no licence field in the SBOMs, because
the SBOM takes licences from each package's own metadata, which for these
four declares none in a form it reads. Their licences are in
`THIRD-PARTY-NOTICES.txt` (BSD-3-Clause, BSD-3-Clause, MIT, MIT).

The Collector itself declares these (`pyproject.toml`):

| Package | Licence | Why it is there |
|---|---|---|
| pyats, genie, unicon (26.10) | Apache-2.0 | load the testbed, log in, parse `show` output |
| pyyaml (6.0.3) | MIT | the allowlist and the testbed |
| cryptography (50.0.2) | Apache-2.0 OR BSD-3-Clause | the optional Ed25519 signature on an export; used by asyncssh |
| asyncssh (2.24.1) | EPL-2.0 OR GPL-2.0-or-later | the SSH client for devices with a short host key |

Everything else is there because pyATS requires it. The Collector depends on
`pyats[full]`, the complete pyATS distribution, which includes parts the
Collector never calls: a test runner (`easypy`, `kleenex`), Robot Framework,
clients for traffic generators and for REST, NETCONF and gRPC management
interfaces, an FTP and a TFTP server library (`pyftpdlib`, `tftpy`), and a
web viewer for pyATS's own logs (`python-socketio`, `python-engineio`,
`aiohttp`). They are installed, so they are on the disk and in the SBOM; the
Collector's code imports none of them.

The installation's `bin/` directory therefore also contains commands that
are not the Collector and are not bound by anything in this document, among
them `pyats`, `genie`, `robot`, `tftpy_server.py`, `ftpbench`,
`mock_device_cli` and `yamllint`. `pyats` and `genie` in particular can
configure devices. They are not started by the Collector. If your policy is
that only reviewed commands may exist on the host, remove them from `bin/`
after installing or restrict who may enter the directory.

### Copyleft and reciprocal licences in the bundle

**The wheelhouse contains these ten packages under GPL, LGPL, MPL, EPL or
Artistic terms, the last of them for a library inside its wheel.** They are
shipped unmodified, as published on PyPI, with
their licence texts and source locations in `THIRD-PARTY-NOTICES.txt`
("COPYLEFT AND RECIPROCAL LICENCES"). None is part of the Collector's own
code, which is Apache-2.0.

| Package | Version | Licence | Required by | Note |
|---|---|---|---|---|
| **yamllint** | 1.38.0 | **GPL-3.0-or-later** | pyats.topology | The one strong-copyleft package. pyATS declares it to check testbed files; a collection does not load it (`tests/test_security_posture.py`). It cannot be left out while pyATS is installed with its declared requirements |
| **asyncssh** | 2.24.1 | EPL-2.0 OR GPL-2.0-or-later | **the Collector directly**; also genie.libs.filetransferutils | distributed under EPL-2.0, the licence we elect; imported by our code as a separate, unmodified library |
| paramiko | 5.1.0 | LGPL-2.1 | ncclient and yang.connector (pyATS's NETCONF connector) | not imported by the Collector |
| chardet | 4.0.0 | LGPL-2.1-or-later | pyats.log, which holds it below 5.0 | |
| text-unidecode | 1.3 | Artistic-1.0-Perl OR GPL-2.0-or-later | python-slugify, for cookiecutter, which `pyats[full]` adds | distributed under the Artistic License |
| certifi | 2026.10.23 | MPL-2.0 | requests | a file of root certificates |
| tqdm | 4.70.1 | MPL-2.0 AND MIT | genie | |
| pathspec | 1.1.1 | MPL-2.0 | yamllint | |
| bidict | 0.24.1 | MPL-2.0 | python-socketio | |
| lxml | 6.1.3 | BSD-3-Clause AND MIT AND Zlib AND LGPL-2.1-or-later | ncclient and yang.connector (pyATS's NETCONF connector) | lxml itself is BSD-3-Clause, and that is all its metadata says. Its Linux wheel is linked statically with libxml2, libxslt and libexslt (MIT), zlib (Zlib) and GNU libiconv, which is LGPL-2.1-or-later; the wheel's own `LICENSES.txt` says so and carries no LGPL text, so the notices add it. Not imported by the Collector |

One of the ten is the Collector's own choice: asyncssh. The other nine are
runtime requirements of pyATS or of its dependencies.

No copyleft package is in the bundle for development only. The development
tools (the lint and type check, the property tests' `hypothesis`, which is
MPL-2.0, and the mutation harness) are pinned in `constraints/dev.txt`, are
in no extra of the package, and are not in the bundle's lock; a test holds
the lock to that (`tests/test_packaging.py`).

Receiving these packages inside our bundle gives you the rights their
licences give, including to obtain the source: every one is published with
its source on PyPI, at the address the notices file gives for the exact
version.

Things a reviewer may otherwise miss:

- **setuptools and wheel are installed as runtime packages** (79.0.1 and
  0.48.0), because several pyATS packages require them. The setuptools wheel
  contains private copies of other packages under `setuptools/_vendor/`, one
  of which, `autocommand` 2.2.2, is LGPL-3.0. The SBOM lists setuptools, not
  the copies inside it.
- **Five packages have no wheel on PyPI and are built on our build host**
  from the published source archive, whose hash is checked against the lock:
  `backports.ssl`, `backports.ssl-match-hostname`, `f5-icontrol-rest`,
  `pyftpdlib` and `tftpy`, at the versions the requirements files give. All
  five are pure Python. The requirements files mark them. For these five, the
  hash in the requirements file identifies the wheel we built, not a file you
  can download from PyPI and compare.
- **Compiled libraries inside wheels are not in the SBOM**, which lists
  Python packages. The `cryptography` wheel (50.0.2) contains its own OpenSSL
  (4.0.3); `lxml` contains libxml2 and libxslt; `pynacl` contains libsodium;
  `grpcio` contains its own TLS library. They do not use the system's copies,
  so a fix for one of them reaches the installation through a new bundle, not
  through your operating system's updates. The reverse holds for what the
  bundle does not contain: the SSH sessions use the system's OpenSSH.
- **pyATS, Genie and unicon ship compiled modules** (`.so` files) built by
  Cisco for `manylinux2014`; their Python source is not in the wheels. They
  are Apache-2.0, but what is installed cannot be read on the host as most
  Python packages can.
- pip is not shipped in the bundle. The install uses the pip that comes with
  your Python.

### Vulnerability audit

`pip-audit` 2.10.1 against the locked dependencies
(`constraints/bundle-py3.11.txt`, `constraints/bundle-py3.12.txt`), last run
for this document on 2026-12-07. It reports six advisories in three packages.
**None is fixed in this bundle, and each is accepted for the reason given.**
The fixed releases cannot be installed: pyATS 26.10 declares
`python-engineio<4.10.0` and `python-socketio<5.11.3` (in `pyats.log`) and
`setuptools<80.0.0` (in `pyats.easypy`), and the installation would fail its
own dependency check.

| Advisory | Package | What it is | Why it does not reach the Collector |
|---|---|---|---|
| PYSEC-2026-3032 | python-engineio 4.9.1 | a client can make an Engine.IO **server** create threads without limit | The Collector starts no Engine.IO or Socket.IO server and opens no listening port. The library is in the bundle for pyATS's web log viewer (`pyats logs view`), which the Collector never runs |
| PYSEC-2026-3033 | python-engineio 4.9.1 | an Engine.IO **server** loads oversized messages into memory | as above |
| PYSEC-2026-1854 | python-socketio 5.11.2 | code execution through pickle in a multi-server Socket.IO deployment whose message queue the attacker already controls | as above; there is no server and no message queue |
| PYSEC-2026-3042 | python-socketio 5.11.2 | a Socket.IO **server** keeps incomplete binary messages in memory | as above |
| PYSEC-2026-3447 | setuptools 79.0.1 | when *building a source distribution* on macOS, an exclude rule can miss a file | The Collector builds nothing and the bundle is for Linux; setuptools is present because pyATS packages require it |
| GHSA-xmj3-9gf7-h52w | setuptools 79.0.1 | on Windows, installing a crafted wheel through setuptools' legacy egg path can create a file outside the target | Linux only; the Collector installs nothing at run time |

The fixed release of each, as pip-audit reports it, is in the bundle's
`pip-audit-py3.11.json` and `pip-audit-py3.12.json`.

What holds the reasoning in place: `tests/test_security_posture.py` takes the
whole collection described under "Network" (login, enable, commands, a Genie
parse, in a fresh interpreter) and fails if `socketio`, `engineio`,
`aiohttp`, `setuptools` or `pkg_resources` was loaded; fails if the
Collector's own code imports the affected packages; fails if pyATS no longer
forbids the fixed releases (the exception must then be removed, not kept);
and fails if the list here and the list the build accepts
(`BUNDLE_AUDIT_IGNORE` in `tools/bundle.conf`) differ.

What remains true in spite of it: the vulnerable code is on the disk. Anyone
who runs `pyats logs view` from the installation's `bin/` starts the affected
server on that machine. Do not, or remove that command.

The audit runs again every time a bundle is built, and the build fails on any
finding that is not in the list above. Each bundle carries the result it was
built with and `BUILD-INFO.txt` names the accepted advisories. An audit shows
what was known on the day it ran; for a bundle you have had for a while, ask
us for the current state or give the SBOM to your own vulnerability scanner.
Your scanner will report the six above.

## How the bundle is built and how you can check it

- Dependencies are locked to exact versions with the SHA-256 of every file
  PyPI publishes for them, held to the versions the test suite runs on. The
  build downloads wheels for Linux x86_64 with glibc 2.28, and pip checks
  each against the lock. The five packages without a wheel are built from
  their hash-checked source archives, as said above.
- The build installs the bundle into a fresh environment with the package
  index disabled, runs the commands, and only then writes the SBOM, the
  notices and `SHA256SUMS`. The CI workflow repeats this on every pull
  request, for Python 3.11 and 3.12, and installs the archive once more in an
  AlmaLinux 8 container (glibc 2.28) that has no network interface.
- `SHA256SUMS` and the archive are signed by hand with our GPG key. The key
  is not in any repository or CI system, and the signing script only uses a
  key that is already in the operator's keyring. The fingerprint is in
  `SECURITY.md`, in `INSTALL-OFFLINE.md` and on the Security page of
  woohoo-solutions.com. `INSTALL-OFFLINE.md` gives the commands to verify the
  signature with `gpgv` against a keyring that holds only that key, the
  checksums, and the hash of every wheel at install time.
- `BUILD-INFO.txt` names the source commit and the versions of the build
  tools.
- The same source is also published to PyPI as `disconet-collector`, by the
  repository's release workflow. The bundle is a separate artefact: its
  wheel is built from the commit `BUILD-INFO.txt` names, not downloaded.

## Reporting a vulnerability

Privately, by e-mail to **info@woohoo-solutions.com** with "Collector
security" in the subject; `SECURITY.md` has the GPG fingerprint for encrypted
reports, what to include and what is in scope. We confirm receipt within 5
working days and ask for 90 days before publication. Only the latest release
gets fixes.
