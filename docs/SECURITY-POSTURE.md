# DiscoNet Collector: security posture

For the person who reviews the Collector before it is allowed onto a network:
what it connects to, what it reads and writes, how it handles credentials,
what it depends on, and how to report a problem. It describes version 0.5.1
as built into the offline bundle, on Linux. Where a test holds a statement in
place, the test is named.

`README.md` (in the bundle) is the operator's guide and the companion to this
document. It lists exactly what is sent to a device, the order in which ways
in are tried, what redaction replaces and what it cannot, and what an export
holds. This document does not repeat those lists.

## Scope and responsibility

The Collector is run by the customer, against the customer's own network,
from a host of the customer's. It reaches each device with the access that
device already has in place, and does not restrict it:

- SSH, where the device offers it;
- SSH with the legacy algorithms an old image is limited to (SHA-1 key
  exchange, `ssh-rsa`, CBC ciphers);
- SSH to a device whose RSA host key is shorter than 1024 bits, which
  OpenSSH refuses and the Collector's own client accepts;
- Telnet, wherever no SSH route got as far as asking for a credential and
  TCP/23 answers. That is a device with no SSH, and also one whose SSH
  neither client could negotiate with, one that closed the SSH connection
  before the key exchange (every VTY line in use, an access list, a
  connection limit), and any device when the collecting host has no `ssh`
  program.

The Collector introduced none of this. Whether a device should still accept
Telnet or a 512-bit host key is a question about the network, and it is
answered by an assessment of the network, not by a collection tool declining
to log in. What the Collector contributes to that assessment is a **record,
per device, of how the device was reached** (the `access` record, under
"What data is stored and what leaves the machine").

What the Collector itself answers for is what the rest of this document
describes: what it sends, where it connects, what it stores and how, what an
export and a support bundle contain, and that a device whose host key has
changed is refused.

## Summary

| Question | Answer |
|---|---|
| Outbound network connections | `collect`: to the devices and jump hosts in your testbed, over SSH or Telnet, and to nothing else. `init`: one TCP connect to port 22, then 23, of every address in the subnets and the list you give it, from this machine or, with `--jump-host`, from that host over one SSH session; with `--check`, one login to each device found. `finalize`, `export`, `verify`, `support-bundle`: none. No listening ports |
| Protocols used towards devices | SSH; SSH with legacy algorithms; Telnet. Tried in a fixed order, by default, as each device requires; `--no-legacy-ssh` and `--no-telnet` switch the weaker ones off for a run. Which one reached each device is recorded |
| Processes started | The system's `ssh`, `ssh-keyscan` and, for Telnet devices, `telnet`; its own SSH client (the same Python) for a device OpenSSH refuses. The libraries under it run a few local lookups (`git version`, `uname`, `lsb_release`, `file`); see "Network" |
| Runs as | The engineer who runs the command. No root, no service, no daemon, no scheduled job |
| Device credentials | Named in the testbed as environment variables (`%ENV{...}`); typed at the terminal when not set, held in memory for that run; typed into the session by pyATS. The Collector's own code writes them to no snapshot, log, database, export or support bundle; where a transcript or a library's failure message repeats one, its value is replaced before the text is written (a value under four characters is not searched for) |
| SSH host keys | A new key is pinned on first use in `known_hosts` beside the testbed, and recorded as accepted on first use and confirmed by nobody. A changed key is refused. `--strict-host-keys` asks an engineer before pinning |
| SNMP communities, keys, passwords in device configurations | Replaced by `<REDACTED BY DISCONET>` in everything the Collector keeps: raw output, parsed state, the manifest, the logs and failure messages are written redacted. One file is in clear while a device is being collected, the session transcript (`connect.log.tmp`, mode 600), which holds the configuration as the device showed it; it is redacted and deleted when the session ends. For an HA pair, each route processor's own session file (`connect.log_a.log`, created mode 600 before the session) is redacted into `connect_a.log` and deleted the same way; 0.5.0 left those in clear, mode 666, and the next run's sweep redacts any it finds. Pattern-based: the limits are in `README.md`, "Redaction, and its limits", and under "Limits you should know" below. The Collector itself speaks no SNMP |
| Secrets it holds | None of its own. Optionally one Ed25519 key of yours, to sign exports |
| Data that leaves the machine | To devices: the login and allowlisted `show` commands. To us: nothing. An export or a support bundle is a file, and leaves only when your engineer sends it |
| What it stores | Redacted device output, parsed state, a database of every run; in files and directories only the owner can read |
| Logs, telemetry, crash reports, update checks | No telemetry, no update check, nothing sent. One redacted session transcript per device (one per route processor, too, for an HA pair) and one run log, inside the snapshot; an internal error writes a redacted report to a local file |
| Third-party code | 127 packages on Python 3.11, 129 on 3.12; most arrive with Cisco's pyATS. **Ten carry a copyleft or reciprocal licence, one of them GPL-3.0**; see "Dependencies" |
| Known vulnerabilities in dependencies | **Six advisories in three packages are accepted**, because pyATS pins those packages below the fixed releases and the Collector does not load the affected code; see "Vulnerability audit" |

## What the Collector is

A command-line tool for a network engineer, in one Python package
(`netstate`, distributed as `disconet-collector`, Apache-2.0, public at
github.com/woohoo-solutions/collector). Its commands:

- `init` writes the testbed file from a management range or a list of
  addresses;
- `collect` logs in to the devices named in the testbed and records the
  output of an allowlisted set of `show` commands, replacing secrets as it
  goes, then corrects the testbed from what the devices proved;
- `finalize` makes that correction from runs already on disk;
- `export` packs one collection into an archive, and `verify` checks such an
  archive;
- `support-bundle` packs a run's log and failure messages into an archive
  for whoever is asked for help.

It never configures a device. It writes no documents and uses no language
model. It supports Cisco IOS, IOS-XE, IOS-XR, NX-OS and ASA and Juniper
Junos; a device of any other kind is skipped.

No independent party has assessed the Collector.

## Field status

Version 0.5.1 is verified by its test suite: against fake devices, against
unicon's mock device (a local program standing in for a router: login,
enable, `show` commands, a real Genie parse), and, for the Collector's own
SSH client, against local SSH servers, one of which offers only what old IOS
offers. 0.5.1 has not been run against real equipment; its corrections
(CHANGELOG, 0.5.1, "Security") are proven by tests only. Version 0.5.0 has
been run by its owner against **one real device**, a Cisco 1812
router on IOS 12.4(15)T6, over SSH with `--no-telnet --strict-host-keys`.
**Not proven on real equipment**: collection over Telnet, which is on by
default, a jump host, any switch and any other operating system or version.
`README.md`, "Field status", lists what that run showed and what it did not.

What that means for a reviewer: the statements below about the Collector's
own code (what it imports, what it writes and with which modes, what an
archive contains) are held by tests and do not depend on a device. The
statements about a session through the real `ssh`, `ssh-keyscan` and `telnet`
to a real device or through a real jump host rest on the code, on fakes and,
for SSH, on that one router.
If your review needs more, run a collection against a lab device with the
host's outbound traffic logged.

The repository's history records one field run of the engine before this
command line existed (21 Nexus 9000 switches on NX-OS, 13 November 2026,
release 0.2.1); `README.md`, "Field status", says what that does and does
not cover. That section is the one place field status is kept; this one
repeats it for the reviewer who has only this document.

## Network

### Where the code can open a connection

Of the package's twenty-seven source files, four import a module that can
open a connection or start a process:

- `netstate/collector.py` imports `subprocess` and uses it for one thing:
  `ssh -Q <family>`, which asks the local SSH client which algorithms it
  knows and contacts nothing. The same file drives the device sessions
  through pyATS and unicon, which it imports inside the functions that log
  in; unicon starts the system's `ssh` or `telnet` in a terminal of its own.
- `netstate/hostkeys.py` imports `subprocess` to run `ssh-keyscan` against a
  device's address and port, to read the host key that is then pinned.
- `netstate/legacyssh.py` imports `asyncio` and `asyncssh`: the Collector's
  own SSH client, used for a device the system's OpenSSH refuses outright.
- `netstate/probe.py` imports `socket` for one TCP connection to one port of
  one address, which reads at most one banner line and sends nothing.
  `collect` makes it to port 22 and port 23 of a device's own address before
  a login is started, to learn in seconds whether anything listens. `init`
  makes it to port 22, then 23, of every address it was given
  (`netstate/inventory.py` decides which; the socket is opened here).

`netstate/logincheck.py` imports pyATS inside the two functions that log in
for `init`: to the jump host for a sweep, and to each device for
`init --check`. It imports none of the modules above.

No other file imports `socket`, `ssl`, `http`, `urllib`, `requests`, `httpx`,
`aiohttp`, `paramiko`, `subprocess`, `asyncio` or any other module of that
kind, and the package contains no HTTP client and no model client.
`tests/test_security_posture.py` (`TheCollectorReachesOutFromFourFiles`)
reads every source file and fails if this stops being true.

### `collect`

Connects to each device in the testbed, through the jump host the testbed
names if any. What is sent, and what never is, is in `README.md`, "What is
sent to a device": the login, a fixed terminal setup, and commands from an
allowlist of `show` commands that is checked when it loads and again before
each command is sent. Each answer is parsed from the text already captured,
with every route from the parser to the session replaced by a stub that
refuses and records (`tests/test_parse_guard.py`).

The ways in, in the order they are tried for a device (`README.md`, "How
devices are reached"):

| | Connects to | With |
|---|---|---|
| SSH | the device's SSH port | the system's OpenSSH client |
| SSH with legacy algorithms, where the device shares no algorithm with the client | the same | the same client, with the algorithms the device offered added to its defaults for this device |
| the Collector's own SSH client, where OpenSSH refuses the device outright (an RSA host key under 1024 bits, a group-exchange modulus under 2048 bits) | the same | `disconet-ssh`, held to the same pinned host key. Not behind a jump host |
| Telnet, only after every SSH route failed before a credential was sent and TCP/23 answers (TCP/22 refused or silent, SSH version 1 only, SSH neither client could negotiate, a connection closed before the key exchange, no `ssh` program on this host), never for an address with a pinned SSH host key, or where the testbed says `protocol: telnet` on the connection the login is made over | the device's port 23 | the system's `telnet`; the login crosses the network in clear |

All four are used by default, as each device requires. `--no-legacy-ssh` and
`--no-telnet` switch the second and the fourth off for a run (and the third
for everything but a short host key), and `custom:` in the testbed does the
same per device. `--no-legacy-ssh` also leaves out, for the run, legacy
algorithm options the testbed itself carries, and a device that legacy SSH
or the Collector's own client would have reached is reported, not sent to
Telnet; Telnet then remains only for the cases no algorithm settles (nothing
on TCP/22, SSH-1 only, a connection closed before the key exchange, no `ssh`
program; not a short RSA host key, which only the Collector's own client
may take, and is otherwise reported); with first-use pinning that leaves Telnet only for an address
contacted for the first time, and a fallback no longer becomes permanent.
A host key whose signature does not verify is refused like a changed key:
neither the Collector's own client nor Telnet is tried after it.
Telnet is never tried after a password was asked for, a login was
refused, a host key was refused or its signature did not verify, for an
address whose SSH host key is pinned, nor after a failure the Collector does
not recognise (with one exception that predates 0.5.1: in a run without
`--no-legacy-ssh`, a login through the Collector's own client that failed
before a password for a reason it does not name may still be followed by
Telnet), so a credential is not sent in clear to a device that had
already been offered it over SSH. A reviewer should read the rule as it is:
a device whose SSH could not be used, and that has no key pinned, can still
be logged into over Telnet when its TCP/23 is open. `--no-telnet` rules that
out, and also refuses, before anything is sent, a device the testbed itself
reaches over Telnet: any connection on the path that says `protocol:
telnet` or is a Telnet command, the device's (only the one the login is
made over with `via=`, where `connections: defaults: via:` or `cli` names
it) and every jump host's at every level, used or not.

Under `--no-telnet` every connection on the path is held to a plain ssh, on the device and on every jump host on the way, at every level. A literal `command:` is accepted only as `ssh [options] [user@]host`: the program `ssh`; the flags `-4`, `-6`, `-q`, `-v`, `-C`, `-A`, `-a`, `-x`, `-X`, `-Y`, `-k`, `-K`, `-T`, `-t`, `-n`, `-N`, `-y`, alone or bundled (`-qC`); `-l`, `-p`, `-i`, `-c`, `-m` and `-e` with a value; `-o` with one of these keys, in any case: Port, User, IdentityFile, IdentitiesOnly, ConnectTimeout, ServerAliveInterval, ServerAliveCountMax, StrictHostKeyChecking, UserKnownHostsFile, GlobalKnownHostsFile, HostKeyAlias, CheckHostIP, KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, PubkeyAcceptedKeyTypes, RequiredRSASize, PreferredAuthentications, PasswordAuthentication, KbdInteractiveAuthentication, GSSAPIAuthentication, PubkeyAuthentication, NumberOfPasswordPrompts, LogLevel, BatchMode, AddressFamily, Compression, ConnectionAttempts, TCPKeepAlive, ControlMaster, ControlPath, ControlPersist, ForwardAgent, RequestTTY, SendEnv, SetEnv, HashKnownHosts, UpdateHostKeys, CertificateFile, IdentityAgent, AddKeysToAgent, EscapeChar; options may stand before or after the one destination, and nothing that is not an option may follow it; an `ssh://` URI is refused. Every word may hold only letters, digits and `@ . _ : % + = , / ~ [ ] -` (an `-o` value may also hold a blank and `^`), so shell syntax is refused, and so is `-i "/home/a b/key"`; no command or option may hold a control character. Anything else (`-W`, `-J`, ProxyJump, ProxyCommand, RemoteCommand, LocalCommand, `-F`, a remote command, a shell or wrapper, quoting that does not parse) is refused as `telnet-off` with nothing sent: write a jump host as `proxy:` instead. The same holds for the fields unicon joins into that line: `protocol:` exactly `ssh` (or `telnet`, refused) where no `command:` is set (where one is, the command decides), `port:` a number from 1 to 65535, `ip:` and `host:` an address or hostname not starting with `-`, and every username unicon may choose (the device's, a connection's own `credentials:`, the testbed's, `tacacs:`, except the login name of this machine that pyATS fills `tacacs:` with, where every credential set the device can use gives a username: its own sets, each shadowing the testbed's set of the same name whole, the testbed's, every set of a connection's own `credentials:`, and every `login_creds` entry of every connection, its `arguments:` included; `enable` counts only where a `login_creds` names it; a connection with no `login_creds` logs in with `default`, which must be held somewhere; a set with no username exempts nothing; and only a login name with no leading `-`, blank or control character is ever exempt) without blanks, a leading `-`, shell syntax or control characters. A connection's `ssh_options` are held to the same list; a proxy entry may set only `device:` and `command:`; a connection with an `sshtunnel:` is refused. What is held to this is every connection on the path, used or not, whatever its `protocol:` or `class:`: every connection of the device (only the one the run passes as `via=`, which is `connections: defaults: via:` or else `cli`, where it passes one), every connection of every jump host any of them names, at every level, and every `proxy:` entry and its command at every level. The gate does not model which connection unicon takes: one connection that fails refuses the device. So under `--no-telnet` every connection on the path must pass, used or not: remove unused Telnet entries from jump hosts. A block for an API (`protocol:` exactly `netconf`, `https`, `http`, `restconf`, `rest`, `grpc` or `gnmi`, with no command, no `proxy:` and no `sshtunnel:`) is exempt from the protocol rule only: unicon spawns `<protocol> <host> <port>` for one it chooses, so its `ip:`, `host:` and `port:` are held to the same field rules as any connection. Without `--no-telnet` none of this applies, but for those API block fields, which are checked in every run (0.5.2), and refused as `testbed` with nothing sent. This replaces 0.5.1's earlier attempts to recognise Telnet in a command by
its spellings, each of which left a way past.

In 0.5.0 two of these promises were not kept: with `--no-legacy-ssh`, a
device refused for a group-exchange modulus under 2048 was logged into over
Telnet, and `--no-telnet` was bypassed by a testbed whose
`connections: defaults: via:` named a Telnet connection. Both are corrected
in 0.5.1 (CHANGELOG, 0.5.1, "Security").

Before a login, a directly reached device is asked once over TCP on port 22
and, where Telnet could be the way in, port 23: a connect, nothing sent,
2.5 seconds at most. Nothing is asked behind a jump host.

**Host keys.** Every SSH session `collect` opens runs with strict host
key checking against one `known_hosts` file beside the testbed (`init
--check` is described under `init`). That includes the first jump host of
a login, which this machine's client opens whatever the jump host's own
`proxy:` says (0.5.0 left that line without the pins, and its key went to
`~/.ssh/known_hosts`); a connection written with `host:` rather than `ip:`;
a literal `command:` that is a plain ssh command, and the command of a
jump host's own `proxy:` entry, which unicon spawns from this machine in
place of the jump host's line: the pin options are put right after `ssh`.
A literal command that is not a plain ssh command is outside the
Collector's host-key policy, and the run log says so. A connection whose
`protocol:` is not exactly `ssh` or `telnet` (`ssh -v`,
`ssh -oStrictHostKeyChecking=no`, a path, `ssh ` with a blank) is refused
in every run (`testbed`; under `--no-telnet`, `telnet-off`): unicon spawns
the program it names, and builds no `ssh_options` into it. An API block
(`netconf`, `https`, `http`, `restconf`, `rest`, `grpc` or `gnmi`, with no
command, proxy or tunnel) is exempt from this rule. A device that
another device of the same run reaches as its first jump host, and that is
itself reached through a `proxy:` of its own, is refused for its own login
(`jump-host-collected`): its connection carries this machine's pins for the
hop, and cannot also be typed on its own jump host; collect it on its own
(`collect --devices <name>`). A key seen
for the first time is read with `ssh-keyscan` (with the Collector's own SSH
client where that program is not installed) and pinned there by the login
that first meets it, without a question, and the file records it as
`accepted on first use: the fingerprint was confirmed by nobody`. The
manifest reports that origin for the device on every later run. A key that
differs from the pinned one is refused, and no other way in is tried for
that device. With `--strict-host-keys`, each new key is shown to an engineer
at the terminal and pinned only on `y`; with nobody at a terminal it is
refused. Behind a jump host, the device's key is checked by the jump host's
own SSH client; its first-use question is answered from the estate's
`known_hosts`: yes where the key shown is the one pinned for that address,
no where the address is pinned with another key or the question cannot be
read, yes on first use only where nothing pins the address (no under
`--strict-host-keys`). The manifest records that the jump host checked the
key.

What widens the set of devices contacted, only where you ask for it:

| | Connects to |
|---|---|
| `--crawl` with `--crawl-scope` | switches the collected devices name over CDP or LLDP, only inside the subnets you gave, with the same login and the same allowlist |
| `--verify-reachability` | nothing from this host: the device is asked to `ping` addresses it learned itself |

Nothing else is contacted: no vendor server, no licence check, no telemetry,
no update check. DNS is used if the testbed names a device by name instead of
by address.

How this is held:

- by reading the code, as above;
- by test: `tests/test_security_posture.py`
  (`AWholeCollectionReachesNothingButItsDevice`) runs the installed command
  line against unicon's mock device in an interpreter that records every
  socket and process event Python reports, and fails if the run connects,
  resolves anything, or binds anything except the one bind described below;
- by one observation of that same run under `strace -f`, made on 2026-12-07
  with version 0.4.5 (Python 3.12, pyATS 26.10) and not repeated for 0.5.0:
  no `connect`, `bind`, `sendto` or `listen` system call to any network
  address, in the Collector or in any process it started. The only socket
  calls were lookups of the local name service socket
  (`/var/run/nscd/socket`).

One bind is not the Collector's and does not reach the network: urllib3,
which pyATS imports through `requests`, checks when it is imported whether
the host supports IPv6 by binding a socket to the IPv6 loopback address `::1`
on port 0 and closing it at once. It never listens on it, and nothing is sent
or received. On a host without IPv6 the socket cannot be created and there is
no bind at all; a host with IPv6 that audits socket calls will see this one
bind to `::1` per `collect`. The test above allows exactly that event and no
other.

The libraries under the Collector start a few programs of their own while a
collection runs. None is the Collector's code and none leaves the machine,
but a host that records process starts will show them: `git version` (twice;
GitPython, which pyATS imports), `uname -rs` and `lsb_release -a` (the
`distro` package), `file -b <the Python binary>` (Python's `platform`
module), and, where a compiler is installed, `ldconfig -p`, `gcc` and `ld`
looking for an optional library by name (Python's
`ctypes.util.find_library`). They run with the environment of the command,
which includes the device passwords if they were exported or typed at the
Collector's prompt; they are the system's own binaries, found on your `PATH`.

### `init`

Builds the testbed file, and contacts only what it is pointed at:

- **The sweep.** For every host address of each `--subnet`, and every
  address in the `--addresses` file, one TCP connect to port 22 and, where
  22 did not answer, one to port 23. Nothing is sent on either; one banner
  line is read from an SSH listener. The number of addresses is printed
  before the first is tried; more than a /16 (65,534 addresses) is asked
  about at a terminal and refused without one unless `--yes` is given
  (0.5.0 swept any size without a question). A sweep of a large range is a
  port scan of two ports to anything watching the network, and is the
  operator's to announce.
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
  time. It is not `collect`'s code path, and 0.5.0's document said it was:
  it has no access order (no legacy-SSH retry, the Collector's own SSH
  client only for a short RSA host key, no Telnet fallback), and it asks at
  the terminal about a host key it has not seen and refuses it with nobody
  there, rather than pinning it on first use; a jump host's first-use
  question is answered no. Nothing is sent after the login but, where pyATS
  lands at a privileged prompt, one `enable` with no password (0.5.0 sent
  `enable`, and the enable password, on IOS, IOS-XE and ASA). A
  failed login is read as `collect` reads it, and after two refusals in a
  row of one account (one username, whichever password set) no further
  device is tried with it. What it prints is redacted with the testbed's
  credentials.

### `finalize`

Reads the manifests of the runs it applies and the testbed file, and
rewrites the testbed, keeping the file as it was beside it. It opens no
connection and loads no pyATS. `collect` does the same after each run unless
`--no-finalize` is given.

### `export`, `verify`, `support-bundle`

Work on files on the machine and open no connection. The recorded run above
shows `export` touching no socket and starting no process at all
(`test_export_touches_no_socket_and_starts_no_process`); `verify` needs
neither pyATS nor a device. `support-bundle` reads one run's directory and
writes one archive; it transmits nothing.

### How to make sure nothing leaves

There is no setting to turn off, because there is no outbound call other
than to the devices. A firewall rule that allows the host only SSH (and
Telnet, where devices need it) to the management addresses is consistent
with everything the Collector does. An export is a file; moving it is your
engineer's act, and the Collector tells them to encrypt it first.

## What protects the account it logs in with

The Collector logs in with a credential of yours, to many devices, and AAA
may lock an account after a few refusals. For each credential, one device is
logged in to alone before the others; if it refuses the credential, no other
device is touched with it. During the run, logins with a credential stop
after two devices in a row refuse it. No more logins with one credential are
under way without a verdict than that count still allows, so a wrong
password meets at most two devices. The same holds for each account a login
types a password for: the device's username, and each jump host on the way
with its own account, whose refusals also count against a username the
devices share. One login is one attempt: the Collector's own SSH client
sends one password per login, whichever method the device asks for it by
(a passcode or token round after it is answered as the device's prompts
say). A login that has reached a password prompt holds its place until its verdict; one that has not gives it up after the hold, so silent addresses do not stall the rest. A device or jump host that takes longer than the hold (20 s, `--login-hold`) to show its password prompt can let a third login, or more, reach the prompt before the first refusal is counted; raise `--login-hold` for such estates. Usernames are compared without regard to case.
A refused login is never repeated within a run; only a transient connect
failure (refused, closed before a prompt, timed out) is tried again. A login
that only timed out is not counted as a refused password: a refusal is read
from unicon's own refusal or from the device's words after a credential
prompt, never from the text of a timeout. `tests/test_robustness.py` and
the 0.5.1 login tests hold this on fakes, unicon's own exceptions and a
local SSH server.

In 0.5.0 the Collector's own SSH client sent a second attempt for each wrong
password, and a login that only timed out stopped the run's logins and blamed
the password. Both are corrected in 0.5.1.

## What it reads

- The testbed you name, and the files beside it that it wrote itself
  (`known_hosts`, `<testbed>.settings.yaml`).
- The allowlist installed with the package (`netstate/commands.yaml`), or the
  one `--commands` names.
- Environment variables: the ones your testbed refers to with `%ENV{...}`
  (resolved by pyATS), and `TERM` in its own SSH client. `collect` and
  `init --check` look whether the `DISCONET_*` variables the testbed names
  are set; one that is not is asked for at the terminal
  (`netstate/credentials.py`), put in the process's environment and written
  nowhere. `init` reads `DISCONET_JUMP_USERNAME` and `DISCONET_JUMP_PASSWORD`
  to log in to a jump host. The values are also read so that they can be
  replaced wherever a transcript or a message repeats them. It reads no
  `.env` file.
- The file `init --addresses` names: text, CSV or `.xlsx` (read as a zip of
  XML with the standard library). In a sheet with a header row only a
  column headed `hostname`, `host name`, `sysname`, `name` or its
  translations names the devices; since 0.5.2 a column headed with a kind
  of equipment (`router`, `switch`, `device` ...) does not, and where no
  header or two of one rank say so, the devices are named by their
  addresses. A warning about the file quotes a column's title only where
  it is an address or name header word, and names any other column by its
  number, so a password in a header cell or in a row read as the header is
  not printed.
- Its own snapshots and database; an archive given to `verify`; the signing
  key, if `export --sign` is used.
- pyATS looks for its own optional configuration in `/etc/pyats.conf`,
  `~/.pyats/pyats.conf` and `pyats.conf` in the installation's directory.
  None is needed and the Collector creates none.
- The SSH client is started with the testbed's own `known_hosts` file and
  strict host key checking, a plain ssh literal command and a jump host's
  own proxy command included (a literal command that is not plain ssh is
  outside that policy, and the run log says so); it also reads its usual
  configuration (`~/.ssh/config`, the system `ssh_config`).

## What it writes

Everything goes under the directory the command is run in, or where
`--base-dir` and `--output` say (`INSTALL-OFFLINE.md`, "Where the Collector
keeps its data"). The command sets its umask to 077 before it does anything
else (`tests/test_cli.py`,
`test_main_sets_the_umask_to_077_before_anything_runs`), so every file below
is created readable by its owner only. The snapshot's directories and files
are in addition created with explicit modes, so they do not depend on the
umask:

| Path | Mode | Content |
|---|---|---|
| the snapshots directory, each snapshot and every directory below | 0700 | |
| `<snapshot>/<device>/raw/*.txt`, `state/*.json` | 0600 | `show` output with secrets replaced; the same, parsed |
| `<snapshot>/<device>/connect.log` | 0600 | the session transcript, redacted: the login and every answer, as the terminal showed them |
| `<snapshot>/<device>/connect.log.tmp`, only while that device is being collected | 0600 | the same transcript in clear, as the session library writes it; redacted into `connect.log` and deleted when the session ends |
| `<snapshot>/session.log` (`--session-log` only) | 0600 | every device's session transcript joined, redacted |
| `<snapshot>/manifest.json`, `collect.log`, `failures.txt` | 0600 | what was collected and how, every failure with its text redacted (see "Limits you should know") |
| `disconet.db` in the snapshots directory, and SQLite's files beside it | 0600 | every run of every device |
| `known_hosts` beside the testbed | 0600 | the pinned host keys, each with a comment saying when and how it was accepted |
| the testbed `init` writes | 0600 | device addresses and names, `%ENV{...}` references, a jump host user name if `--jump-user` gave one; no password |
| `<testbed>.bak`, then `.bak.1`, `.bak.2` (`init --force`, `collect`, `finalize`) | 0600 | the testbed as it was before it was replaced or corrected; an existing backup is never overwritten |
| `<testbed>.settings.yaml` (only if you ask `collect` to remember a choice) | 0600 | two lines: the feature groups and the number of workers |
| `<id>.export.tar.gz` | 0600 | one snapshot packed to send; never a log, `known_hosts` or the database |
| `<id>.support.tar.gz` (`support-bundle`) | 0600 | a run's log, manifest and failure messages, and the login part of each failed device's session transcript; no answer to a show command and no testbed |
| `disconet-collector-error-<time>.log` in the working directory (only after an internal error) | 0600 | the redacted traceback of the defect |
| `~/.config/disconet/export_ed25519.pem` (`export --sign` only) | 0600, directory 0700 | your export signing key |

Repeated by the test suite on every change (`tests/test_secret_paths.py`,
`AWholeRunKeepsEverySecretToItself`): `collect -v --session-log` and `export`
through the command line against the mock device, with the shell's umask at
022 and the home and temporary directories pointed at empty ones, wrote
every directory with mode 700 and every file with mode 600, and left the
home and temporary directories empty. The modes of the snapshot and the
database are also asserted one by one in `tests/test_private_modes.py`.

Outside those places the Collector writes nothing that stays. While `export`
writes an archive, a scratch file of mode 600 stands beside the destination
and is renamed into place. unicon's session log is directed into the
snapshot, and a `<device>-*.log` an interrupted session left in the
temporary directory is removed at the start of the next `collect`.

### Limits you should know

- **A default run trusts the testbed's ssh and telnet fields.** A default
  run does not check ssh/telnet blocks' `host:`, `command:`, `ssh_options`
  or credential usernames; `--no-telnet` does (a known issue of 0.5.1 and
  0.5.2). A crafted testbed with `host: "-oProxyCommand=..."`, a
  `command:`, an `ssh_options` option or a username with a blank can run a
  command on the collecting machine. An API block's fields are checked in
  every run. Under `--no-telnet` every field on the path is, and so is
  this machine's login name where pyATS may take it for
  `tacacs.username`: one with a leading `-`, a blank or a control
  character refuses the device. Review a testbed you did not write, or
  collect with `--no-telnet`.
- **Redaction is a set of patterns.** A secret typed where no keyword
  precedes it survives, user names and what operators wrote in descriptions
  are kept, and a platform outside the support list is not covered.
  `README.md` lists the limits and gives two `grep` commands for reading a
  snapshot before it is sent anywhere. Treat a snapshot as you would a
  configuration backup.
- **While a device is being collected, its session transcript is in the
  clear.** The session library writes everything the session shows, as it
  happens, to `connect.log.tmp`, a mode-600 file in the device's directory
  of the snapshot: the login, and then every answer, the running
  configuration with its secrets among them. (A password typed at a password
  prompt is not echoed by the device; one sent when the device was not
  asking for it is.) When the session ends the file is redacted into
  `connect.log` and removed. A process killed outright (`kill -9`, power
  loss) leaves the clear file behind; the next `collect` with the same
  `--base-dir` redacts and removes what it finds before anything else. So
  the statement "secrets are replaced before they are written" holds for
  everything the Collector keeps and not for this one file while it exists.
- **Over Telnet, the login crosses the network in clear.** That is the
  protocol. It is used where no SSH login could be started (the rule is
  under "Network"), and the manifest names each device reached that way.
- **A host key accepted on first use was confirmed by nobody.** It protects
  every later run against a changed key, not the first run against an
  impostor. Use `--strict-host-keys` where the first contact must be
  confirmed by a person.
- **A testbed you write has the mode you gave it, and a password written
  into it is as safe as that file.** The Collector does not check or warn.
  Use `%ENV{...}`.
- **A password in an environment variable is visible to what you start from
  that shell**, the lookups named under "Network" among it.
- **`-v` prints each session to the terminal**, with the same redaction
  as the transcript. Do not paste it into a ticket without reading it.
- **What a failure says is redacted by the same patterns, and by no more.**
  A parser that cannot read a line quotes it, unicon quotes the buffer it
  was waiting on, and a library prints the arguments it was given. Every
  such text the Collector reports (a command's `detail` and a device's
  `error` in the manifest, which an export carries; `collect.log` and
  `failures.txt`; the terminal; the report of an internal error) first loses
  what the redaction would replace in a device line, wherever in the text it
  stands; a value printed beside a name ending in `password`, `passwd`,
  `passphrase`, `secret`, `community`, `psk` or `key`; the content of an
  `%ENC{...}`; and the values of the testbed's credentials. Held by
  `tests/test_failure_redaction.py`. It knows no syntax the patterns do not
  know: a secret a library repeats with no keyword and no name beside it is
  found only if it is a credential of the testbed, of four characters or
  more; a name the list above does not end in (`token`, `pwd`) marks
  nothing; and a traceback's source lines and file names are printed as they
  are. It can also cut more than it needs to.
- **An existing directory of your own is used as it is.** A snapshots
  directory found open to other accounts is set to 0700 with a warning; files
  already inside keep their modes.
- **Root on the machine is not defended against**, and neither is another
  process running as the same user. Nothing is encrypted at rest, and the
  Collector does not encrypt the archive: you do, to the recipient's key.
- **Windows and macOS** are outside this document.

## Credentials and keys

| Secret | Where | Protection |
|---|---|---|
| Device user name, password, enable password; jump host credentials | Wherever your testbed says: environment variables through `%ENV{NAME}` (what `init` writes, and recommended), a prompt through `%ASK{}`, or the testbed file itself. A `DISCONET_*` variable that is not set is asked for at the terminal without echo and held in that process only | Resolved by pyATS and typed into the session. The Collector passes them to no command line and writes them to no file. In the transcript and in `-v` output, what is typed at a password prompt is replaced, and the values of the testbed's credentials are replaced wherever they appear. `export` replaces every credential in the copy of the testbed it packs, and `verify` refuses an archive whose testbed holds one |
| SSH host keys of devices | `known_hosts` beside the testbed, mode 600 | Pinned on first use and recorded as such, or, with `--strict-host-keys`, only after an engineer compares the fingerprint and types `y`; a changed key is refused either way |
| Export signing key (optional, `export --sign`) | `~/.config/disconet/export_ed25519.pem`, or the file `--key` names | Ed25519, created on first use with mode 600 in a directory of mode 700; a key file that other accounts can read is refused (`netstate/signing.py`) |
| Secrets in device output (passwords, keys, SNMP communities) | Replaced in everything the Collector keeps (`raw/`, `state/`, the manifest, the logs); in clear only in the session transcript (and, for an HA pair, each route processor's own session file) while that device is being collected | See "Limits you should know" above |

How the first and last rows are checked: `tests/test_secret_paths.py` plants
a made-up login password in the testbed, an enable password in the
environment, and passwords, a community string and a routing key in the
configuration the mock device shows, runs `collect -v --session-log` and
`export`, and fails if any of them is on the terminal, in any file the run
wrote, or in the archive. The case in which a library fails and quotes what
it was reading is held separately, by `tests/test_failure_redaction.py`.

No credential is in the repository or the bundle. The repository holds no
private key, and `tests/test_hygiene.py` fails if a public address or a
name outside the made-up convention is ever tracked.

## What data is stored and what leaves the machine

Stored: the table under "What it writes". All of it describes your network;
none of it is encrypted at rest. It stays until you delete it.

Leaves the machine:

- to your devices: the login and the allowlisted commands; from `init`, a
  TCP connect to ports 22 and 23 of each address, and with `--check` a
  login with no command after it but, where pyATS lands at a privileged
  prompt, one `enable` with no password;
- to a jump host given to `init`: the login, and the probe described under
  "Network";
- an export archive or a support bundle, when your engineer sends it. Both
  commands write a file and transmit nothing.

The Collector sends nothing to its vendor, in any mode.

**What an export contains.** The manifest, the redacted raw text and parsed
state the manifest names, the testbed with every credential replaced, and an
export manifest with the SHA-256 of each member (`README.md`, "What the
export holds"). Never a log, a session transcript, `known_hosts` or the database.
The manifest carries, besides the devices and what each answered: every
failure's message, redacted; the paths of the testbed and of `known_hosts`
on the collecting host; and the access record below. Of the SSH options a
login ran with, it carries only the ones the run itself added; options the
testbed supplies (a ProxyCommand, a key's path) stay in the manifest on the
collecting host, where `finalize` reads them, and are not exported
(held by the test class `TheTestbedsOwnOptionsStayOnTheMachine`).

**The access record.** For each device that was logged in to, `access` in
the manifest holds:

| Key | Holds |
|---|---|
| `protocol` | what the session ran over: `ssh`, `telnet`, or `command` for a login the testbed spells out itself |
| `ssh_options_added`, `legacy_ssh_added` | the legacy SSH options this run added for the device, and whether it added any |
| `testbed_ssh_options` | whether the testbed had SSH options of its own for the device: true or false, never their text |
| `testbed_legacy_ssh` | present, and true, only where those options name legacy algorithms, as `finalize` writes them after a run that needed them |
| `relay`, `host_key_bits` | the Collector's own SSH client, where it made the login, and the size of the RSA host key where that was the reason |
| `host_key_trust` | how the pinned key came to be trusted, read from `known_hosts` on every run: `accepted-new-unconfirmed`, `confirmed`, `shown-not-confirmed`, `pinned-by-hand`; `jump-host` where the jump host's client checked it, and `accepted-new-on-jump-host` or `accepted-new` where an SSH client other than this machine's pinned one asked its first-use question and was answered yes; `unmanaged` for a login the testbed spells out as a command; nothing for Telnet |
| `jump_hosts` | the names of the jump hosts on the way |
| `privilege` | the level the session reached: `privileged-exec`, `user-exec`, or `login` on a platform with no enable step |
| `setup_refused` | session setup commands the device refused |

`connection_policy` records once per run whether legacy SSH and Telnet were
allowed and whether host keys were `accept-new` or `strict`. The record is
descriptive: nothing in the Collector acts on it or grades it.

**What a support bundle contains.** `version.txt` (the Collector's, Python's
and pyATS's versions, the platform of the collecting host), the manifest as
an export would carry it, `failures.txt`, `collect.log` (its last 20 MB), the
login part of the session transcript of each device that failed, and, under
`errors/`, up to five internal-error reports found in the working directory.
Of a device that was never logged in to, the login part is the whole
transcript; of one that logged in and then failed a command, it is the
transcript up to the first show command, and where that point cannot be told
the transcript is left out and the command says so.

It holds no answer to a show command (no `raw/` or `state/` file) and no
testbed, and no `known_hosts`. It does hold text a device printed: the login
part of each failed device's transcript, and failure messages that quote the
device, both redacted. Of a testbed's own SSH options it holds none: the
session library's line for the `ssh` it started is cut, when the run writes
it and again when the bundle is packed, to the program, the address, the
port, the host-key policy and the algorithm options the run itself added,
and what those options named (a key's path, a bastion's address) is replaced
wherever the SSH client repeats it. It packs nothing through a link that
leads out of the run's directory. Each file was redacted when the run wrote
it and is redacted again as it is packed. The command prints every member.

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
| asyncssh (2.24.1) | EPL-2.0 OR GPL-2.0-or-later | the Collector's own SSH client, for devices the system's OpenSSH refuses |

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
