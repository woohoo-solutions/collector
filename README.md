# DiscoNet Collector

Read-only collection of network device state. The Collector logs in to
routers, switches and firewalls over SSH, sends only the `show` commands in
one allowlist, replaces secrets as each answer arrives, and keeps the result
on your machine. It can pack that result into one archive with a SHA-256 hash
per file, and check such an archive.

It is the collection engine of [DiscoNet](https://woohoo-solutions.com), a
network documentation service by WooHoo OÜ. The Python package is `netstate`;
the distribution on PyPI is `disconet-collector`. Licensed under Apache-2.0.

Platforms (the testbed's `os:` values): `iosxe` (Cisco IOS-XE), `ios` (classic
IOS), `iosxr` (IOS-XR), `nxos` (NX-OS), `asa` (ASA) and `junos` (Juniper
Junos).

## The read-only rules

1. **The allowlist is the only source of commands.** Every command the
   Collector may send is in one file,
   [`netstate/commands.yaml`](netstate/commands.yaml), per operating system.
   The file is checked when it loads: an entry that is not a `show` command,
   or that contains a configuration verb (`configure`, `write`, `copy`,
   `erase`, `delete`, `reload`, `clear` and others), stops the run before any
   device is contacted. Each command is checked again against the loaded list
   immediately before it is sent. The manifest records the SHA-256 of the
   allowlist the run used, and `verify` compares it with the file you were
   given.
   **No parser sends anything.** Each answer is parsed from the text the
   Collector captured, with every route from the parser to the session
   closed (0.4.5). A command is sent a second time only by the Collector
   itself, in two cases: to retry one that timed out, on a freshly opened
   session; and `show version` on a device declared with a second enable
   (`double_enable`), which is asked once before that enable, to identify
   the device, and again once privileged. A Genie parser that tries to send a command of its own while
   parsing is refused: nothing reaches the device, the raw text is kept, no
   state is written, and the manifest records the command as `unparsed` with
   the detail `refused: parser tried to send '<command>'`.
2. **Besides the allowlist**, each session sends its terminal setup, fixed per
   platform in the code: `terminal length 0` and `terminal width 0` (NX-OS:
   `width 511`), `set cli screen-length 0` and `screen-width 0` on Junos, and
   `terminal pager 0` on the ASA. On IOS-XE, IOS and ASA the session sends
   `enable`. If your AAA authorizes each command, allow these too.
3. **It never enters configuration mode.** The list of configuration commands
   passed to the SSH library is forced empty, and no code path builds one.
4. **It never accepts a host key by itself.** Every SSH session runs with
   `StrictHostKeyChecking=yes` against one `known_hosts` file beside the
   testbed. A new key is pinned only when an engineer at the terminal compares
   its fingerprint and types `y`. A changed key is refused. Behind a jump host,
   the jump host's own SSH client checks the device keys.
5. **It sends nothing anywhere except to your devices.** No telemetry, no
   upload. An archive leaves only when you send it.

**Off by default:**

| Option | What it does |
|---|---|
| `--verify-reachability` | Reachability probes. The only form is `ping <address>`, and the address must be one the collection itself learned from a dynamic ARP or IPv6 neighbor entry. |
| `--allow-legacy-ssh` | When a device's SSH refuses to negotiate, log in again with the legacy algorithms it offers (SHA-1 key exchange, `ssh-rsa`, CBC). Without it, the refusal is reported. It does not govern the short-key login below. |
| `--allow-telnet` | Where SSH cannot work and TCP/23 answers, log in over Telnet, which sends the login in the clear. Without it, the Collector does not retry over a weaker login. A device the testbed declares as Telnet is logged into over Telnet either way. |
| `--crawl` | Follow CDP/LLDP neighbors to switches not in the testbed, only inside the subnets given with `--crawl-scope`. |

**One weaker login that is on by default:** a device whose RSA host key is
under 1024 bits, which OpenSSH refuses outright and old IOS generates by
default. The Collector logs in to it through its own SSH client
(`disconet-ssh`, built on asyncssh), held to the same pinned host key, with
the same read-only commands. Through that client the device is also offered
the legacy algorithms an old image may need (SHA-1 key exchange, CBC ciphers,
`hmac-md5`, `ssh-rsa`, `ssh-dss`), after the modern ones, whether or not
`--allow-legacy-ssh` is given. A key that short is weak cryptography, so the
collect table and the manifest name the device and its key size: fix it on the
device. A device behind a jump host is not covered.

## Redaction, and its limits

Secrets are replaced as each answer arrives, before anything is written to
disk. A replaced value reads `<REDACTED BY DISCONET>`.

**Replaced:** what follows `password`, `secret`, `key`, `key-string`,
`token`, an SNMP `community`, MD5 and SHA authentication keys, pre-shared
keys, ESP keys, HSRP, VRRP and GLBP authentication, NHRP authentication, WPA
pre-shared keys and IOS-XE's licensing and registration tokens, in the syntax
of each platform. A key chain's *name* is kept and its key is replaced. Hashed
secrets are replaced as well.

**Descriptions and banners** are free text and keep their words, except what
follows `password`, `passwd`, `pwd`, `psk`, `secret` or `community`. So
`description Key Account uplink` is kept whole, and `description guest wifi
password Welcome1` loses `Welcome1`.

**The SSH transcript** is the one file that holds a login in the clear. It is
written with mode 600 (your account only) while the session runs, redacted
into `connect.log` the moment the session ends, and the clear file is deleted
on every exit. No log or transcript is ever exported.

**What a failure says** is redacted too. A library that cannot read a line
says so by quoting it, and unicon quotes the buffer it was waiting on, so the
text of a failure can hold a line of the configuration. Before it is put in
the manifest (a command's `detail`, a device's `error`), in `collect.log`
or on the terminal, that text loses what the rules above would replace in a
device line, wherever the line stands in the sentence, every value printed
beside a name such as `password=` or `'community':`, and the testbed's own
credentials. A traceback keeps its files and line numbers. A device line
quoted without quotation marks is cut to the end of its line, so the message
can end early.

**Limits.**

1. Redaction is a set of patterns, line by line. A secret typed where no
   keyword precedes it survives, for example `description wifi Welcome1`, a
   password in a site name or a key pasted into a banner.
2. It is tuned for the platforms above. A command another vendor prints in a
   different syntax is not covered.
3. User names are kept, in the configuration and in the exported testbed. So
   are names, email addresses and phone numbers that operators wrote in
   descriptions, contacts, banners and SNMP location strings.
4. It can remove more than it needs to: harmless words after `secret` in a
   description are removed as well.

So read the redacted text before you send it anywhere:

```bash
S=snapshots/<id>
grep -n 'REDACTED BY DISCONET' $S/*/raw/*.txt | less        # what was replaced
grep -niE 'password|secret|key|community|token' $S/*/raw/*.txt | grep -v 'REDACTED BY' | less
```

## Quick start

Linux with Python 3.11 or 3.12, or Windows through WSL2 (pyATS does not run on
Windows itself). macOS is not supported.

```bash
python3 -m venv ~/collector-venv && source ~/collector-venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install disconet-collector
disconet-collector --version
```

Write a pyATS testbed, `testbed.yaml`, or let `init` write it (see "Let the
Collector write the testbed", below). Keep passwords out of it: `%ENV{}`
reads them from the environment.

```yaml
testbed:
  name: lab
  credentials:
    default:
      username: "%ENV{DISCONET_USERNAME}"
      password: "%ENV{DISCONET_PASSWORD}"
    enable:
      password: "%ENV{DISCONET_ENABLE_PASSWORD}"
devices:
  R1:
    os: iosxe
    connections:
      cli:
        protocol: ssh
        ip: 192.0.2.11
  R2:
    os: junos
    connections:
      cli:
        protocol: ssh
        ip: 192.0.2.12
```

Collect, read the redacted text, export, verify:

```bash
read -rp 'Username: ' DISCONET_USERNAME && export DISCONET_USERNAME
read -rsp 'Password: ' DISCONET_PASSWORD && export DISCONET_PASSWORD; echo
read -rsp 'Enable password: ' DISCONET_ENABLE_PASSWORD && export DISCONET_ENABLE_PASSWORD; echo
disconet-collector collect --testbed testbed.yaml      # writes snapshots/<id>/; asks to pin each new host key
disconet-collector export --testbed testbed.yaml       # the newest snapshot, into one .export.tar.gz beside it
disconet-collector verify snapshots/<id>.export.tar.gz
```

`collect` exits 0 when every device answered, 1 when some did not (the
snapshot is usable but partial), and 2 on a configuration error. `disconet-collector
collect --help` lists the options: `--devices`, `--features`, timeouts,
workers, `--session-log` and the opt-ins above. `python -m netstate` is the
same command.

## Let the Collector write the testbed (0.5.0)

`init` writes the testbed, `collect` uses it, `finalize` corrects it from
what the devices proved:

```bash
disconet-collector init --subnet 192.0.2.0/24 --addresses hosts.txt   # writes testbed.yaml
disconet-collector collect --testbed testbed.yaml
disconet-collector finalize --testbed testbed.yaml                    # keeps a backup beside it
```

**`init`** asks every address on TCP/22, then on TCP/23 where 22 was silent,
and writes each one that answers as `protocol: ssh` or `protocol: telnet`
with the port that answered. `--subnet` is repeatable; `--addresses` is a
file with one address per line and, optionally, a name, an `os` and a
protocol (`192.0.2.11 edge-1 iosxr`), or a CSV or `.xlsx` with such columns.
An address from the file is probed like any other, and written even when it
is silent, marked as such. A line that names no device `init` can use (a
hostname alone, which is not resolved; an address or prefix out of range; an
IPv6 address) is printed with its line number, and the exit status is 1. `os` is read from the SSH banner where the banner
names one; otherwise `--default-os` is written and marked as a guess, which
`finalize` corrects. IPv4 only: an IPv6 `--subnet` is refused.

- **No size limit.** `init` prints how many addresses it will probe and
  probes them. A large range takes long and looks like a scan of two ports
  to whatever watches your network; that is yours to judge and announce.
- **What did not answer is reported by kind**: refused (a host is there,
  neither port is open), timed out, and no route. A probe that failed on
  your own machine for another reason is reported as that, with the
  system's words, never as "no route".
- **Behind a jump host**: `--jump-host ADDRESS --jump-user USER` runs the
  sweep from it (a Linux host with `bash`) and writes it into the testbed
  as the proxy. Its password is read from `DISCONET_JUMP_PASSWORD`, or
  asked for at a terminal. The jump host's own address is never probed or
  written as a device; given by name, the name is resolved once for that. If the jump host cannot be logged in to or
  cannot run the probe, `init` stops and says so; it sweeps from your
  machine only when you pass `--sweep-from local`.
- **`--check`** then logs in to each device once, one at a time, sends
  nothing, and writes the `os` each prompt proved. It stops after two
  password refusals in a row, so a wrong password does not lock the
  account. The logins are read from `DISCONET_USERNAME`,
  `DISCONET_PASSWORD` and `DISCONET_ENABLE_PASSWORD`; one that is not set
  is asked for at a terminal before the sweep starts, held for that run and
  written nowhere.
- **Prompts**: with `--subnet` or `--addresses` given, `init` asks nothing.
  Without either, at a terminal it asks for the range, and offers the rest
  behind one question whose default is no; without a terminal it names the
  missing flag and exits 2. It does not replace an existing file without
  `--force`. The old file is kept as `<file>.bak`; a backup that is already
  there is never overwritten (the next is `.bak.1`, then `.bak.2`), and the
  name used is printed.

**`finalize`** reads the newest run of the whole testbed under `snapshots/`
and every run after it, so a later `collect --devices A,B` does not hide
what the whole run proved (or only the run `--snapshot DIR` names). It
prints each run it read and writes back what they proved: the hostname and platform each device gave,
`os` where the login proved another, the protocol and the `ssh_options` the
login needed, `double_enable` where the run used `--double-enable`. A device
that was not reached is commented out with the reason, never deleted.
`--dry-run` shows the changes and writes nothing.

`init` exits 0 when the testbed was written, every line of the list was read
and everything listed answered; 1 when it was written but a line was not
read, a listed address was silent or a login failed; and 2 when nothing was
written.

## Re-reading a few commands (0.4.0)

`netstate.collector.run_recollect(testbed, devices, commands)` reads only
the named commands from the named devices into a snapshot of its own. It is
a Python call, for a program that drives the Collector (DiscoNet's
`sample`, which reads interface counters a few times a day); the command
line does not offer it yet.

- Every command must already be on the allowlist for each device's OS,
  checked before any device is contacted. A re-collect narrows what is
  sent; it cannot add a command. An empty list is refused.
- It sends those commands and nothing else: no probe, no identifying
  `show version` unless named, no per-VRF table.
- Its manifest says so: `partial: true`, `requested_commands`, and
  `recollect_of`, the full run it reads again where the caller names one.
  Every manifest carries `partial` (false for an ordinary run).

Every manifest from 0.4.0 on also records when each command was sent
(`started_at`) and, per device, when its first command was sent
(`read_at`), in UTC. A run of hundreds of devices takes half an hour or
more, and a reading taken at its end was not taken when it began.
`Snapshot.read_by(device)` returns that moment, and the run's start for a
manifest written before 0.4.0.

0.4.0 adds one command to the Junos allowlist, `show interfaces extensive`,
for the byte counters and rates `show interfaces` does not print. It is
long on a large chassis, and read-only like every other line.

Built and tested on fixtures and test doubles; not yet run against a device.

## NX-OS names (0.4.1)

A device is named by what it calls itself. On NX-OS that is `show version`'s
`Device name:`, read before the configuration's `hostname` line. A
non-default VDC on a Nexus 7000 runs under `<default VDC switchname>-<VDC
name>`, and that is the name in its prompt, in `show version` and in what
it advertises in CDP; its `hostname` line, where one is set, names the VDC
part only. A VDC named by that line alone did not match its neighbours'
CDP entries. On a Nexus without VDCs both name the same device, and the
configuration is still read where `show version` was not parsed. Other
platforms are unchanged.

## Parser hardening (0.4.2)

The readers were mutation-tested and fuzzed; what that found is fixed, each
with a test that fails without the fix:

- Redaction: a `--More--` pager prompt after a line that ended in a lone
  carriage return hid the next line's SNMP community from every rule. It is
  now redacted.
- A long run of blanks in a line made redaction and the Junos readers
  quadratic in its length; they are linear again.
- A non-ASCII digit (`²`) in an MTU, in a device name being sorted or in a
  `%{...}` index of the testbed no longer raises; it is read as no value.
  A parse's `sn: true` is no longer taken as a serial.
- The short form of a logical interface (`Tu1`, `Nu0`, `Vl10`, `BV1`, ...)
  is no longer counted as a physical port; `is_physical` takes an optional
  `os_name`.

Nothing the collector sends to a device changed. The property tests need
hypothesis, pinned in `constraints/dev.txt`; the details are in
`docs/pilot-hardening/REPORT-parsers.md`.

## No parse-time commands (0.4.5)

Up to 0.4.4 the Collector parsed each captured answer with Genie while the
session was still open, and some Genie 26.10 parsers send commands of their
own while parsing, even when handed the output. Those commands did not pass
through the allowlist. Two such sends were found among the allowlisted
commands, and one wrong parser:

- IOS-XR `show bgp l2vpn evpn summary`: Genie's parser sends the command
  again and parses the second answer, so the device was asked twice and the
  state could describe another sample than the raw file. It is now parsed
  from the captured text by Genie's own parent parser, which reads the same
  table; the state has the same shape.
- Any command whose answer was empty: a Genie parser handed an empty string
  takes it for no output and sends the command itself (about 30 of the
  allowlisted parsers, on IOS-XE, IOS, IOS-XR and Junos). It was the same
  allowlisted `show` command, so nothing new was read, but the allowlist
  check was bypassed. An empty answer is now recorded `empty` without asking
  a parser.
- IOS `show ip ospf interface brief` sent nothing; it was read by the wrong
  parser. Genie has no IOS parser for the brief form and took `brief` for an
  interface name, which read the brief table as nothing (`empty`). The
  IOS-XE brief parser reads the same table but drops, without a word, every
  row whose area is written dotted (`0.0.0.1`), which IOS prints as
  configured. On IOS the command is now kept as text: `unparsed`, with the
  raw file as the record.

From 0.4.5 every parse runs with the device's routes to its session
(`execute`, `sendline`, `send`, `transmit`, `expect`, `configure`, `get`,
`handle`, `bash_console`) and the routes that open or replace a session
(`connect`, `disconnect`, `reconnect`, `destroy` and their kin) replaced by a
stub that records the command and refuses it, and the same on the device's
connection manager, on each of its connections, on each subconnection (the
active and standby supervisors of a dual-RP device) and on each of their
spawns, the objects that write to the terminal. A connection whose spawn the
Collector cannot reach stops the parse rather than run it unguarded, and a
session that changed while a parser ran is itself recorded as a refusal. The
real routes are put back as the parse returns or fails. A refused parse is
`unparsed`, with the raw text kept and the refused command named in the
detail, however the parser then ended. unicon's check that a session is
alive, a write of zero bytes, still passes; nothing longer does.

`tests/test_parse_guard.py` holds this in place: on a fake, on unicon's mock
IOS-XR device and its mock dual-supervisor ASR with every byte to each
terminal recorded, and for every parse command in `commands.yaml` on every
OS against the installed Genie, once by running each parser under the guard
and once by reading each parser's source for a route to the device its
output does not close. A Genie release that adds one fails that test until
it is read.

## What the export holds

One `.export.tar.gz` file holds only the collection:

- `manifest.json`, the record of the run (devices, platforms, features,
  times, and the SHA-256 of the allowlist);
- per device, the redacted raw text (`raw/*.txt`) and the parsed state
  (`state/*.json`);
- `testbed.yaml` with every secret replaced (device names, addresses and user
  names kept);
- `export-manifest.json`, with the SHA-256 of every member, and the optional
  Ed25519 signature over it (`export --sign`).

The run's manifest decides what goes in; other files in the snapshot are
left out. Logs and transcripts, `.env` and `known_hosts` are refused even if
a manifest names them. The full configurations are in it, minus their
secrets: treat the file as you would a configuration backup. `verify` checks
every hash, that only the collection is inside, that the testbed holds no
credential, the allowlist hash and the signature. It needs no device and no
pyATS.

Encrypt the archive to the recipient's public key (age or GPG) before it
travels, never to a password that would have to travel too.

## What it does not do

- **It does not write documents.** No topology, diagrams, tables or prose:
  that is DiscoNet's service, which runs on the export, not in this package.
- **It sends nothing to a language model**, or to anything else but your
  devices.
- **It does not find devices you did not point it at.** `init` probes the
  subnets and addresses you give it and nothing else; `collect --crawl`
  stays inside `--crawl-scope`.
- **It does not change configuration**, and apart from the short-key login
  above it does not decide on a weaker login by itself (see the opt-ins).
- **It does not encrypt the archive.** You do, to the recipient's key.

## Status

The engine is DiscoNet's collector, released here with its tests. The
`disconet-collector` command line is new in this release; in this repository it has run
against fixtures and test doubles, not yet against a device. The short-key
client has logged in end to end, in the test suite, to a local SSH server
offering only what old IOS offers (a 512-bit RSA key, Diffie-Hellman group 1,
`ssh-rsa`, CBC); it has not yet met a device. `init` and `finalize` (0.5.0)
have run against stand-ins in the test suite, and `init` against closed
ports of the machine it ran on; the sweep, the jump host probe and the login
check have not yet met a device or a jump host. Export and
verify are built and tested on fixtures and on DiscoNet's synthetic demo
network; they have not yet run on a collection from a real network.

A lint (ruff) and a type check (mypy) gate every change in CI on both Pythons;
`pyproject.toml` names the three lint rules and the four modules' error codes
that are not yet gated, and `docs/pilot-hardening/REPORT-packaging.md` counts
them. A release can also be built as an offline bundle for a host with no
network ([docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md)); what the
Collector connects to, reads, writes and ships is in
[docs/SECURITY-POSTURE.md](docs/SECURITY-POSTURE.md).

## Development

```bash
pip install -c constraints/py3.12.txt -e .   # on 3.11: constraints/py3.11.txt
python -m unittest discover -s tests -t .
pip install -c constraints/py3.12.txt -c constraints/dev.txt ruff mypy types-PyYAML
ruff check . && mypy                         # CI runs both before the suite
```

The tests run offline: no device, no network. `tests/test_hygiene.py` fails
on any address outside documentation space and a few named textbook examples,
and on any hostname outside the made-up convention documented in
`netstate/naming.py`, so no real network reaches the repository.
Contributions are welcome under the DCO: see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: see [SECURITY.md](SECURITY.md).
