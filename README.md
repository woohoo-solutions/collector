# DiscoNet Collector

The Collector logs in to routers, switches and firewalls, sends `show`
commands from one allowlist, replaces secrets in the answers as they arrive,
and keeps the result on your machine. It can pack a collection into one
archive with a SHA-256 hash per file, and check such an archive.

This file is the operator's guide. It is written for the network engineer who
runs the tool; no Python knowledge is needed.

The Collector is the collection engine of [DiscoNet](https://woohoo-solutions.com),
a network documentation service by WooHoo OÜ. The command is
`disconet-collector`, the Python package is `netstate`, the licence is
Apache-2.0.

## Scope: your network, your access

You run the Collector, against your own network, from a machine of yours.

It reaches each device with the access that device already has in place:
SSH where the device offers it, the legacy SSH algorithms an old image is
limited to, an RSA host key shorter than current clients accept, Telnet where
no SSH login could be started. The Collector did not introduce any of this and does
not restrict it. What it does is **record, per device, how the device was
reached**, so that a separate assessment can advise on it.

What the Collector itself answers for is narrower, and each point can be
checked:

- it sends only what is listed under [What is sent to a device](#what-is-sent-to-a-device);
- it never enters configuration mode;
- it refuses a device whose SSH host key has changed since it was first seen;
- it stops logging in with a credential that devices refuse, so a wrong
  password meets at most two devices, save for the one gap named under
  "What protects the AAA account" (devices slower than `--login-hold` to ask);
- everything it keeps (collected output, parsed state, the manifest, the
  logs) has its secrets replaced before it is written; the one file that is
  in clear while a device is being collected is named under
  [Redaction](#redaction-and-its-limits);
- it sends nothing anywhere except to your devices. An archive leaves the
  machine only when you send it.

## Supported devices

The testbed's `os:` line selects the commands. Six values are supported:

| `os:` | Platform |
|---|---|
| `ios` | Cisco IOS (classic) |
| `iosxe` | Cisco IOS-XE |
| `iosxr` | Cisco IOS-XR |
| `nxos` | Cisco NX-OS |
| `asa` | Cisco ASA |
| `junos` | Juniper Junos |

A device with any other `os:` is skipped and listed with the failures. Other
vendors are not collected. If no device of a run has a supported `os:`, the
run is refused before anything is contacted.

## Install

Linux only for now, with Python 3.11 or 3.12.

- With internet access: `pip install disconet-collector` into a virtual
  environment.
- Without: the offline bundle, see [docs/INSTALL-OFFLINE.md](docs/INSTALL-OFFLINE.md).

The collecting machine also needs the system's `ssh` and `ssh-keyscan`
(OpenSSH client), and `telnet` if any device is reached over Telnet. `collect`
says at its start which of the three is missing and what that rules out.

```bash
disconet-collector --version
```

## Quick start

Work in a directory only you can read; the testbed and the collected data
live there.

```bash
mkdir -m 700 ~/collector && cd ~/collector

disconet-collector init --subnet 192.0.2.0/24     # writes testbed.yaml
disconet-collector collect                        # logs in, collects, corrects testbed.yaml
disconet-collector collect --retry-failed         # only if some devices failed
disconet-collector export                         # one .export.tar.gz beside the snapshot
disconet-collector verify snapshots/<id>.export.tar.gz
```

`init`, `collect` and `export` end with a `Next:` line that names the command
to run next.

### 1. `init` writes the testbed

`init` asks every address on TCP/22, then on TCP/23 where 22 was silent, and
writes each one that answers as `protocol: ssh` or `protocol: telnet`. Give it
subnets (`--subnet`, repeatable), a file of addresses (`--addresses`: one per
line, optionally followed by a name, an `os` and a protocol; `.csv` and
`.xlsx` work too), or both.

```console
$ disconet-collector init --addresses hosts.txt
Probing 4 address(es) on TCP/22, then TCP/23 where 22 is silent, from this machine: 4 listed in hosts.txt.
  Answered:  3 of 4: 2 on TCP/22 (ssh), 1 on TCP/23 only (telnet)
  Refused:   1 (a host is there and neither port is open to it)
             192.0.2.14
  Listed and silent: 1 of 4 address(es) the file names did not answer. They are written into the testbed all the same, marked:
             192.0.2.14: refused

  Testbed:   testbed.yaml (4 device(s))
  Telnet:    1 device(s) are written as telnet, which carries the login across the network in clear

  The logins (DISCONET_USERNAME, DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD) are asked for at the terminal when collect starts; for a run without a terminal, export them first.
  collect corrects this testbed from what the devices answer, keeping a backup.
  Next: disconet-collector collect --testbed testbed.yaml
```

Things to know:

- The number of addresses is printed first. More than a /16 (65,534
  addresses) is asked about at a terminal and refused without one unless
  `--yes` is given. A large sweep looks like a scan of two ports to whatever
  watches your network; announce it if that matters. A subnet written with
  host bits set is read as the subnet it is in up to a /16
  (`240.15.1.33/24` is `240.15.1.0/24`); wider than that it is refused, and
  both readings are named: `240.20.30.1/8` is an address with its mask, not
  a request to sweep sixteen million addresses.
- From a `.csv`, `.tsv` or `.xlsx` sheet with a header row, a device's name
  is taken only from the column headed, whole (case and the blanks around it
  aside), `hostname`, `host name` or `sysname`, or else `name`, `device
  name`, `naziv`, `ime`, `naziv uređaja`, `ime uređaja`, `naziv uredjaja`,
  `ime uredjaja`, `gerätename` or `geraetename`: a hostname header outranks
  a name header. Since 0.5.2 a header that names a kind of equipment
  (`router`, `switch`, `device`, `node`, `host`, `uređaj`, `uredjaj`,
  `gerät`, `ruter`, `svič`) never names the devices, and no other spelling
  does (`Host-name`, `Hostname (FQDN)`, `Device_Name`). With no such header,
  or two of the same rank, every device is named by its address, which
  `finalize` renames to the hostname the device reports, and one warning
  says so, naming the columns by their number. A sheet with no header row
  gives no names at all, and `init` says to add a header named `name` above
  the device-name column. A headed column that is not headed as the name
  never names the devices either. A name
  cell that is empty, or holds filler (`N/A`, `NA`, `nan`, `none`, `null`,
  `nil`, `TBA`, `TBC`, `TBD`, `x`, `xxx`, `empty`, `blank`, `unknown`,
  `pending`, `n/k`, `spare`, `unassigned`, read without case, blanks,
  brackets or punctuation, and by its first word with any note in brackets
  taken out, so `(empty)`, `<blank>`, `N/A.` and `n/a (old)` too), anything
  starting with `-` or `#` (an Excel error), no letter at all, an address,
  a subnet or an OS word, is named after its address; no other cell of a
  row is ever its name. A hand-kept text list (any file but `.csv`, `.tsv`
  or `.xlsx`) reads each row's one name-like word wherever it stands, so
  it must hold no password-like word: a column of words that are all
  hostname-like and different names the devices (where it also holds
  filler, only with at least two names in at least half of its cells), and
  where rows hold a name in two such columns the list is refused; a text
  list's header line is read as in 0.5.1, so a `.txt` list reads an
  equipment-headed column (`Router IP`) as names: if it may hold
  passwords, use a sheet headed `hostname`. A file is read as UTF-8, with or
  without a byte order mark; one saved as UTF-16 is refused with "save the
  file as UTF-8". Zero-width characters (U+200B, U+200C, U+200D, U+2060,
  U+FEFF) are taken out of every cell before it is read. A warning about a
  row left out quotes a column's title only where every word of it, in any
  script, is an address or name header word (`Mgmt IP`, `Hostname`), and
  names any other column by its number; a line that names no device quotes
  only its address-like cells, and an address listed twice with two names
  is said without them. (Known: where a row's address cell is empty, a valid IPv4 address
  in another cell, a credential's included, is taken as the device's
  address, as in 0.5.0.)
- An address the file lists as telnet is asked on TCP/22 first like every
  other, and is written as ssh where SSH answers; the difference is
  printed.
- IPv4 only.
- `os:` is taken from the SSH banner where the banner names one. Otherwise
  `--default-os` is written and marked as a guess. Either way `collect`
  corrects it from what the device says.
- `init` does not replace an existing testbed without `--force`, and then
  keeps the old file as `testbed.yaml.bak`.
- `--check` then logs in to each device once, one at a time, sends nothing
  after the login (at most an `enable` with no password, which pyATS sends
  where the login lands at a privileged prompt), and writes the `os` each
  prompt proved. It
  reads a failed login as `collect` does, a connection closed after the
  password included, and stops after two refusals in a row of one account
  (one username, whichever password set it is tried with). It is not
  `collect`'s access order: it logs in over the connection the testbed
  gives, uses the Collector's own SSH client only for a short RSA host key,
  never falls back to Telnet, and asks at the terminal about a host key it
  has not seen, refusing it where there is no terminal. With `--no-telnet` a
  device that offers only Telnet is named and not logged in to; it is still
  written into the testbed.
- `init` exits 0 when everything listed answered, 1 when the testbed was
  written but something listed was silent or a line of the file could not be
  read, 2 when nothing was written.

You can also write the testbed by hand. It is an ordinary pyATS testbed; this
is a complete one:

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

An annotated example with every other form (a Telnet device, a jump host, a
second login, a line password, `enable` twice) is installed with the package
as `netstate/testbed.example.yaml`; the offline bundle also carries it beside
this file as `testbed.example.yaml`. `disconet-collector init --help` prints
where it is on your machine.

### 2. `collect`

`collect` reads `testbed.yaml` in the current directory unless `--testbed`
names another file. It prints what it is about to do, asks one question, asks
for the logins that are not set, and starts.

```console
$ disconet-collector collect
The Collector 0.5.1
Devices:    3 in testbed.yaml (3 ios)
Collecting: everything: base state and all 22 optional group(s)
Commands:   ios 74 show command(s) per device, from the allowlist; nothing is configured
Mode:       loose
Access:     ssh, then ssh with legacy algorithms, then the Collector's own ssh client, then telnet (in clear); recorded per device
Host keys:  a new key is accepted on first use and pinned; a changed key is refused
Workers:    5 device(s) at a time

Press Enter to start, or type s and Enter for settings (q: quit):
```

After the run, `collect` corrects the testbed from what the devices proved:
the `os`, the hostname each device gave, the platform, and the SSH options a
login needed. A device reached over Telnet after SSH failed keeps
`protocol: ssh`, with a comment saying so: the next run tries SSH first.
Write `protocol: telnet` yourself only where Telnet is how it must be
reached. The file as it was is kept as a backup
(`testbed.yaml.bak`, then `.bak.1`, `.bak.2`; a backup is never overwritten)
and every change is printed. `--no-finalize` switches this off.

The `finalize` command does the same from runs already on disk, and
additionally comments out (never deletes) each device that failed for a
reason of its own (not reached, a refused login, a changed host key), with
the reason. A device whose failure was this machine's or the run's own
(no `ssh` or `telnet` program, no login loaded, a host key refused with nobody to ask, a key that could not be read and pinned, the jump host's own client refusing the key, a login that ended at the jump host, `--no-telnet`, an internal error, an interrupt, an unusable block) is left as it is. `finalize --dry-run` shows the changes and writes nothing.

### 3. `collect --retry-failed`

Collects again only the devices that were not logged in to, have commands
that failed or were never sent, or were not reached before an interrupt. The
result is merged with the earlier run into one new snapshot that holds every
device. An answer the retry did not get is kept from the earlier run. A
device added to the testbed after the whole run is named in the merged
result as never collected (`never-collected`) where the retry was limited by
`--devices`; a retry without it collects such a device straight away, and
names it. A retry exits 0 only when the merged result holds the whole estate: one
whose merge failed exits 1 and prints the retry to run again, and one whose
`--devices` left nothing to retry names the devices that still need one. A
device left to retry that is no longer in the testbed (commented out or
removed) is skipped, and said to be on the terminal and in the retry's
`collect.log`; where it was the only one, the retry collects nothing and
exits 1 (3 where that run collected no device), as the run it goes back to
still records it as not collected (0.5.1 exited 2).

### 4. `export` and `verify`

`export` packs the newest run of the whole testbed (after a retry, the merged
one) into one archive. `verify` checks an archive: every hash, that nothing
but the collection is inside, that the testbed in it holds no credential, the
allowlist hash, and a signature if there is one. `verify` needs no device.

Encrypt the archive to the recipient's public key (age or GPG) before it
travels. `export` prints the `age` command.

## The start question

At a terminal, `collect` asks once before it contacts anything:

- **Enter** starts the run with everything.
- **s** opens the settings: which optional groups to leave out, and how many
  devices are collected at the same time. The choice can be remembered in
  `testbed.settings.yaml` beside the testbed; delete that file to forget it.
- **q** starts nothing.

```console
Press Enter to start, or type s and Enter for settings (q: quit): s

  Optional groups. Everything is collected unless you leave some out:
    1 ospf        OSPF                  2 isis        IS-IS
    3 lsdb        IGP LSDB              4 bgp         BGP
    ...
   21 security    Firewalls            22 management  Management plane
  Leave out (numbers or names, separated by commas; Enter: none): multicast,lsdb
  Devices collected at the same time [5]: 3
  Remember this for the next run, in testbed.settings.yaml? (y/N) n

Collecting: everything except lsdb, multicast (20 of 22 optional groups)
Commands:   ios 61 show command(s) per device, from the allowlist; nothing is configured
Workers:    3 device(s) at a time
```

The question is skipped with `--yes`, with an explicit `--features`, and with
`--retry-failed`. Without a terminal (cron, a pipe, `collect > run.txt`)
nothing is ever asked.

## Choosing what is collected

Every run collects the base state: version, inventory, interfaces, addresses,
ARP and IPv6 neighbours, CDP and LLDP neighbours, and the running
configuration. On top of that come optional groups, all collected by default:

`ospf`, `isis`, `lsdb`, `bgp`, `vpnv4`, `routing`, `ldp`, `bfd`, `sr`,
`srv6`, `multicast`, `ptp`, `lag`, `switching`, `l3vpn`, `l2vpn`, `evpn`,
`mplste`, `srte`, `qos`, `security`, `management`.

```bash
disconet-collector collect --features ospf,bgp,switching     # base state and these three
disconet-collector collect --features none                   # base state only
disconet-collector collect --features=all,-multicast,-lsdb   # everything except two
disconet-collector collect --devices R1,R2                   # two devices of the testbed
```

A name after `-` is left out. A value that begins with `-` needs the `=`
form: `--features=-multicast`. A group the device's platform does not have is
not sent. A command an old image does not know is recorded as `unsupported`
and is not a failure.

`--commands` names another allowlist file; it is held to the same rules as
the installed one.

## Credentials

A testbed that `init` writes holds no password. It refers to three variables:
`DISCONET_USERNAME`, `DISCONET_PASSWORD` and `DISCONET_ENABLE_PASSWORD`.

- **At a terminal**, `collect` asks for each one that is not set, passwords
  without echo. What you type is kept in memory for that run and written
  nowhere.

  ```console
  Logins testbed.yaml refers to that are not set. Typed here, they are kept in memory for this run and written nowhere:
    DISCONET_USERNAME: netops
    DISCONET_PASSWORD:
    DISCONET_ENABLE_PASSWORD (Enter: the same as the login password):
  ```

- **For an unattended run**, set them in the environment first. Without a
  terminal, a missing login is one line naming the variable, exit code 2,
  before anything is contacted.

  ```bash
  read -rp  'Username: ' DISCONET_USERNAME && export DISCONET_USERNAME
  read -rsp 'Password: ' DISCONET_PASSWORD && export DISCONET_PASSWORD; echo
  ```

- **The enable password is optional.** Without one, a device that asks for
  it is collected in user EXEC (see below).
- **A second set of credentials** for some devices goes in their own block,
  under any other `DISCONET_` name, for example `DISCONET_USERNAME_2` and
  `DISCONET_PASSWORD_2`. Only the variables this run's devices refer to are
  asked for.
- **A VTY with a line password and no username** is a credential with a
  `password:` and no `username:` line. Such a login exists over Telnet only.
- **A jump host** logs in with `DISCONET_JUMP_USERNAME` and
  `DISCONET_JUMP_PASSWORD`.

The example testbed shows each of these. Do not write a password into the
testbed: the file is then as sensitive as the password.

## How devices are reached

For each device the Collector tries, in this fixed order:

1. **SSH**, with the system's OpenSSH client.
2. **SSH with legacy algorithms**: where the client and the device share no
   key exchange, host key type, cipher or MAC, the login is made again with
   the algorithms the device offered added to the client's defaults.
3. **The Collector's own SSH client** (`disconet-ssh`), for what OpenSSH
   refuses outright and no option changes: an RSA host key under 1024 bits, a
   Diffie-Hellman group-exchange modulus under 2048 bits, an offer the
   installed OpenSSH was built without, a server that closes the connection
   before its banner. It is held to the same pinned host key and asks for the
   same password. Through it the device is also offered the legacy algorithms
   an old image may need (SHA-1 key exchange, CBC ciphers, `hmac-md5`,
   `ssh-rsa`, `ssh-dss`), after the modern ones. The summary and the manifest
   name each device reached this way, with its key size where that was the
   reason.
4. **Telnet**, last, and only after every SSH route failed before a
   credential was sent, with TCP/23 answering. That covers more than a
   device with no SSH at all:
   - TCP/22 refused or silent;
   - an SSH-1-only server;
   - SSH that neither the system's client nor the Collector's own could
     negotiate with the device;
   - an SSH connection the device closed before the key exchange (every VTY
     line in use, an access list, a connection limit);
   - no `ssh` program on the collecting machine (not for a device behind a
     jump host).

   Never after a password prompt, a refused login or a refused host key,
   never after a host key whose signature did not verify (that is refused
   like a changed key: no relay, no Telnet), never for an
   address with an SSH host key pinned in `known_hosts` (it has spoken SSH
   here before; behind a jump host too), and never after a failure the
   Collector does not recognise. An address with no key pinned whose SSH
   failed in the key exchange for a reason the Collector does not name
   (`ssh_dispatch_run_fatal` with another reason) may still go to Telnet,
   and so may one, in a run without `--no-legacy-ssh`, whose login through
   the Collector's own client failed before a password for a reason it does
   not name; that is as in 0.5.0.
   Telnet sends the login in clear.

A device the testbed declares as `protocol: telnet` is logged into over
Telnet directly, unless the run has `--no-telnet`.

Which rung reached each device is recorded in the manifest and shown in the
summary's `Reached` column. Three flags narrow this for a run:

| Flag | Effect |
|---|---|
| `--no-legacy-ssh` | Rung 2 is not tried, and rung 3 only for a short RSA host key. Legacy algorithm options the testbed itself carries (`-o KexAlgorithms=+...` and the like, written by `finalize` or by hand) are left out for the run. A device that needs legacy algorithms, or that the Collector's own client would have reached (a group-exchange modulus under 2048, a key exchange OpenSSH refuses), is reported, and is not sent to Telnet instead. Rung 4 stays open only for its cases that no algorithm settles: nothing on TCP/22, SSH-1 only, a connection closed before the key exchange, no `ssh` program, and not a short RSA host key: under `--no-legacy-ssh` only the Collector's own client may take one, and where it cannot be used or fails the device is reported. `-o RequiredRSASize` under 2048 counts as legacy. An `ssh -F <file>` configuration is the testbed's own and is not read. The options are taken out on every connection on the way, the jump hosts' included, in any form (`=+`, `=^`, a list that names a weak algorithm, `-c`, `-m`); a literal command, the device's or a hop's, that names one refuses the device with nothing sent. Because a key is pinned on first use, and Telnet is never tried for a pinned address, that leaves Telnet only for an address contacted for the first time; and a Telnet fallback no longer becomes permanent (`finalize` leaves the block on ssh). |
| `--no-telnet` | Rung 4 is never tried, and a device the testbed itself reaches over Telnet is reported as `telnet-off` with nothing sent to it: any connection on the path says `protocol: telnet` or is a Telnet command, used or not (below). Under `--no-telnet` every connection on the path is held to a plain ssh, on the device and on every jump host on the way, at every level. A literal `command:` is accepted only as `ssh [options] [user@]host`: the program `ssh`; the flags `-4`, `-6`, `-q`, `-v`, `-C`, `-A`, `-a`, `-x`, `-X`, `-Y`, `-k`, `-K`, `-T`, `-t`, `-n`, `-N`, `-y`, alone or bundled (`-qC`); `-l`, `-p`, `-i`, `-c`, `-m` and `-e` with a value; `-o` with one of these keys, in any case: Port, User, IdentityFile, IdentitiesOnly, ConnectTimeout, ServerAliveInterval, ServerAliveCountMax, StrictHostKeyChecking, UserKnownHostsFile, GlobalKnownHostsFile, HostKeyAlias, CheckHostIP, KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, PubkeyAcceptedKeyTypes, RequiredRSASize, PreferredAuthentications, PasswordAuthentication, KbdInteractiveAuthentication, GSSAPIAuthentication, PubkeyAuthentication, NumberOfPasswordPrompts, LogLevel, BatchMode, AddressFamily, Compression, ConnectionAttempts, TCPKeepAlive, ControlMaster, ControlPath, ControlPersist, ForwardAgent, RequestTTY, SendEnv, SetEnv, HashKnownHosts, UpdateHostKeys, CertificateFile, IdentityAgent, AddKeysToAgent, EscapeChar; options may stand before or after the one destination, and nothing that is not an option may follow it; an `ssh://` URI is refused. Every word may hold only letters, digits and `@ . _ : % + = , / ~ [ ] -` (an `-o` value may also hold a blank and `^`), so shell syntax is refused, and so is `-i "/home/a b/key"`; no command or option may hold a control character. Anything else (`-W`, `-J`, ProxyJump, ProxyCommand, RemoteCommand, LocalCommand, `-F`, a remote command, a shell or wrapper, quoting that does not parse) is refused as `telnet-off` with nothing sent: write a jump host as `proxy:` instead. The same holds for the fields unicon joins into that line: `protocol:` exactly `ssh` (or `telnet`, refused) where no `command:` is set (where one is, the command decides), `port:` a number from 1 to 65535, `ip:` and `host:` an address or hostname not starting with `-`, and every username unicon may choose (the device's, a connection's own `credentials:`, the testbed's, `tacacs:`, except the login name of this machine that pyATS fills `tacacs:` with, where every credential set the device can use gives a username: its own sets, each shadowing the testbed's set of the same name whole, the testbed's, every set of a connection's own `credentials:`, and every `login_creds` entry of every connection, its `arguments:` included; `enable` counts only where a `login_creds` names it; a connection with no `login_creds` logs in with `default`, which must be held somewhere; a set with no username exempts nothing; and only a login name with no leading `-`, blank or control character is ever exempt) without blanks, a leading `-`, shell syntax or control characters. A connection's `ssh_options` are held to the same list; a proxy entry may set only `device:` and `command:`; a connection with an `sshtunnel:` is refused. What is held to this is every connection on the path, used or not, whatever its `protocol:` or `class:`: every connection of the device (only the one the run passes as `via=`, which is `connections: defaults: via:` or else `cli`, where it passes one), every connection of every jump host any of them names, at every level, and every `proxy:` entry and its command at every level. The gate does not model which connection unicon takes: one connection that fails refuses the device. So under `--no-telnet` every connection on the path must pass, used or not: remove unused Telnet entries from jump hosts. A block for an API (`protocol:` exactly `netconf`, `https`, `http`, `restconf`, `rest`, `grpc` or `gnmi`, with no command, no `proxy:` and no `sshtunnel:`) is exempt from the protocol rule only: unicon spawns `<protocol> <host> <port>` for one it chooses, so its `ip:`, `host:` and `port:` are held to the same field rules as any connection. Without `--no-telnet` none of this applies, but for those API block fields, which are checked in every run (0.5.2), and refused as `testbed` with nothing sent. |
| `--strict-host-keys` | Each new host key is shown at the terminal and pinned only when you type `y`; where nobody is there to ask, it is refused. |

These flags are not remembered: give them again on every run, a
`--retry-failed` included. The next command a run prints carries them.

`--no-legacy-ssh` and `--no-telnet` are final for the run. Without them,
`allow_legacy_ssh: false` or `allow_telnet: false` under `custom:` in the
testbed switches a rung off for one device or for all (see the example
testbed).

**Host keys.** A new SSH host key is pinned on first use, without a question,
in `known_hosts` beside the testbed. The file records that the key was
accepted on first use and confirmed by nobody, and the manifest repeats that
on every later run. A key that differs from the pinned one is refused, with
or without `--strict-host-keys`, and nothing else is tried for that device.
Behind a jump host, the jump host's own SSH client asks about the device's
key: it is answered from the same `known_hosts`. Yes where it shows the key
pinned for that address, no where the address is pinned with another key or
the question cannot be read, and yes on first use only where nothing pins
the address.
Every session this machine opens is held to the same file: the first jump
host whatever its own `proxy:` says, a connection written with `host:`, a
literal `command:` that is a plain ssh command and a jump host's own proxy
command (the options go right after `ssh`). A literal command that is not
plain ssh is outside this policy, and the run log says so. A `protocol:`
that is not exactly `ssh` or `telnet` (`ssh -v`, a path, `ssh ` with a
blank) refuses the device (`testbed`), except an API block's
(`netconf`, `https`, `http`, `restconf`, `rest`, `grpc`, `gnmi`, with no
command, proxy or tunnel). A device that another device of the
run reaches as its first jump host, and that is itself behind a proxy, is
refused for its own login (`jump-host-collected`): collect it on its own,
`collect --devices <name>`. Jump hosts that name each other as proxies (a
loop) refuse the device (`testbed`) before anything is sent.
If the device was replaced or its key regenerated, remove its line
(`ssh-keygen -R <address> -f known_hosts`) and run again.

## Jump host

A device behind a Linux jump host names it under `proxy:` in its block (the
example testbed has one). With `init`, pass `--jump-host` and `--jump-user`:
the sweep then runs from the jump host and the testbed is written with the
proxy in place.

```bash
disconet-collector init --subnet 192.0.2.0/24 --jump-host 192.0.2.5 --jump-user netops
```

What the jump host needs, and what does not work through it:

- It must be a Linux host you can log in to over SSH, with its own `ssh`
  client (and `telnet`, for Telnet devices behind it). For the `init` sweep it
  also needs `bash` and `timeout`. If it cannot run the sweep, `init` stops;
  it sweeps from your machine instead only with `--sweep-from local`.
- A device's host key is checked by the jump host's SSH client against the
  jump host's `known_hosts`. Its "continue connecting?" question is answered
  from the estate's own `known_hosts`: yes where the key it shows is the one
  pinned for that address, no (reported as `host-key-changed`) where the
  address is pinned with another key or the question cannot be read, and yes
  on first use only where nothing pins the address, which is recorded. Under
  `--strict-host-keys` it is answered no. `init --check` answers it no.
- Rung 3, the Collector's own SSH client, cannot run behind a jump host: the
  SSH client that talks to the device is the jump host's. A device there that
  the jump host's client refuses can only be reached over Telnet typed on the
  jump host, where the device offers it and its address has no SSH key
  pinned in the estate's `known_hosts`.
- No TCP probe is made for devices behind a jump host, so a dead address
  there costs a login timeout.
- At most three sessions are open through one jump host at a time
  (`--jump-host-sessions`).

## User EXEC and privilege gaps

A device that refuses `enable`, or has no enable password that works, is
logged into again the same way and left in user EXEC. It is collected.

- A command that needs privilege and was refused (the running configuration,
  on some images `show version`) is counted under `No privilege` in the
  summary and marked `privilege_gap` in the manifest.
- Any other command the device calls invalid stays `unsupported`, with a note
  that the session was unprivileged.
- A device that needs `enable` typed twice: `--double-enable` for the whole
  run, or `double_enable: true` under the device's `custom:`.

## What protects the AAA account

Old AAA setups lock an account after a few refused logins. The Collector is
built so that a wrong password meets at most two devices:

- **One device first.** For each credential, one device is logged in to
  alone before the others. If it refuses the credential, no other device is
  touched with it. The others start as soon as that login is accepted.
- **Stop after two refusals in a row.** During the run, logins with a
  credential stop once two devices in a row refuse it. A login that works
  resets the count. A login that timed out is no verdict and stops nothing.
- A refusal is counted against the username, whichever password set was
  tried. A refusal at a jump host is counted against the jump host's login.
- A device that was not logged in to for this reason is `not attempted` in
  the summary. `--retry-failed` picks it up once the password is right.
- A refused login is never tried again within a run, and the system's `ssh` is
  held to one password per login, so a wrong one is one failed login on the
  device. A testbed that asks for more (`-o NumberOfPasswordPrompts=2`
  in `ssh_options`, several `login_creds`) is left as it is.

`init --check` counts the same way.

The one gap, accepted for speed: a device or jump host that takes longer than the hold (20 s, `--login-hold`) to show its password prompt can let a third login, or more, reach the prompt before the first refusal is counted; raise `--login-hold` for such estates.

## Retries, pacing and timeouts

| What | Default | Flag |
|---|---|---|
| Devices collected in parallel | 5 | `--workers` |
| Least time between two login starts | 1 s | `--login-interval` |
| How long a login with no password prompt yet holds back the next with its credential, and the next through the same jump host (above 0) | 20 s | `--login-hold` |
| Further attempts after a transient connect failure | 2 | `--connect-retries` |
| Sessions open through one jump host | 3 | `--jump-host-sessions` |
| Time to establish a session | 90 s | `--connect-timeout` |
| Time for one command | 120 s | `--command-timeout` |

- **A transient connect failure is tried again**: TCP refused (every VTY line
  in use), a connection closed or reset before a prompt, and, once only, a
  login that timed out. The further attempts come after the rest of the
  devices and after a wait of about 10 s, then 30 s.
- **A dead address fails in seconds.** Before a login, the device's port is
  asked once over TCP. If TCP/22 and TCP/23 refuse or have no route, the
  device is reported as `no-answer` and no login is started. A port that
  refused is a device that is there, so it is asked again, up to twice, at
  the end of the run; "no route" is not asked again.
- **Heavy commands have their own timeout.** The running configuration gets
  600 s; the full interface tables, the MAC table, link-state databases, the
  multicast routing table and BGP tables get 300 s. The longer of that and
  `--command-timeout` is used.
- **A command that times out** does not lose the session at once: the
  Collector sends the break key, waits for the output to end, and checks that
  the prompt answers in step before the next command. Only if that fails is a
  fresh login made. A device gets at most three fresh logins in a run. After
  a device's first timeout its remaining commands get twice their timeout,
  900 s at most. After three timeouts or three fresh logins, the optional
  groups not yet sent are skipped for that device and the base commands go on.
- **The configuration is collected right after `show version`**, so a session
  lost later on a heavy table does not take it along.
- **Ctrl-C** once waits for the devices in a session to finish; twice
  abandons them. What finished is kept, and the run ends with the retry
  command.

For a fragile network: `--workers 1` and a larger `--login-interval`.

## Reading the summary

One line per device as it finishes, then a table, then the failures grouped
by cause. This run had three devices; one used a second credential set whose
password was wrong.

```console
$ disconet-collector collect --yes --features none
The Collector 0.5.1
Devices:    3 in testbed.yaml (3 ios)
Collecting: base state only, no optional group
Commands:   ios 14 show command(s) per device, from the allowlist; nothing is configured
Mode:       loose
Access:     ssh, then ssh with legacy algorithms, then the Collector's own ssh client, then telnet (in clear); recorded per device
Host keys:  a new key is accepted on first use and pinned; a changed key is refused
Workers:    5 device(s) at a time

Logging in to sw-access-1 alone first, to check the testbed's default credential before the other devices are touched ...
Logging in to r-edge-1 alone first, to check credential set 2 (DISCONET_USERNAME_2) before the other devices are touched ...
Logins stopped: r-edge-1, the one device logged in to before the others, refused the login of credential set 2 (DISCONET_USERNAME_2), and no other device was touched with it. No further login was attempted with it, so this run does not lock the account. Check the username and password, then run collect again
[1/3] r-edge-1 FAILED — auth: the device refused the username or password, 11 s
[2/3] sw-access-1 ok — 12 commands (2 not supported), 18 s
[3/3] sw-access-2 ok — 12 commands (2 not supported), 18 s

Run 20261216T132629Z: 2 of 3 device(s) collected, 1 failed.
  Device       OS   Reached  Status       Answered  Unsupported  No privilege  Failed
  r-edge-1     ios  -        FAILED auth  -         -            -             -
  sw-access-1  ios  command  ok           12        2            -             -
  sw-access-2  ios  command  ok           12        2            -             -

Not collected, by cause:
  auth: 1 device(s), the device refused the username or password
    Fix: Check DISCONET_USERNAME and DISCONET_PASSWORD (or the credential these devices name in
    the testbed), then retry.
    Devices: r-edge-1

Normal on old software, not failures:
  not supported on 2 device(s): show ipv6 neighbors
  not supported on 2 device(s): show platform

  Snapshot: snapshots/20261216T132629Z
  Details:  snapshots/20261216T132629Z/failures.txt (every message in full)
  Log:      snapshots/20261216T132629Z/collect.log
  Redacted: 4 line(s) carrying credential material
  Stopped:  r-edge-1, the one device logged in to before the others, refused the login of credential set 2 (DISCONET_USERNAME_2), and no other device was touched with it. No further login was attempted with it, so this run does not lock the account. Check the username and password, then run collect again

The 1 device(s) above can be collected again on their own and merged into this result.
  To send what there is now instead: disconet-collector export
Next: disconet-collector collect --testbed testbed.yaml --retry-failed
```

(The sample output in this guide is copied whole from running the command
line against the mock devices the test suite uses, which is why `Reached`
reads `command`.
Against a network it reads `ssh`, `ssh, legacy`, `ssh, own client`, `telnet`,
with `via jump host` where one was on the way. The `init` sample ran against
listeners on the local machine; its addresses are shown as documentation
addresses.)

**The table.** `Answered` counts commands that returned output (or an empty
answer). `Unsupported` are commands the image does not have. `No privilege`
are commands refused because the session stayed in user EXEC. `Failed` are
commands that timed out or errored. Past 40 devices the table lists only the
devices that need a look.

**The causes.** Each cause has a short code, one line on what to do, and its
devices as a list that pastes into `--devices`:

| Code | Meaning |
|---|---|
| `auth` | the device refused the username or password |
| `not-attempted` | no login was tried, to spare the account |
| `no-credential` | the testbed gives no username for the device |
| `line-password` | the device has a line password and no username, and it answered on SSH: write `protocol: telnet` for it |
| `no-answer` | nothing answered on TCP/22 or TCP/23 |
| `timeout` | the login did not finish in time |
| `closed` | the device closed the connection before a prompt (often: every VTY line in use) |
| `negotiation` | SSH could not be negotiated with the device |
| `host-key` | the key is not pinned and `--strict-host-keys` had nobody to ask |
| `host-key-unpinned` | the key could not be read and pinned on first use |
| `host-key-jump` | the jump host's own SSH client did not accept the device's key |
| `host-key-changed` | the key differs from the one pinned |
| `os-mismatch` | the testbed's `os:` is wrong for the device (corrected after the run) |
| `enable` | logged in, but privileged mode was not reached |
| `jump-host` | the login ended at the jump host, or the device behind it never answered |
| `telnet-off` | the run has `--no-telnet`, and the testbed reaches the device over Telnet or holds a connection command, option or field `--no-telnet` does not accept (see the flag table): nothing was sent to it |
| `no-client` | no `ssh` or `telnet` program on this machine |
| `testbed` | the device's block in the testbed cannot be used |
| `jump-host-collected` | another device of the run reaches it as its first jump host, and it is itself behind a proxy; collect it on its own: `collect --devices <name>` |
| `never-collected` | in the testbed, collected by no run behind a merged result (added after the whole run, and left out by a retry's `--devices`); retry. One taken out of the testbed since stops being counted once a retry has run after its removal |
| `interrupted` | the run was stopped before this device |
| `internal`, `other` | send a support bundle |
| `session-lost`, `command-timeout`, `command-failed` | logged in, but not every command was collected |

Every message in full is in `failures.txt` in the snapshot. The run's own
log is `collect.log`; it includes the end of the session transcript of each
device that could not be logged in to. `-v` (`--verbose`) also prints it to
the terminal.

After the retry, the merged run is the one to export:

```console
$ disconet-collector collect --retry-failed
The Collector 0.5.1
Retrying:   1 device(s) of run 20261216T132629Z that were not collected in full (1 ios)
Collecting: base state only, no optional group (as in 20261216T132629Z)
Commands:   ios 14 show command(s) per device, from the allowlist; nothing is configured
Mode:       loose
Access:     ssh, then ssh with legacy algorithms, then the Collector's own ssh client, then telnet (in clear); recorded per device
Host keys:  a new key is accepted on first use and pinned; a changed key is refused
Workers:    5 device(s) at a time

Logging in to r-edge-1 alone first, to check credential set 2 (DISCONET_USERNAME_2) before the other devices are touched ...
[1/1] r-edge-1 ok — 12 commands (2 not supported), 18 s

Run 20261216T132718Z: 3 of 3 device(s) collected.
  Device       OS   Reached  Status  Answered  Unsupported  No privilege  Failed
  r-edge-1     ios  command  ok      12        2            -             -
  sw-access-1  ios  command  ok      12        2            -             -
  sw-access-2  ios  command  ok      12        2            -             -

Normal on old software, not failures:
  not supported on 3 device(s): show ipv6 neighbors
  not supported on 3 device(s): show platform

  Merged:   20261216T132629Z and this retry (20261216T132700Z) into 20261216T132718Z: 1 device(s) taken from the retry
  Snapshot: snapshots/20261216T132718Z
  Details:  snapshots/20261216T132718Z/failures.txt (every message in full)
  Log:      snapshots/20261216T132718Z/collect.log
  Redacted: 6 line(s) carrying credential material

Next: disconet-collector export
```

`export` warns in capitals (`THIS IS NOT THE WHOLE ESTATE`) when what it
ships is a retry round on its own, a `--devices` run or an interrupted run.

## When something fails: `support-bundle`

```console
$ disconet-collector support-bundle

Support bundle of snapshots/20261216T101636Z
  Archive:  /home/netops/collector/snapshots/20261216T101636Z.support.tar.gz (8.4 KB)
  Holds 4 file(s), each redacted again as it was packed:
    version.txt  (289 bytes)
    manifest.json  (70.1 KB)
    failures.txt  (4.5 KB)
    collect.log  (27.8 KB)
  It holds no raw/ or state/ file and no testbed. Of a device that logged in, only the login is
  packed, not what it answered; the log and the manifest quote a device only inside a failure
  message, redacted.

  Nothing was sent. Read it if you wish (tar -tzf lists it, tar -xzf unpacks it), then
  send the file to your contact yourself.
```

Exactly what it contains:

- `version.txt`: the Collector's version, the Python and platform of the
  collecting machine, the pyATS versions, and how many devices were logged
  in to.
- `manifest.json`: the record of the run, as an export would carry it.
- `failures.txt`: every failure message in full, by cause.
- `collect.log`: the run's log (the last 20 MB of it).
- `<device>/connect.log` for each device that failed: the login part of its
  session transcript, redacted. For a device that was never logged in to,
  that is the whole transcript. For a device that logged in and then failed
  a command, only the part up to the first show command; where that point
  cannot be told, the file is left out and the command says so. A device
  recorded as not logged in that answered a command all the same (`show
  version` before a second `enable` that failed) has its transcript cut at
  that command too. An HA pair's `connect_a.log` and `connect_b.log` are
  packed the same way, cut at the same point.
- `errors/`: up to five internal-error reports
  (`disconet-collector-error-*.log`) from the current directory, if any.

It holds no answer to a show command (no `raw/` or `state/` file, so no
configuration) and no testbed. It does hold the login part of each failed
device's session transcript, and failure messages that quote the device,
redacted. Of a testbed's own SSH options it holds none: a spawned `ssh`
command line is cut to the program, the address, the port and the options the
run itself added. Every file is redacted again as it is packed. Without
`--snapshot` it packs the newest run under `snapshots/`, finished or not.
Nothing is sent: you read the file and send it yourself.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | everything held: every device was collected, the archive verified |
| 1 | done in part: some devices or commands were not collected (the summary says which), or an archive did not verify |
| 2 | refused before starting: a missing or unreadable testbed, a login that is not set, an allowlist that will not load, a file that is no archive |
| 3 | `collect` reached no device at all |
| 70 | internal error; the details are in the file the message names |
| 130 | interrupted (Ctrl-C, SIGTERM or SIGHUP); what finished is kept |

## What is sent to a device

1. **Commands from the allowlist, and only those.** Every command is in one
   file, [`netstate/commands.yaml`](netstate/commands.yaml), per `os`. The
   file is checked when it loads: an entry that is not a `show` command, or
   that contains a configuration verb (`configure`, `write`, `copy`, `erase`,
   `delete`, `reload`, `clear` and others), stops the run before any device
   is contacted. Each command is checked again against the loaded list
   immediately before it is sent. The manifest records the SHA-256 of the
   allowlist the run used, and `verify` compares it.
2. **The session setup**, fixed per platform in the code: `terminal length 0`
   and `terminal width 0` (NX-OS: `width 511`), `set cli screen-length 0` and
   `screen-width 0` on Junos, `terminal pager 0` on the ASA; and `enable` on
   IOS, IOS-XE and ASA. If your AAA authorizes each command, allow these too.
3. **The break key and empty lines**, only to recover a session whose command
   timed out.
4. **Nothing from a parser.** Each answer is parsed from the text already
   captured, with every route from the parser to the session closed. A parser
   that tries to send a command of its own is refused, and the manifest
   records the command as `unparsed` with the detail `refused: parser tried
   to send '<command>'`.
5. **Never a configuration command.** The list of configuration commands
   handed to the session library is forced empty, and no code path builds
   one.

Two things are sent only when you ask:

| Flag | What it adds |
|---|---|
| `--verify-reachability` | `ping <address>` from the device, only to addresses the collection itself learned from a dynamic ARP or IPv6 neighbour entry, at most `--probe-limit` per device. The only thing sent that is not a `show` command. |
| `--crawl` | Logs in to switches the collected devices name over CDP or LLDP, with the same login and the same allowlist, only inside the subnets given with `--crawl-scope`, within `--crawl-depth` hops and `--crawl-limit` devices. Without a scope the crawl enters nothing. |

`--mode` (`loose` or `strict`) changes how the collected links are judged,
not what is sent. `--session-log` additionally writes every device's session
transcript, redacted, into one `session.log` in the snapshot.

## Redaction, and its limits

Secrets are replaced in each answer as it arrives. What the Collector keeps
is written redacted: the raw text (`raw/`), the parsed state (`state/`), the
manifest, `collect.log`, `failures.txt` and the database. A replaced value
reads `<REDACTED BY DISCONET>`.

**One file is in clear while a device is being collected: the session
transcript.** The session library writes everything the session shows, the
login and every answer, the running configuration among them, to
`connect.log.tmp` in the device's directory of the snapshot, mode 600 (your
account only). When the session ends the Collector redacts it into
`connect.log` and deletes the clear file. For an HA pair (`a:` and `b:`)
the session library also writes each route processor's session to a file
of its own beside it (`connect.log_a.log`); these are created mode 600
before the session starts, redacted into `connect_a.log` and `connect_b.log`
the same way, and deleted (0.5.0 left them in clear, mode 666). A run
killed outright (`kill -9`, power loss) leaves the clear files behind; the
next `collect` with the same `--base-dir` redacts and removes them before
it does anything else, the route processors' files 0.5.0 left included.

**Replaced:** what follows `password`, `secret`, `key`, `key-string`,
`token`, an SNMP `community`, MD5 and SHA authentication keys, pre-shared
keys, ESP keys, HSRP, VRRP and GLBP authentication, NHRP authentication, WPA
pre-shared keys and IOS-XE's licensing and registration tokens, in the syntax
of each platform. A key chain's name is kept and its key is replaced. Hashed
secrets are replaced as well.

**Descriptions and banners** keep their words, except what follows
`password`, `passwd`, `pwd`, `psk`, `secret` or `community`.

**Failure messages** are redacted by the same rules before they reach the
manifest, `collect.log` or the terminal.

**Limits.**

1. Redaction is a set of patterns, line by line. A secret typed where no
   keyword precedes it survives: `description wifi Welcome1`, a password in a
   site name, a key pasted into a banner.
2. It is tuned for the six platforms above.
3. User names are kept. So are names, e-mail addresses and phone numbers that
   operators wrote in descriptions, contacts, banners and SNMP locations.
4. It can remove more than it needs to: harmless words after `secret` in a
   description go as well.

So read the redacted text before you send it anywhere:

```bash
S=snapshots/<id>
grep -n 'REDACTED BY DISCONET' $S/*/raw/*.txt | less        # what was replaced
grep -niE 'password|secret|key|community|token' $S/*/raw/*.txt | grep -v 'REDACTED BY' | less
```

## What the export holds

One `.export.tar.gz` holds only the collection:

- `manifest.json`, the record of the run: devices, platforms, features,
  times, the SHA-256 of the allowlist, each failure's message, and per device
  how it was reached (below);
- per device, the redacted raw text (`raw/*.txt`) and the parsed state
  (`state/*.json`);
- `testbed.yaml` with every credential replaced (device names, addresses and
  user names kept);
- `export-manifest.json` with the SHA-256 of every member, and the optional
  Ed25519 signature over it (`export --sign`, checked with
  `verify --public-key`).

Logs, session transcripts, `known_hosts` and the database are never included. The
full configurations are in it, minus their secrets: treat the file as you
would a configuration backup.

**The access record.** For each device that was logged in to, the manifest
holds under `access`: the protocol used (`ssh`, `telnet`, or `command` for a
login the testbed spells out itself); the legacy SSH options the run added;
whether the testbed had SSH options of its own (yes or no, never their text);
whether the Collector's own SSH client was used, and the host key's size
where that is why; how the host key came to be trusted
(`accepted-new-unconfirmed`, `confirmed`, `shown-not-confirmed`,
`pinned-by-hand`, or that the jump host checked it); the jump hosts on the
way; the privilege level reached; and any setup command the device refused.
The run's policy is recorded once (`connection_policy`). The Collector
records this and judges none of it.

## Files the Collector writes

All under the directory you run it in (or where `--base-dir` and `--output`
say), readable by your account only:

| Path | What it is |
|---|---|
| `testbed.yaml`, `testbed.yaml.bak` | the testbed, and the file as it was before the last correction |
| `testbed.settings.yaml` | a remembered answer to the start question, if you asked for one |
| `known_hosts` | the pinned SSH host keys, each with how it was accepted |
| `snapshots/<id>/` | one run: `manifest.json`, `collect.log`, `failures.txt`, and per device `raw/`, `state/` and `connect.log` |
| `snapshots/disconet.db` | the estate database: every run of every device |
| `snapshots/<id>.export.tar.gz` | an export |
| `snapshots/<id>.support.tar.gz` | a support bundle |
| `disconet-collector-error-*.log` | the report of an internal error, redacted |

Details, and what a security reviewer needs, are in
[docs/SECURITY-POSTURE.md](docs/SECURITY-POSTURE.md).

## Field status

Version 0.5.1 is verified by its test suite, which runs the engine and the
command line against fake devices, unicon's mock device and local SSH
servers, among them one that offers only what old IOS offers. Version 0.5.1
itself has not been run against real equipment. What it changes from 0.5.0
(the security corrections in [CHANGELOG.md](CHANGELOG.md): one password per
login through the Collector's own client, the refusal and timeout reading,
the Telnet and legacy-SSH rules, `init`'s sheet reading, the retry and merge
reports) is proven by tests only.

Version 0.5.0 has also been run by its owner against **one real device**, on
25 December 2026: a Cisco 1812 router on IOS 12.4(15)T6, over SSH, from Ubuntu 26.04 with
Python 3.12 and OpenSSH 10.2, with `--no-telnet --strict-host-keys`. On that
device:

- the login with the legacy algorithms it needs, the host-key question on the
  first run and none on the second;
- a full collection in privileged mode: 49 commands answered, 25 the image does
  not have, no secret left readable in the running configuration;
- a collection in user EXEC after a refused `enable`;
- a key not pinned, a changed key and a testbed that says Telnet, each refused;
- a wrong password: one failed login in the router's log, no second device tried;
- a command that timed out: the session recovered in place, and the answers
  after it were stored under their own commands;
- `export`, `verify` (a changed archive refused) and `support-bundle`, with
  neither login password in any archive.

The run found defects, which were corrected in 0.5.0 itself
([CHANGELOG.md](CHANGELOG.md)).

**Not proven on real equipment**: collection over Telnet, which is on by
default; any switch; IOS 12.1, 12.2 and 15.x, IOS-XE, IOS-XR, Junos and ASA;
RSA keys under 1024 bits; SSH version 1; a line password; VTY lines all in
use; a session cut in mid-run; a jump host; and more than one device in a run.
The full checklist is
[docs/pilot-hardening/LAB-RUN-0.5.md](docs/pilot-hardening/LAB-RUN-0.5.md).

One earlier fact, from the repository's history: the engine, as DiscoNet's
collector and before this command line existed, was run on 13 November 2026
against 21 Nexus 9000 switches on NX-OS 9.3 and 10.x, and release 0.2.1
corrected what that run found. Nothing that 0.5.0 adds (the access order,
Telnet, the Collector's own SSH client, first-use host keys, retries, `init`,
`finalize`, the summary) was part of it, and no IOS device was.

This section is the one place field status is stated; the other documents
point here.

## For programs that use the engine

`python -m netstate` is the same command line. A program that imports
`netstate` gets the engine with its own defaults, which differ from the
command line's: legacy SSH and Telnet are off unless asked for, a new host
key is not accepted without confirmation, and none of the retry and pacing
behaviour above is on. `netstate.collector.run_recollect(testbed, devices,
commands)` reads only named, allowlisted commands from named devices into a
snapshot of its own. [CHANGELOG.md](CHANGELOG.md) has the details per
release.

### For DiscoNet

DiscoNet reads address sheets and notes a Telnet fallback with the engine's
own code. From 0.5.2 these names are public and stable, and a change to any
of them is said in the changelog first (`test_release_052.py` in `tests` holds
them to this shape):

- `netstate.inventory.rows_to_hosts(rows)`: `rows` are `(cells, source,
  line)`, where `source` names the table (a path, or `path:sheet`) and says
  by its suffix whether it is a sheet (`.csv`, `.tsv`, `.xlsx`) or a
  hand-kept text list. Returns `netstate.inventory.Host` objects; `address`,
  `name`, `os` and `source` are strings. A text list whose rows hold a name
  in two columns raises `netstate.inventory.AmbiguousNameColumn`, an
  `InventoryError`.
- `netstate.inventory.NAME_HEADERS`: the headers that name devices in a
  sheet with a header row, casefolded, each with its rank (0 outranks 1), a
  read-only mapping.
- `netstate.inventory.EQUIPMENT_HEADERS`: the equipment words that never
  name devices in such a sheet, a frozenset.
- `netstate.testbedgen.with_telnet_note(lines, protocol)`: one device's
  block of testbed lines, with the note that the run reached it over Telnet
  where `protocol` is `telnet`; returns `(lines, changed)`. It never writes
  Telnet as the block's protocol.

The 0.5.1 private names `netstate.inventory._rows_to_hosts`,
`netstate.inventory._NAME_HEADERS` and `netstate.testbedgen._with_telnet_note`
still work in 0.5.x and go in 0.6.0. `_NAME_HEADERS` is, as in 0.5.1, every
header the reader may take as a name anywhere, a text list's included, and
now adds the four two-word headers `naziv uređaja`, `ime uređaja`, `naziv
uredjaja` and `ime uredjaja`. Nothing else in `netstate.inventory` is part
of this contract.

## Development

```bash
pip install -c constraints/py3.12.txt -e .   # on 3.11: constraints/py3.11.txt
python -m unittest discover -s tests -t .
pip install -c constraints/py3.12.txt -c constraints/dev.txt ruff mypy types-PyYAML hypothesis
ruff check . && mypy                         # CI runs both before the suite
```

The tests run offline: no device, no network. `tests/test_hygiene.py` fails
on any address outside documentation space and on any hostname outside the
made-up convention documented in `netstate/naming.py`, so no real network
reaches the repository. Contributions are welcome under the DCO: see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
[SECURITY.md](SECURITY.md).
