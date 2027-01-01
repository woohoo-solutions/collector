# Changelog

Notable changes per release, newest first. `README.md` is the operator's
guide to the current release; the full history is in git.

## 0.5.2

A correction release for 0.5.1: its three known issues, four fixes to the
address-sheet reader of `init --addresses`, the sheet header rule of
DiscoNet 1.6.3, and public names for what DiscoNet imports from the
engine. Each fix has a test that failed on 0.5.1
(`test_release_052.py` in `tests`). 0.5.2 has been verified by its test suite
only; field status is unchanged (`README.md`, "Field status").

### What changed
- **An API block's `host:`, `ip:` and `port:` are checked in every run.**
  In a default run (without `--no-telnet`) a block for an API (`protocol:`
  `netconf`, `https`, `http`, `restconf`, `rest`, `grpc` or `gnmi`, with no
  command, proxy or tunnel) with a crafted `host:` or `port:` could pass
  options to a program named like its protocol (HTTPie's `http`, for one).
  The field rules `--no-telnet` held it to (a port from 1 to 65535, an
  address or hostname not starting with `-`, no blank and no control
  character) now apply in every run, on the device and on every jump host
  on the path. A block that breaks them is refused as `testbed`, with
  nothing sent; under `--no-telnet` it is `telnet-off`, as before.
- **A connection's own `credentials:` with no username exempts nothing.**
  The login name of this machine, which pyATS fills `tacacs.username` with,
  was left unchecked where every set the device names gave a username, even
  when a connection's own `credentials:` held a set that gave none, and
  unicon may log in with that set. Such a set now ends the exemption
  (`enable` aside, unless that connection's `login_creds` names it). Each
  `login_creds` name is looked up in the connection's own sets, then the
  device's, then the testbed's, by the names each lists: pyATS hands back
  `default` for a name it does not hold. A connection with no
  `login_creds` logs in with `default`, as unicon does, and where no set of
  that name is held anywhere the name is not exempt. And under
  `--no-telnet` the login name itself is now checked: one with a leading
  `-`, a blank or a control character is never exempt (`CORP\jdoe`
  passes), so a shape of credentials this misses still cannot put an
  option on the ssh line. It took a crafted login name on this machine,
  and matters under `--no-telnet` only.
- **`--retry-failed` skips a device that has left the testbed.** A device
  that failed, or that an interrupted run did not reach, and was then
  removed from (or commented out of) the testbed, made the retry exit 2
  where it was the only one to retry. It is now skipped: said on the
  terminal and, where others are retried, in the retry's `collect.log`.
  Where it was the only one, nothing is collected and the retry exits 1 (3
  where the run collected no device). The run it goes back to is past
  evidence and is not rewritten: the removed device stays "failed" in that
  run's record, and in what is exported from it.
- **Sheets, `init --addresses`**:
  - a `.txt` list saved with a byte order mark (Windows Notepad's "UTF-8
    with BOM") reads its first line; a `.csv` already did;
  - zero-width characters (U+200B, U+200C, U+200D, U+2060, U+FEFF) are
    taken out of every cell before a header, a name or an address is read,
    a `.txt` line's subnet included; a cell copied from a web page was no
    address;
  - a `.txt`, `.csv` or `.tsv` file saved as UTF-16 (Excel's "Unicode
    Text"), told by its byte order mark or by NULs at mostly even or
    mostly odd offsets in its first 4 KiB and in its first line, is refused
    with "save the file as UTF-8"; 0.5.1 said it held no IPv4 addresses.
    A stray NUL in a UTF-8 file, or a UTF-16 tail after a UTF-8 head, is
    read as unreadable characters, and the rest as 0.5.1 read it. A file in
    which no address is found and that holds NUL bytes says "save the file
    as UTF-8" too (UTF-16 with no mark, in a script with no Latin);
  - a CSV this cannot parse (a field over the csv module's limit) is
    refused as "not a CSV this can read"; 0.5.1 stopped with an internal
    error (exit 70);
  - a warning that names a file's columns (a row left out, a header that
    names a network, rows with more than one address, a text list refused)
    quotes a column's title only where each of its words, in any script,
    is an address or name header word (`Mgmt IP`, `Hostname`, `Gateway`),
    and names any other column by its number (`column 2`). 0.5.1 printed
    the titles as given, and a data row read as the header, or a header
    cell, could hold a password. `лозинка` and `шифра` are credential words
    now, beside `lozinka` and `šifra`;
  - an address listed twice with two names is said without either name
    ("listed twice with different names; the first is kept"): the second
    could be a text list's password;
  - a line `init` could not read is said with its number and why, and
    quotes only the cells that are, whole, an address, a subnet or one
    header word, and printable; any other cell is counted (`2 cells not
    shown`). 0.5.1 printed the line whole. No quoted title or cell holds a
    control or bidi character.
- **The header rule of a sheet, as DiscoNet 1.6.3 reads it.** In a `.csv`,
  `.tsv` or `.xlsx` sheet with a header row, only a column headed, whole
  (casefolded, blanks around it trimmed), `hostname`, `host name` or
  `sysname`, or else `name`, `device name`, `naziv`, `ime`, `naziv
  uređaja`, `ime uređaja`, `naziv uredjaja`, `ime uredjaja`, `gerätename`
  or `geraetename`, names the devices; a hostname header outranks a name
  header. No such header, or two of the same rank, names no device: each
  is named by its address until `finalize` renames it, and one warning says
  so, naming the columns by their number. A sheet with no header row still
  gives no names, and a `.txt` list is read as in 0.5.1. No other spelling
  is matched: `Host-name`, `Hostname (FQDN)` and `Device_Name` name
  nothing.
- **Public names for DiscoNet**: `netstate.inventory.rows_to_hosts`,
  `netstate.inventory.NAME_HEADERS` (the ranked headers above, read-only),
  `netstate.inventory.EQUIPMENT_HEADERS` and
  `netstate.testbedgen.with_telnet_note`, documented in `README.md`, "For
  DiscoNet", and held to their shape by a test.

### Compatibility
- **A sheet headed `Router`, `Switch`, `Device`, `Node` or `Host` no longer
  names its devices.** Nor do `uređaj`, `uredjaj`, `gerät`, `geraet`,
  `ruter` and `svič`. 0.5.1 took those columns as the names; `init` now names each
  device by its address, warns once, and `finalize` renames it to the
  hostname it reports after the first collection. To keep the names, head
  the column `hostname` or `name`. Such a column held passwords often
  enough that it is no longer trusted.
- **A sheet with both a `Hostname` and a `Name` column is read**, by its
  `Hostname` column, where 0.5.1 refused it. Two of the same rank
  (`Hostname` and `Sysname`, `Name` and `Naziv`) are no longer refused
  either: no column names the devices, and it is said. `AmbiguousNameColumn`
  is now raised for a `.txt` list only.
- **A `.txt` list keeps 0.5.1's reader**, which still takes a column
  headed with a kind of equipment as the names. With its byte order mark
  and zero-width characters now taken out, a `.txt` saved with a mark and
  headed `Router IP` names its devices by that column, as the same list
  without a mark did in 0.5.1. A marked or zero-width `.txt` list now reads
  like the same list without them: it may name devices by a word, or be
  refused (`AmbiguousNameColumn`) where its clean twin was, including one
  that 0.5.1 read with names. If a text list may hold passwords, use a
  sheet headed `hostname`.
- **Under `--no-telnet`, this machine's login name is checked**: one with
  a leading `-`, a blank or a control character refuses the device where
  pyATS may take it for `tacacs.username`.
- **A warning names an unrecognized column by its number**, not its title.
  A program that read the titles out of the warning's text (DiscoNet 1.6.3
  does, to hide them) gets `column 2` in their place.
- **A testbed whose API block has a `host:` or `port:` that is not an
  address, a hostname or a port number** is refused in a default run too,
  as `testbed`. Correct the block, or take it out.
- **A retry of a removed device** exits 1 (or 3) where 0.5.1 exited 2.
- The 0.5.1 private names `netstate.inventory._rows_to_hosts`,
  `netstate.inventory._NAME_HEADERS` and `netstate.testbedgen._with_telnet_note`
  still work in 0.5.x and go in 0.6.0. `_NAME_HEADERS` is, as in 0.5.1,
  every header the reader may take as a name anywhere (a text list's
  included), now with the four two-word headers `naziv uređaja`, `ime uređaja`,
  `naziv uredjaja` and `ime uredjaja`.
- No manifest key, failure code or flag changes.

### Known issues
- A default run (without `--no-telnet`) does not check ssh or telnet
  blocks' `host:`, `command:`, `ssh_options` or credential usernames, as
  in 0.5.1; `--no-telnet` does. A crafted testbed with `host:
  "-oProxyCommand=..."`, a `command:`, an option in `ssh_options` or a
  username with a blank can run a command on the collecting machine. A
  testbed is trusted input in a default run: review one you did not
  write, or collect with `--no-telnet`, under which this machine's login
  name is checked too.

## 0.5.1

A correction release for 0.5.0. An independent review of 0.5.0 found
defects in what it promised about passwords and clear text; each is
corrected here with a test that failed on 0.5.0. Nothing new is added.
Field status is unchanged and kept in one place: `README.md`, "Field
status". 0.5.1 has been verified by its test suite only.

### Security
For anyone who ran 0.5.0. Each of these could expose a password or lock an
account:

- **A password could be sent in clear despite `--no-legacy-ssh`.** A device
  whose SSH key exchange failed with "DH GEX group out of range" (a
  group-exchange modulus under 2048 bits) was logged into over Telnet when
  its TCP/23 answered. The README and this changelog said it would be
  reported instead. It now is.
- **A password could be sent in clear despite `--no-telnet`**, with a
  testbed whose `connections: defaults: via:` named a Telnet connection:
  every check read the `cli` connection, and the login was made over the
  one the defaults named. The login is now made with `via=` the connection
  every check was made on wherever the testbed names it (`cli` or
  `connections: defaults: via:`); where it names none, every connection
  of the device is checked.
- **`--no-telnet` is deny-by-default for a literal command.** Under `--no-telnet` every connection on the path is held to a plain ssh, on the device and on every jump host on the way, at every level. A literal `command:` is accepted only as `ssh [options] [user@]host`: the program `ssh`; the flags `-4`, `-6`, `-q`, `-v`, `-C`, `-A`, `-a`, `-x`, `-X`, `-Y`, `-k`, `-K`, `-T`, `-t`, `-n`, `-N`, `-y`, alone or bundled (`-qC`); `-l`, `-p`, `-i`, `-c`, `-m` and `-e` with a value; `-o` with one of these keys, in any case: Port, User, IdentityFile, IdentitiesOnly, ConnectTimeout, ServerAliveInterval, ServerAliveCountMax, StrictHostKeyChecking, UserKnownHostsFile, GlobalKnownHostsFile, HostKeyAlias, CheckHostIP, KexAlgorithms, Ciphers, MACs, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, PubkeyAcceptedKeyTypes, RequiredRSASize, PreferredAuthentications, PasswordAuthentication, KbdInteractiveAuthentication, GSSAPIAuthentication, PubkeyAuthentication, NumberOfPasswordPrompts, LogLevel, BatchMode, AddressFamily, Compression, ConnectionAttempts, TCPKeepAlive, ControlMaster, ControlPath, ControlPersist, ForwardAgent, RequestTTY, SendEnv, SetEnv, HashKnownHosts, UpdateHostKeys, CertificateFile, IdentityAgent, AddKeysToAgent, EscapeChar; options may stand before or after the one destination, and nothing that is not an option may follow it; an `ssh://` URI is refused. Every word may hold only letters, digits and `@ . _ : % + = , / ~ [ ] -` (an `-o` value may also hold a blank and `^`), so shell syntax is refused, and so is `-i "/home/a b/key"`; no command or option may hold a control character. Anything else (`-W`, `-J`, ProxyJump, ProxyCommand, RemoteCommand, LocalCommand, `-F`, a remote command, a shell or wrapper, quoting that does not parse) is refused as `telnet-off` with nothing sent: write a jump host as `proxy:` instead. The same holds for the fields unicon joins into that line: `protocol:` exactly `ssh` (or `telnet`, refused) where no `command:` is set (where one is, the command decides), `port:` a number from 1 to 65535, `ip:` and `host:` an address or hostname not starting with `-`, and every username unicon may choose (the device's, a connection's own `credentials:`, the testbed's, `tacacs:`, except the login name of this machine that pyATS fills `tacacs:` with, where every credential set the device can use gives a username: its own sets, each shadowing the testbed's set of the same name whole, the testbed's, and every `login_creds` entry of every connection, its `arguments:` included; `enable` counts only where a `login_creds` names it) without blanks, a leading `-`, shell syntax or control characters. A connection's `ssh_options` are held to the same list; a proxy entry may set only `device:` and `command:`; a connection with an `sshtunnel:` is refused. What is held to this is every connection on the path, used or not, whatever its `protocol:` or `class:`: every connection of the device (only the one the run passes as `via=`, which is `connections: defaults: via:` or else `cli`, where it passes one), every connection of every jump host any of them names, at every level, and every `proxy:` entry and its command at every level. The gate does not model which connection unicon takes: one connection that fails refuses the device. So under `--no-telnet` every connection on the path must pass, used or not: remove unused Telnet entries from jump hosts. A block for an API (`protocol:` exactly `netconf`, `https`, `http`, `restconf`, `rest`, `grpc` or `gnmi`, with no command, no `proxy:` and no `sshtunnel:`) is exempt from the protocol rule only: unicon spawns `<protocol> <host> <port>` for one it chooses, so its `ip:`, `host:` and `port:` are held to the same field rules as any connection. Without `--no-telnet` none of this applies.
  0.5.1's earlier cuts tried to recognise Telnet by its spellings, and each
  left a way past (a quoted remote command among them).
- **Other ways to Telnet are closed**: an address whose SSH host key is
  pinned is never logged into over Telnet (a reset or closed SSH port there
  may be someone in the way), behind a jump host too. A host key whose signature does not verify
  is refused like a changed key (cause `host-key-changed`): neither the
  Collector's own client nor Telnet is tried after it. With first-use
  pinning, Telnet under `--no-legacy-ssh` is thereby left only for an
  address contacted for the first time, and a Telnet fallback no longer
  becomes permanent (see `finalize` below). `--no-telnet` now also recognises `inetutils-telnet`,
  `telnet.netkit`, `busybox telnet`, raw TCP clients (`nc`, `ncat`,
  `netcat`, `socat`), `krb5-telnet`, `rlogin` and `rsh` anywhere in a
  command, a command quoted inside it included (`sh -c 'telnet x'`, a
  bastion's remote command, an ssh `RemoteCommand`), and a port argument of
  23 (`ssh -p 23` is SSH and is not refused); and a jump host, at
  any level, with any Telnet connection, used or not. A short RSA host key under `--no-legacy-ssh` goes to the Collector's
  own client only, and is reported where that cannot take it. `--no-legacy-ssh` now also leaves out the legacy
  algorithm options the testbed itself carries, in any form and on every
  connection on the way, and refuses a literal command that names one.
- **Wrong passwords could count more than once.** The Collector's own SSH
  client (`disconet-ssh`) made two authentication attempts for each wrong
  password, and up to three passwords per login: with an AAA lockout at
  three or four failures, "stop after two refusals" could lock the account.
  It now sends one password per login.
- **More attempts reached an account than the limit.** A jump host slow to
  refuse was sent a third password after the gate's hold: a login that has
  reached its prompt now holds its place until its verdict (one slower than
  the hold to show its prompt is the documented gap, below). A refusal at a jump host was not counted against
  the username the devices share (it now is, towards the limit in a row, and
  never against a username already accepted); `Admin` and `admin` were two
  accounts; and
  `init --check` counted per credential set, not per account, missed a
  connection closed after the password, and sent `enable` (and the enable
  password) after the login. Each is corrected.
- **A password prompt the device printed within the first second was not
  seen** (unicon logs it above its own line), so the password was sent
  again by another way in, and `init --check` and `collect` did not stop on
  a wrong password there. It is read now.
- **A login that only timed out was counted as a refused password.**
  unicon's timeout message lists the refusal patterns it was waiting for,
  so one slow or filtered first device stopped every login of the run and
  blamed the password. A refusal is now read only from unicon's own refusal
  or from the device's words after a credential prompt.
- **A sheet's password column could become a device name.** `init
  --addresses` with a `.csv` or `.xlsx` sheet could take the password
  column for the devices' names. The password then stood in
  `testbed.yaml`, in snapshot directory names, the manifest, `collect.log`,
  `failures.txt` and the export. A column whose header names a credential
  is never read as a name now, in English, German and Serbian (password,
  PW, Passwort, Kennwort, Lozinka, Šifra, TACACS, AuthKey, Korisnik and more),
  a header that says name is preferred, and a sheet with no header row
  gives no names at all (below).
- **Passwords could stand in what `init` printed**: a row left out of a
  sheet was printed whole, password cell included; an error during
  `init --check` or the jump host's login could repeat a typed passcode; and
  a `DISCONET_` variable a testbed names for a password, but whose name says
  neither PASSWORD nor SECRET, was asked for with echo. Each is corrected.
- **Behind a jump host**, a device's host key question was answered yes
  even where the estate had the address pinned with a different key. It is
  now answered from the estate's `known_hosts`.
- **Some lines this machine opens were not held to the estate's pinned
  host keys**, in every run: a jump host that has a `proxy:` of its own
  (unicon opens it from here all the same, and its key was answered yes and
  written to `~/.ssh/known_hosts`), a connection written with `host:`
  rather than `ip:`, a literal `command:` that is a plain ssh command, the
  command of a jump host's own `proxy:` entry (unicon spawns it from this
  machine), and a `protocol:` that is not exactly `ssh` (`ssh -v`,
  `ssh -oStrictHostKeyChecking=no`, `ssh ` with a blank: unicon drops the
  connection's `ssh_options` from that line). The first four are now pinned
  (the options go right after `ssh` in a command); a literal command that
  is not plain ssh is said in the run log to be outside the policy; a
  `protocol:` other than exactly `ssh` or `telnet` is refused (an API
  block's, `netconf`, `https` and the like, with no command, proxy or
  tunnel, aside).

**What to do:**

1. Upgrade to 0.5.1.
2. Check every testbed `init` wrote from a `.csv` or `.xlsx` sheet: if a
   device's name is one of your passwords, rename the block, and delete the
   snapshots, logs and exports that carry that name.
3. Behind a jump host, 0.5.0 answered yes to the jump host's question
   about every device key it had not seen, whatever the estate had pinned.
   Clear the devices' entries from each jump host's own `known_hosts`
   (`ssh-keygen -R <address>` there) so the next run checks them against
   the estate's pins. Where a jump host had a `proxy:` of its own, a
   connection used `host:`, or a device was reached by a literal ssh
   `command:`, clear those addresses from this machine's
   `~/.ssh/known_hosts` too: 0.5.0 accepted them there unconfirmed.
4. Change any password that may have been exposed: one used with
   `--no-legacy-ssh` or `--no-telnet` against a device that has Telnet
   open (look for `telnet` in the `Reached` column or the manifest's
   `protocol`), one in a sheet's password column, and one typed at a
   jump host prompt that `init` printed.
5. Re-lock what pins 0.5.0: DiscoNet 1.6.2 locks `disconet-collector==0.5.0`,
   and the (DiscoNet, Collector) pairs that mopgen checks need 0.5.1.

### Changes an operator will notice
- **`finalize` no longer writes `protocol: telnet`** after a Telnet
  fallback. The block keeps `protocol: ssh` and gains a comment saying the
  last run reached the device over Telnet; the next run tries SSH first.
  0.5.0 made one fallback, for a busy VTY or a reset port, permanent. The
  finalize summary says `telnet` for such a device, where it said
  `protocol`.
- **Standalone `finalize` comments out a device only for its own
  failure.** A device that failed for this machine's or the run's own reason
  (no `ssh` or `telnet` program, no login loaded, a host key refused with nobody to ask, a key that could not be read and pinned, the jump host's own client refusing the key, a login that ended at the jump host, `--no-telnet`, an internal error, an interrupt, an unusable block) is left as it is.
- **A retry reports what is still missing.** A device added to the testbed
  after the whole run is collected by the next retry straight away and
  named; where that retry was limited by `--devices`, the merged result
  names it `never-collected` and counts it as not collected. Where one has
  left the testbed since and the retry has nothing else to do, the retry
  writes a merged run without it, with its own failures.txt, so the summary,
  gaps() and an export agree from any directory. A retry exits
  0 only when the merged result is the whole estate: `--retry-failed
  --devices` that leaves nothing to retry names the devices that still need
  one and exits 1; a run whose only gaps are privilege gaps is partial
  (exit 1); a retry whose merge failed exits 1 (it could exit 0 or 3) and
  prints the retry to run again, not `export`.
- **The retry command a run prints carries `--double-enable`.**
- **`init` asks before a sweep of more than a /16** (65,534 addresses), and
  without a terminal refuses it unless the new `init --yes` is given. 0.5.0
  swept a `/8` from the collecting machine without a question.
- **`init`**: an address the file lists as telnet is asked on TCP/22 first
  and written as ssh where SSH answers; a `--subnet` written with host bits
  set wider than a /16 (`240.20.30.1/8`) is refused, both readings named; a
  sheet's row whose name cell is empty is named after its address.
- **`init --check` logs in and sends nothing after the login** but, where
  pyATS lands at a privileged prompt, one `enable` with no password, and its
  description now says what it is: not `collect`'s access order.
- **A `Password for user@host:` prompt** and `Enter passphrase for key
  ...:`, which unicon answers, now end the access order like any other
  credential prompt.
- **A legacy-SSH retry** is made only from the ssh client's own refusal
  line, never from a banner that quotes one, and never once a credential
  was asked for.
- **Telnet under `--no-legacy-ssh`** remains for the cases no algorithm
  settles: nothing on TCP/22, SSH-1 only, a connection closed before the key
  exchange, no `ssh` program. The README's flag table says so.
- **`support-bundle`** cuts every packed transcript at its first command,
  also of a device recorded as not connected (one that answered
  `show version` before a second `enable` failed).
- **The parse guard** also shadows the spawn's `_send`.
- **A testbed of two route processors** (`connections: a:, b:` and nothing
  naming one) is logged into as pyATS chooses, as in 0.5.0: the login is
  made with `via=` only where `cli` or `connections: defaults: via:` names
  the connection.
- **`collect --crawl-scope`** refuses an address with its mask wider than
  a /16, as `init --subnet` does.
- **Keyboard-interactive through the Collector's own client**: the first
  round, in any words, gets the one credential. A second round is answered
  only after a first that asked for a password, only where it is a different
  question, and only where it asks for a second factor (passcode, OTP,
  token, code, verification, PIN, authenticator, Duo). Never more than two
  rounds in one login; a re-ask, in the same words or others, is refused.
- **Logins with one credential**: a login that has reached a password
  prompt holds its place until its verdict; one that has not gives it up
  after the hold, as before, so silent addresses do not stall the rest. The
  accepted gap: a device or jump host that takes longer than the hold (20 s,
  the new `collect --login-hold`, above 0, which also sets how long a login
  through a jump host holds back the next one there) to show its password prompt can let a
  third login, or more, reach the prompt before the first refusal is
  counted; raise `--login-hold` for such estates.
- **A sheet's name column**: the column whose whole header is a name
  header (`name`, `hostname`, `router`, `switch`, `naziv`, `gerät` ...),
  and no credential word; two are refused, and `init` writes nothing. A
  sheet with no header row (.csv, .tsv, .xlsx) gives no names: every device
  is named by its address, which `finalize` renames to the hostname it
  reports, with one warning to add a header named `name` above the
  device-name column (0.5.0 guessed a column, and named devices by
  passwords). A headed column that is not headed as the name never names
  the devices. A hand-kept text list reads each row's one name-like word
  wherever it stands, filler (`N/A`, `TBA`, `unassigned`, `n/a (old)` ...)
  aside; a column that also holds filler needs at least two names in at
  least half of its cells. A row whose name cell is empty is named by its
  address, and no other cell of a row is ever its name. A row left out is
  printed with its line, its addresses and the column titles only.
- **`-o HostKeyAlgorithms=-ssh-rsa`** and other options that take
  algorithms away, or add modern ones, are not counted as legacy and are
  not taken out under `--no-legacy-ssh`; `-o RequiredRSASize` under 2048
  is. An `ssh -F <file>` configuration is not read.

### Known issues
The three known issues of 0.5.1 are fixed in 0.5.2 (see there).

### Formats, exit codes and flags
- **Manifest, additive**: a merged manifest may carry
  `devices_never_collected` (list of names) and `requested_aliases`
  (testbed name to held name), which `Snapshot.gaps()` already read;
  `settings_differ` (list of the run settings the merged runs disagree on:
  `double_enable`, `connection_policy`, `mode`, `connect_timeout`); and each
  `merged_from` entry now records that run's own values of those four. The
  top-level keys keep their names, types and the earlier run's values, as
  in 0.5.0. A device entry may carry `testbed_legacy_ssh_removed` (the
  legacy algorithm options `--no-legacy-ssh` took out of its testbed
  options for the run, algorithm names only). No key changes type or
  disappears.
- **Fixed in default runs**: the first login behind a jump host whose key
  was new failed as `host-key-unpinned` though the key was pinned (the
  failed connection could not be destroyed, and the login was not made
  again; the next run collected); an HA pair's new key was never pinned
  (its refusal is in each member's own log); a plain ssh command with two
  ports was pinned for the last, and OpenSSH connects to the first.
- **Failure codes**, new: `never-collected`, and `jump-host-collected` (a
  device another device of the run reaches as its first jump host, and that
  is itself behind a proxy: collect it on its own, `collect --devices
  <name>`; a `--retry-failed` that selects it with the devices behind it
  refuses it again), in `failures.txt` and the summary.
- **Manifest, `host_key_trust`**: a device reached by a literal ssh command
  that is plain ssh now records its pin's origin (as an `ip:` connection
  does) where 0.5.0 recorded `unmanaged`. A literal command that is not
  plain ssh, one with a tab between its words or an option outside the
  list included, is still `unmanaged`: the pins do not reach it, and the
  run log says so.
- **Testbed written by `finalize`**: no `protocol: telnet`/`port: 23`
  rewrite; a comment instead.
- **Testbed written by `init`**: a sheet with no header row (.csv, .tsv,
  .xlsx) names every device by its address, where 0.5.0 took a column's
  words.
  A device's proxy that names a `servers:` entry rather than a device of
  the testbed is refused in every run (that hop's line carries none of the
  estate's pinned host keys): write the jump host as a device. A jump
  host's own `proxy:` is not refused. A connection whose `protocol:` is not
  exactly `ssh` or `telnet` (`ssh `, `SSH`, `ssh -v`, a path, `nc`; an API
  block with no command, proxy or tunnel aside) is refused in every run
  (`testbed`; under `--no-telnet`, `telnet-off`), and so is the own login of
  a device that another device of the same run reaches as its first jump
  host where it is itself reached through a proxy (`jump-host-collected`).
  Under `--no-telnet`, testbeds with a literal command, option or field
  outside the plain-ssh list anywhere on the path are refused where 0.5.0
  logged in, an unused Telnet entry on a jump host included. Jump hosts
  that name each other as proxies (a loop) refuse the device in every run:
  0.5.0 followed the loop until the process died, every device of the run
  lost with it. A testbed written by `init` from a sheet may
  name a device differently (by address, where 0.5.0 took another cell).
- **Exit codes**: the values are unchanged; `collect --retry-failed` exits
  1 in four cases where 0.5.0 exited 0 (or 3): a `--devices` filter that
  left nothing to retry, a run whose only gaps are privilege gaps, a merge
  that failed, and a device added to the testbed that a `--devices`-limited
  retry did not collect.
- **Flags**: `init --yes` (sweep more than a /16 without asking) and
  `collect --login-hold SEC` (above 0) are new. None removed.
- **State files**: `known_hosts`, `testbed.settings.yaml` and the estate
  database are unchanged.
- **For programs that use the engine**: `login_dialog()` takes
  `known_hosts=`; `LoginGovernor.gate()` and `admit()` take the jump hosts'
  own account keys; `plain_ssh_command()`, `plain_ssh_options()` and
  `not_plain_ssh()` say what `--no-telnet` accepts; `merge_runs()` takes
  `testbed_names=` and `testbed_devices=`; every
  `device.connect()` is made with `via=` where the testbed names the
  connection. Defaults are as before.

## 0.5.0

The pilot-readiness release. The Collector now writes its own testbed
(`init`), reaches old equipment with the access that equipment has and
records how (access policy), survives fragile devices without locking an
account (robustness), and tells the operator what happened and what to run
next (operator experience). The sections below are in the order an operator
meets them: the testbed, the login, the run, the result. The operator's
guide is `README.md`; this entry is the record of what changed.

Field status is kept in one place: `README.md`, "Field status".

### Upgrading from 0.4.x
What an operator who ran 0.4.5 will notice. Each item is described in full
further down.

- **Legacy SSH algorithms and Telnet are tried by default.** They were
  opt-ins (`--allow-legacy-ssh`, `--allow-telnet`); those two flags are still
  accepted and change nothing. To get the 0.4 behaviour, pass
  `--no-legacy-ssh --no-telnet`.
- **A new host key is pinned on first use without a question.** To be asked
  about each, as before, pass `--strict-host-keys`.
- **`collect` corrects the testbed after the run**, keeping the file as it
  was as a backup. `--no-finalize` switches that off.
- **`collect` asks one question at a terminal** before it starts, and asks
  for logins that are not set. `--yes` skips the question; without a
  terminal nothing is asked. `--testbed` defaults to `testbed.yaml`.
- **The run's log is no longer printed** unless `-v` is given: the terminal
  gets one line per device and a summary, `collect.log` gets the rest.
- **Exit codes changed**: `collect` that reached no device exits 3 (was 1),
  an interrupt exits 130 (was a traceback), an internal error exits 70 (was
  1 and a traceback).
- **`export` without `--snapshot`** takes the newest run of the whole
  testbed, not the newest directory.
- **Data carries over.** Snapshots, manifests, archives, `known_hosts` and
  the database written by 0.4.x are read as before; every manifest field
  added is additive, and the database schema is unchanged. No dependency
  changed.
- **A program that imports `netstate`** sees no change of behaviour: the
  engine's defaults are what they were, and the command line passes the new
  position explicitly (`allow_legacy_ssh`, `allow_telnet`, `host_keys`,
  `resilience=`, `notify=`, `routine=`).

### The testbed is written for you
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
  holds them in the process and writes them nowhere. Used by `init` and by
  `collect` (see "Operator experience").
- With `--subnet` or `--addresses` given, `init` asks nothing. Without a
  terminal, a missing input is one line naming the flag, exit 2.

### Access policy: use the access the customer has, and record it
The Collector is run by an operator against their own equipment, much of it
old. It no longer declines a way in; it records which one each device needed,
for a separate tool to judge. The engine's own defaults are unchanged, so a
product that imports `netstate` behaves as before; the command line passes
the new position explicitly.

- **Legacy SSH algorithms and Telnet are tried by default.** `--no-legacy-ssh`
  and `--no-telnet` switch them off. `--allow-legacy-ssh` and `--allow-telnet`
  are still accepted and change nothing. `--no-legacy-ssh` and `--no-telnet`
  are final for the run: no `custom:` in a testbed switches them back on.
  Short of that, `allow_legacy_ssh` / `allow_telnet` under a device's or the
  testbed's `custom:` decide for that device either way, so `false` switches
  a way in off for one device.
- **The summary says three things plainly.** A running configuration refused
  for lack of privilege has its own lines, apart from what is normal on old
  software. A login that uses legacy algorithms is `ssh, legacy` on every
  run, not only the one that found they were needed. A command that got no
  prompt in time is `command-timeout`, not `command-failed`.
- **A wrong password is one failed login on the device.** Refused once,
  OpenSSH opens a second password request by itself; the Collector never
  answered it, and IOS 12.4 counted it as a second failure. The command line
  now holds `ssh` to one password per login (`NumberOfPasswordPrompts=1`).
- **`--no-telnet` covers a testbed that names Telnet itself.** A device with
  `protocol: telnet`, a literal `telnet` command, or a jump host logged into
  over Telnet is reported (`telnet-off`) and nothing is sent to it. `init
  --check` has the same flag and leaves a Telnet-only device out. The next
  command a run prints, `--retry-failed` included, repeats the run's
  `--no-legacy-ssh`, `--no-telnet` and `--strict-host-keys`.
- **The order is fixed: SSH, SSH with the legacy algorithms the device
  offered, the Collector's own SSH client, Telnet last.** Telnet is tried
  only after every SSH route failed before a credential was sent; never after
  a password prompt, a refused login, an opened session or a refused host
  key, and that is decided on the whole dialog of the login and on the ssh
  client's own lines, never on words a device prints. With
  `--no-legacy-ssh`, a device that only needs legacy algorithms is reported,
  not logged into in clear: before, with Telnet allowed and legacy not, it
  was sent to Telnet.
- **The Collector's own SSH client (`disconet-ssh`) takes every refusal
  OpenSSH cannot speak to**, not only a short RSA host key: a group-exchange
  modulus under 2048 bits ("DH GEX group out of range"), other key-exchange
  failures, a negotiation whose offer this machine's client was built
  without or the added option did not get past, and a server that drops the
  connection before its banner. It cannot run behind a jump host, and the
  report says so in one sentence.
- **Telnet where no SSH login could be started**: TCP/22 refused, TCP/22
  silent (found by one TCP connect when the dialog says nothing), an
  SSH-1-only server ("Protocol major versions differ", or an `SSH-1.x`
  banner), SSH that neither client could negotiate, a connection the device
  closed before the key exchange, or no `ssh` program on the collecting
  machine, when TCP/23 answers. A missing `ssh`, `ssh-keyscan` or `telnet` program is said at the
  start of the run by the command line, and in the device's report when
  spawning it failed; the engine itself never asks the machine what is
  installed.
- **A new host key is pinned on first use without a question**, with or
  without a terminal, and `known_hosts` records it as accepted on first use
  and confirmed by nobody. It is pinned by the login that first meets it, on
  whichever rung that is and for a jump host's own key too: the ssh client's
  refusal of an unpinned key is followed by one patient read, the pin, and
  the same login again. Nothing is scanned before the logins, so addresses
  with no SSH cost no wait, and a `--crawl` wave gets the same as any other.
  A changed key is still refused, and nothing else is tried after it.
  `--strict-host-keys` restores the prompt per device, now before every
  `--crawl` wave too, with a second, patient read of a slow device's key.
- **Jump host**: its SSH client's "continue connecting (yes/no)?" is answered
  yes on first use and recorded (no under `--strict-host-keys`), only at
  OpenSSH's whole question, once per client on the way, and only for a login
  that has a jump host or a literal command. Telnet is typed on the jump
  host where SSH to the device is refused, closed or SSH-1 only; a hop
  written as a literal ssh command is typed as telnet for that login only
  and stays as written in the testbed. A hop that never answers at all is
  not typed a second time as Telnet, and a login that ended on the jump host
  itself tries no other way in to the device.
- **User EXEC**: a device that refuses `enable`, or has no enable secret that
  works, is logged into again the same way (SSH, legacy SSH, the relay or
  Telnet, whichever reached it) and left in user EXEC; it is collected. A
  refused command known to need privilege (the configuration command,
  `show version`) is marked `privilege_gap` and counted apart
  (`commands_privilege_gap`), its status unchanged; any other command the
  device calls invalid input stays `unsupported`, with a note that the
  session was unprivileged. A refused terminal setup command
  (`terminal width 0`) no longer loses the device. A second `enable` the
  device refuses keeps the session it has; one that times out does not.
- **A credential with a password and no username** (a VTY line password)
  reaches Telnet as any device does, after SSH that is not there; where SSH
  asked for a password instead, the report names the credential as the cause.
- **The manifest records the access method per connected device** under
  `access`: protocol as typed, the legacy SSH options the run added, whether
  the testbed had SSH options of its own (never their text, which an export
  would carry), the relay, the host key's size and how its pin came to be
  (`accepted-new-unconfirmed`, `confirmed`, `shown-not-confirmed`,
  `pinned-by-hand`, read from `known_hosts` on every run), the jump hosts,
  the privilege level reached and any setup command refused. `connection_policy.host_keys` is `accept-new` or `strict`. All
  additive: archives and manifests written by earlier releases read as before.

### Robustness: a run survives fragile devices and spares the account
Old equipment has few VTY lines, slow CPUs and AAA that locks an account
after a few refusals. All of the below is switched on by the command line
through one new engine parameter, `resilience=`
(`netstate.resilience.Resilience`); with the engine's defaults a run does
what it did, for the product that imports `netstate`.

- **A wrong password is not sent to every device.** One device is logged in
  to alone before the others, per credential; if it refuses the credential,
  no other device is touched with it. The others start as soon as that
  login is accepted, not when that device's collection ends. During the run, logins with a
  credential stop after **two devices in a row** refuse it, anywhere in the
  run; a login that works starts the count again, and each credential is
  counted on its own (two sets that name the same account are one). No
  more logins with one credential are under way without a verdict than the
  count still allows (two, and one after a refusal), so however slowly
  devices refuse, two is the most a failed password ever meets; a login that
  has reached no credential prompt after 20 seconds stops holding a place,
  so silent addresses do not stall the pool. A password answered by a closed
  connection ("Connection closed by", "Too many authentication failures")
  is a refusal; a login that **timed out** is no verdict and stops nothing.
  A refusal is also counted against the username, whichever password set
  was tried, and one at a jump host against that hop's login, not a
  device's. Ctrl-C stops every login that has not started. One line says why and that no
  further login was attempted (`logins_stopped` in the manifest, `Stopped:`
  on the terminal). A device not logged in to for this is `not-attempted`
  (`failure_kind`), and `finalize` leaves its block alone. `init --check`
  counts with the same code.
- **A transient connect failure is tried again, a refused login never.** Up
  to two further attempts (`--connect-retries`), after the rest of the wave
  and after a wait that grows (about 10 s, then 30 s, with jitter): TCP
  refused (every VTY line in use), closed or reset before a prompt,
  `kex_exchange_identification` (sshd's MaxStartups), and, once only, a
  login that timed out. Never after a username or password was asked for,
  a refused or changed host key, a missing algorithm or the wrong `os:`.
  The manifest records `connect_attempts` and `earlier_errors` for a device
  that needed more than one.
- **Logins are paced**: at least `--login-interval` seconds (default 1)
  between two login starts across all workers, and at most
  `--jump-host-sessions` (default 3) sessions open through one jump host.
  Logins through a jump host are still taken one at a time, but one that
  has not finished after 20 seconds no longer holds the next one back: one
  dead address behind a jump host used to stop every other device behind it
  for the whole connect timeout.
- **A dead address fails in seconds.** Before a login is spawned for a
  directly reached device, its port is asked once over TCP (connect only,
  2.5 s), and TCP/23 where telnet could be the way in. Ports that **refuse
  or have no route** are reported as `no answer on TCP/22 or TCP/23`,
  `failure_kind: no-answer`, and no login is started; a refusal is a device
  that is there, and is asked again later. A probe that times out proves
  nothing (an ssh client configured outside the testbed may reach what this
  machine cannot), so the login is made. Nothing is asked behind a jump
  host or a proxy option in `ssh_options`.
- **Heavy commands have their own timeout.** `timeouts:` in the allowlist
  names seconds per command for the configuration, the full interface
  tables, the MAC table, link-state databases, the multicast routing table
  and BGP tables; the longer of it and `--command-timeout` is used.
  unicon's timeout is for the whole answer, not for silence (checked
  against unicon 26.10's mock device), so a long table still arriving over
  a slow line was cut at 120 s.
- **A session whose command timed out is recovered in place first**: the
  break key, a wait for the answer to end, then empty lines until one is
  answered by exactly one prompt and nothing else, which proves the session
  is in step; the first answer after it is checked too. Only where that
  fails is a fresh login made. A device gets at most three fresh logins in
  a run; after three timed-out commands or three fresh logins, the optional
  feature groups not yet sent are marked not sent with that reason and the
  base commands go on. After a device's first timeout its remaining
  commands get twice their timeout, 900 s at most. Per-VRF tables and
  reachability probes are sent with the same handling.
- **The configuration is collected right after `show version`**, not last:
  a session lost on a heavy table no longer takes it along.
- **A session that dropped is reopened by the engine**, through the login
  gate and counted toward the three. Before, unicon logged in again by
  itself when asked to execute on a closed connection: unpaced, uncounted.
  `relogins` in the manifest says how many fresh logins a device needed.
- **A failed connect leaves nothing open**: the connection is destroyed on
  the failure path.
- **A rejected command is not a failure.** `% Ambiguous command`,
  `% Unrecognized command`, NX-OS `% Syntax error while parsing` and a Junos
  answer that is only `syntax error` or `unknown command` are `unsupported`,
  read from the answer itself where unicon raises nothing for them.
  A timeout is classified as one before its buffer is read for those words.
- **`collect.log` records INFO and DEBUG without `-v`**: which way in each
  device needed, how many logins, what was tried again, what timed out.
  What the terminal prints is unchanged.

### Operator experience: what a run looks like, and what to do next
All of it is in the command line (`netstate/cli.py`) and three new modules
beside the engine (`runreport`, `merge`, `bundle`). The engine has three new
parameters, `notify=`, `drain_patience=` and `routine=`, and `finalize` one,
`disable_unreached=`; with their defaults a run and a finalize are what they
were for a product that imports `netstate`. One additive manifest field,
`failure_cause`, says why a device was not logged in to; `failure_kind`
keeps its two values and its meaning.

- **One question at the start of `collect`.** It prints what will happen
  (how many devices of which OS, the access order, what is collected, how
  many show commands per OS, how many devices at a time) and, at a terminal,
  asks once: Enter starts it with everything; `s` opens the settings (which
  feature groups to leave out, by number or name, and the workers); `q`
  starts nothing. `--yes`, an explicit `--features` or `--retry-failed`
  skips the question, and without a terminal nothing is ever asked.
  `--features` takes a name after `-` to leave it out
  (`all,-multicast,-lsdb`). A choice made in the settings can be remembered:
  it is written to `<testbed>.settings.yaml` beside the testbed, a file of
  two lines and a comment saying what wrote it and that deleting it brings
  the defaults back; the next run says it used it, and a flag always wins.
  `--testbed` defaults to `testbed.yaml` in the current directory. A
  question is put only where stdin and stdout are both terminals (`collect >
  run.txt` asks nothing); only an empty answer starts the run, Ctrl-D starts
  nothing, and anything else is asked again. A value that begins with `-`
  needs the `=` form: `--features=-multicast`.
- **Logins that are not set are asked for.** Where the testbed refers to
  `DISCONET_*` variables the environment lacks, `collect` asks for them at
  the terminal (`netstate.credentials`: passwords without echo, held in the
  process, written nowhere). Without a terminal it is one line naming each
  variable, exit 2, before anything is contacted. Only the variables the
  logins of this run's devices and of their jump hosts refer to are required;
  a variable set to nothing is set; an enable password is never required
  (a note says such devices are collected without privileged mode). Ctrl-C
  at a login question is an interrupt, exit 130.
- **One line per finished device**: `[17/300] R17 ok — 42 commands, 38 s`,
  `[18/300] SW3 FAILED — auth: the device refused the username or password`,
  `PARTIAL` where commands failed; a device tried again is marked `[again]`
  and not counted twice. A line says when the run waits: the one device
  logged in to alone first, the wait before transient failures are tried
  again, logins stopped for a credential. The run's log, login dialogs
  included, no longer reaches the terminal (it is in `collect.log`); `-v`
  prints it as before.
- **The summary is a compact table and the failures by cause.** Device, OS,
  how it was reached, status, and counts (answered, unsupported, refused for
  privilege, failed); past 40 devices only the ones that are not plainly ok
  are listed. Then each cause with a short code (`auth`, `not-attempted`,
  `no-answer`, `timeout`, `closed`, `negotiation`, `host-key`,
  `host-key-changed`, `os-mismatch`, `enable`, `jump-host`, `no-credential`, `line-password`,
  `telnet-off`, `no-client`, `testbed`, `interrupted`, `internal`, `other`, and for
  devices that were logged in to `session-lost`, `command-timeout`,
  `command-failed`), one line on what to do, and the devices as a list that
  pastes into `--devices` (quoted for the shell where a name needs it).
  The cause is the one the run recorded (`failure_cause`, set where the
  engine tells the causes apart: the login verdict, the host-key policy and
  whether a jump host was on the way, the TCP probe), not a reading of the
  error's words; only a manifest written before the field existed is read by
  its text. A host key has three causes with three fixes: `host-key` (strict
  policy), `host-key-unpinned` (accept-new) and `host-key-jump` (the jump
  host's own client). Every message in full is in `failures.txt` in the
  snapshot. The last line is the command to run next.
- **A command an old image lacks is not a warning in the Collector's runs.**
  The command line passes `routine=("unsupported", "unparsed")`, so those
  are logged at INFO in `collect.log`, and the summary says `not supported
  on N device(s): <command>` per command. The engine's own levels are
  unchanged (a warning each); a parser refused for trying to send a command
  is a warning either way.
- **`collect --retry-failed [--snapshot DIR]`** collects again only the
  devices of a run that were not logged in to, have commands that failed or
  were never sent, or were not reached before an interrupt, and writes a
  third snapshot that holds the whole estate. Every device of the earlier
  run is in it. Where both runs logged in to a device it is merged command
  by command: an answer the retry did not get is kept from the earlier run,
  with its file, and recorded (`commands_kept`); an earlier reading is never
  replaced by a failure, and a real failure cause is never replaced by "not
  attempted". A device is the same device only under the same name, or where
  the testbed itself records the rename (`# was <old> ...` under the block
  `finalize` renamed); a hostname alone joins nothing, so two devices that
  both call themselves `Router` stay two. The retry collects the feature
  groups the earlier run collected (ahead of the remembered file; a flag
  still wins, and the merged manifest then records `features` as what every
  device was asked and `device_features` for the rest), and is refused
  against a run of another testbed. The merged manifest
  follows the contract `export` and `verify` already read (`merged_from`
  with each run's id, start, finish, version and allowlist hash,
  `device_sources`, `device_read_at`, `collected_from`); a merge of a merge
  lists the runs themselves. It follows a device `finalize` renamed since.
  Additive only: an archive of a merged run verifies with this and earlier
  releases.
- **`export` chooses the run of the whole testbed.** Without `--snapshot`
  it takes the newest run of the whole testbed, a merge included, never a
  later run of a few devices; before, it took the newest directory, so a
  `collect --devices r5,r6` made the next export ship two devices. It says
  `WARNING: THIS IS NOT THE WHOLE ESTATE`, before and after the export, when
  what it ships is a retry round, a `--devices` run, a re-collect or a run
  that was interrupted, when later runs are not in the archive, and when an
  earlier run of the same testbed logged in to more devices (it names that
  run). A run that logged in nowhere is not exported unless `--snapshot`
  names it: exit 2, naming the earlier run that did.
- **The testbed is corrected after every `collect`**, as `finalize` does
  (os, hostname, platform, the ssh options or protocol a login needed), with
  the file as it was kept as a backup that is never overwritten and each
  change printed. Unlike the `finalize` command it comments no device out,
  so a retry and the next run still find a device that failed, and it writes
  only what a login proved: a fix a failure merely suggests (legacy SSH
  algorithms, a second enable) goes in as a comment, once, never as live
  configuration. `--no-finalize` switches it off; it runs without a terminal
  too, and not after a run that was interrupted or that logged in nowhere.
- **Ctrl-C prints no traceback.** The first press says `Stopping: waiting
  for R1, R2 to finish (press Ctrl-C again to abandon)`; the second abandons
  them. Either way the run ends with what finished, where the partial
  snapshot is and the retry command, exit 130. SIGTERM and SIGHUP do the
  same, in every command. A reader that went away (`collect | head`, a
  terminal that hung up) is not an error: the run goes on, ends with its own
  exit code and writes no error report. Lines are written through as they
  happen, so a piped run shows its progress live.
- **Errors in plain words.** A testbed that is missing, a directory,
  unreadable or not UTF-8; a YAML mistake, by line and column and without
  the text of the line; an `os:` the Collector does not know, by device and
  line: one line each, exit 2, before anything is contacted. An unknown
  `os:` stops the run only where no device of the run could be collected:
  a jump host (`os: linux`) and a device `--devices` left out are never
  looked at, and one unknown device among others is a note and is skipped
  and reported, as before. `collect` with no testbed points to `init`. An internal defect prints `Internal error;
  details written to <file>` and the redacted traceback goes to that file.
- **`disconet-collector support-bundle`** packs `collect.log`, the manifest,
  `failures.txt`, version information, any internal-error report and the
  login dialogs of the devices that failed into one archive, redacts each
  again as it packs it, lists what it holds and sends nothing. Of a device
  that logged in and then failed a command, only the session up to the
  first show command is packed, never what the device answered; where that
  point cannot be told the transcript is left out and that is said. It holds
  no `raw/` or `state/` file and no testbed, and packs nothing through a
  link that leads out of the run's directory.
- **Exit codes**, documented in `--help`: 0 everything held; 1 done in
  part; 2 refused before starting; 3 `collect` reached no device (was 1);
  130 interrupted (was a traceback); 70 internal error (was 1 and a
  traceback).
- **Messages name only this product.** Every operator-facing string says
  "the Collector" and names only `disconet-collector` commands and flags:
  no `disconet finalize`, `disconet db list`, `.env`, `docs/RUN-GUIDE.md`
  or `pip install`. A new host-key comment in `known_hosts` reads `pinned by
  the Collector`; the earlier wording is still read. A test scans the
  package's string literals so they cannot come back.

### Documents, an example testbed, and two fixes
- **The documents are rewritten to 0.5 behaviour.** `README.md` is the
  operator's guide. `SECURITY.md` and `docs/SECURITY-POSTURE.md` state the
  position above (the operator's network, the operator's access, recorded
  per device) and no longer describe Telnet, legacy SSH or first-use host
  keys as opt-ins or as vulnerabilities. Field status is stated once, in a
  section of that name. `docs/INSTALL-OFFLINE.md` leads with the
  prerequisites and says what happens when `ssh`, `ssh-keyscan` or `telnet`
  is missing. `tests/test_documents.py` fails when a document names a
  subcommand or a flag the parser does not have, credits a flag to a command
  that does not take it, names a repository file or a test that is not
  there, writes an exit code the command line does not use (or one of 3, 70
  and 130 beside another meaning), gives a default the parser does not have
  in the README's tables, or says outside "Field status" that something was
  verified, tested or run on real equipment. It reads sentences, not
  meaning: a wrong statement in words it does not look for passes it.
- **An annotated example testbed** is installed with the package
  (`netstate/testbed.example.yaml`) and copied into the offline bundle: a
  direct SSH device, a Telnet device, a line-password VTY, a second
  credential set with `enable` twice, a Linux jump host and a device behind
  it, a numeric device name, and every `custom:` key the Collector reads.
  `init --help` and the header of a generated testbed name it.
- **Fixed: an export carried the testbed's own SSH options.** A device's
  `ssh_options` in `manifest.json` is the whole option line its login ran
  with, which `finalize` writes back: the testbed's own text (a ProxyCommand
  with a bastion's address and login, a key's path, a password on an
  `sshpass` command line) and then what the run added. `export` packed the
  manifest as it was. The file on disk is unchanged; `export` and
  `support-bundle` now carry `ssh_options` as the options the run added
  only, and a crawled switch's proxy `command:` with its password replaced,
  as the exported testbed holds one. The summary's note and `collect.log`
  name the added options only. An archive made by an earlier release still
  verifies; one made from an earlier manifest is held to the same rule.
- **Fixed: a device whose name YAML reads as a number.** `init`, `finalize`
  and the crawl wrote a device's key as it was, so a switch whose hostname
  is `2960` (or `true`, or a date) was not text to YAML or to pyATS. Such a
  name is now written in quotes, the reader `finalize` edits the file
  through reads a quoted name line, and `collect` refuses a hand-written
  unquoted one in one line that says how to write it.
- **Fixed: a support bundle carried the testbed's own SSH options.** The
  session library writes the program it starts into every session
  transcript and, through its logger, into `collect.log`: `ssh <address>
  <the device's whole ssh_options>`. `support-bundle` packs both. The line
  is now cut, when the run writes it and again when a bundle is packed (for
  a run an earlier release made), to the program, the login name, the
  address, the port, the host-key policy and the algorithm options the run
  added; a command the testbed spells out itself is cut to its program's
  name; an `sshpass -p` password is replaced wherever a transcript repeats
  one; and what the options name (a key's path, a bastion's `user@host`) is
  replaced wherever the SSH client repeats it in its own messages.
- **Fixed: `collect --retry-failed` lost a device `finalize` had renamed to a
  quoted name** (`"2960":`): the rename was read with its quotes, and the
  device was reported as no longer live in the testbed.
- **Fixed: a line-password device declared as `protocol: ssh` was told to
  check its username.** The check for "a password and no username" was
  always false on a device pyATS loads (only the tests' fakes said true). It
  now reads the connection's own credentials; the failure has its own cause,
  `line-password`, and its fix line says to write `protocol: telnet` for the
  device or give it a username.
- **Fixed: "Logins stopped: logins stopped:".** The reason no longer carries
  the label; `logins_stopped` in the manifest begins with the device's name.
- The comments `init` writes into a testbed, and the help of `init
  --allow-legacy-ssh` / `--allow-telnet`, no longer describe the two ways in
  as off by default.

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

- NX-OS statuses the first field run found wrong (13 November 2026: the
  engine, as DiscoNet's collector, against 21 Nexus 9000 switches on NX-OS
  9.3 and 10.x).

## 0.2.0 (2026-11-13)

- First public release: `disconet-collector collect`, `export` and `verify`
  without DiscoNet; `disconet-ssh` for devices with a short RSA host key.
