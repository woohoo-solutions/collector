# Lab run checklist for 0.5.0

Field status is kept in one place, `README.md`, "Field status". This
checklist takes version 0.5.0 through a real lab once: a Cisco 1841 (IOS 12.4 or
15.x), a Catalyst 2950 and/or 2960, and a Linux collecting host. Each row is
a path that so far only fakes have exercised.

How to use it: work top to bottom. Each row says what to prepare on the
device, the exact command, what to look for, and what to write down. Mark
pass or fail; on a fail, do not stop, write down what happened and go on. At
the end, send back what the last section lists.

Addresses below are placeholders from the documentation range: the 1841 is
`192.0.2.11`, the 2960 `192.0.2.12`, the 2950 `192.0.2.13`. Substitute your
own. `<id>` is the snapshot directory the run printed.

## 0. Before you start

| | |
|---|---|
| Collecting host | Linux, Python 3.11 or 3.12. Record: distribution and version, `python3 --version`, `ssh -V`, `command -v ssh ssh-keyscan telnet` |
| Install | per `docs/INSTALL-OFFLINE.md`, or `pip install` of the 0.5.0 wheel into a fresh virtual environment. Record: `disconet-collector --version` |
| Working directory | `mkdir -m 700 ~/lab-0.5 && cd ~/lab-0.5`. Run everything from there |
| Devices | Record for each: model, `show version` image name and version, number of VTY lines (`show line`) |
| Baseline on each device | a local user with privilege 15 (`username netops privilege 15 secret ...`), `enable secret`, `ip domain-name`, an RSA key of 2048 bits, `ip ssh version 2` where the image has it, `line vty 0 4` with `login local` and `transport input ssh telnet`. Turn on login logging so refusals can be counted: `login on-failure log` and `login on-success log` (where the image has them), `logging buffered` |
| Console access | Keep a console session open on each device. Several steps break VTY access on purpose |

To look at what a run recorded, this prints one line per device from a
manifest (how it was reached, why it failed, how many connect attempts and
fresh logins it took):

```bash
show_run() { python3 -c '
import json, sys
m = json.load(open(sys.argv[1] + "/manifest.json"))
for line in m.get("logins_stopped") or []: print("STOPPED:", line)
for name, d in m["devices"].items():
    print(name, "| connected:", d.get("connected"), "| access:", json.dumps(d.get("access")),
          "| cause:", d.get("failure_cause"), "| attempts:", d.get("connect_attempts"),
          "| relogins:", d.get("relogins"))
' "$1"; }
show_run snapshots/<id>
```

## 1. `init`: the sweep

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 1.1 | 1841 and 2960 offer SSH. On the 2950: `line vty 0 15`, `transport input telnet` (Telnet only). Add one address to `hosts.txt` where nothing is (`192.0.2.99`) | `printf '192.0.2.11\n192.0.2.12\n192.0.2.13\n192.0.2.99\n' > hosts.txt` then `disconet-collector init --addresses hosts.txt` | `Answered: 3 of 4: 2 on TCP/22 (ssh), 1 on TCP/23 only (telnet)`. The dead address is reported by what the network did with it: `Refused` if a host or router answered with a reset, `no route` if a router said so, `Timed out` if nothing came back. In each case it is still written, marked. Exit code 1 (`echo $?`) | The full output. From `testbed.yaml`: each device's `protocol:`, `port:` and `os:`, and whether `os:` is marked as a guess. What `os:` the 1841's and the 2960's SSH banner produced | |
| 1.2 | as 1.1 | `disconet-collector init --subnet 192.0.2.0/28 --output sweep.yaml` (your lab's subnet) | the count of addresses printed before probing; the same three devices found | How long the sweep took; anything in the subnet it found that is not a device of yours | |
| 1.3 | as 1.1; logins not exported | `disconet-collector init --addresses hosts.txt --force --check` | It asks for `DISCONET_USERNAME`, `DISCONET_PASSWORD`, `DISCONET_ENABLE_PASSWORD` once, logs in to each device in turn, and writes the `os` each prompt proved. `testbed.yaml.bak` is kept | The `os:` each device ended with; whether a classic IOS device ended as `ios` | |

Remove the block of `192.0.2.99` from `testbed.yaml` before going on. If you
leave it, what it costs depends on how it failed in 1.1: an address that
refused or had no route is reported `no-answer` within seconds in every run
below (a refusal is asked again twice at the end of the run); an address
that was silent costs a full login timeout (`--connect-timeout`, 90 s) in
every run, twice, and is reported `timeout`.

## 2. `collect`: the plain run

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 2.1 | Baseline. No `known_hosts` file in the directory yet. Logins not exported | `disconet-collector collect` | The plan, then one question. Press Enter. It asks for the three logins. One device is logged in to alone first. One line per device. A table with `Reached`. `Testbed:` lines saying what was corrected | The whole terminal output. `show_run` output. Run time. The `Reached` value per device | |
| 2.2 | after 2.1 | `cat known_hosts` | One comment line per device ending `accepted on first use: the fingerprint was confirmed by nobody`, and the key under it | Whether each SSH device has one. `ssh-keygen -lf known_hosts` prints each pinned key's size and fingerprint: record them, and check the size against the modulus you generated on that device. (IOS prints its key in hex, not as a fingerprint, so the fingerprint itself is compared with a second reading of the same device, `ssh-keyscan -t rsa 192.0.2.11 \| ssh-keygen -lf -`, not with the device's own display) | |
| 2.3 | after 2.1 | `diff testbed.yaml.bak testbed.yaml` | Devices renamed to their hostnames, `platform:` and the software version added. A classic IOS device that `init` wrote as `iosxe` stays `iosxe`: both keys collect with the same commands and parsers, so nothing is corrected | The diff | |
| 2.4 | after 2.1 | `grep -c 'REDACTED BY DISCONET' snapshots/<id>/*/raw/show_running_config.txt` and read one configuration | `enable secret`, `username ... secret`, SNMP communities, any key replaced. Nothing that is a secret left readable | Any secret that survived, by the line's keyword (not the secret) | |
| 2.5 | after 2.1; start question | `disconet-collector collect`, answer `s`, leave out `multicast,lsdb`, 2 workers, remember: `y` | `testbed.settings.yaml` written. The next plain `collect` says it used it. `--features none` on the command line wins over it. **Then delete it: `rm testbed.settings.yaml`.** Left in place it silently reduces every later row that says "all groups" to 20 groups and 2 workers | The file's content, and that it is gone (`ls testbed.settings.yaml` fails) | |

## 3. Host keys

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 3.1 | On the 1841: `crypto key zeroize rsa`, then `crypto key generate rsa modulus 2048` (a new key, same address) | `disconet-collector collect --yes --features none` | The 1841 `FAILED` with cause `host-key-changed`. No Telnet login to it afterwards (check the device's log: no Telnet session from the collecting host). The other devices collected | The failure message from `failures.txt`. The device's `show logging` around that time | |
| 3.2 | after 3.1 | `ssh-keygen -R 192.0.2.11 -f known_hosts` then `disconet-collector collect --retry-failed` | The 1841 collected; a new first-use line in `known_hosts`; a merged snapshot of all devices | `show_run` of the merged snapshot | |
| 3.3 | Remove the 2960's line: `ssh-keygen -R 192.0.2.12 -f known_hosts` | `disconet-collector collect --yes --features none --strict-host-keys --devices <2960's name>` | The fingerprint is shown and a `y/N` question asked. Answer `y`. `known_hosts` then says `after the fingerprint was confirmed`; the manifest's `host_key_trust` is `confirmed` | The question as printed. Then repeat after removing the line again, with `< /dev/null`: the device must fail with cause `host-key` and nothing pinned | |

## 4. Old SSH: legacy algorithms, short keys, SSH version 1

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 4.1 | A device whose image offers only old algorithms with a 2048-bit key (the 1841 on 12.4 or 15.x as it is; check with `ssh -vv netops@192.0.2.11` from the host: it must fail with `no matching key exchange method` or `no matching host key type`) | `disconet-collector collect --yes --features none --devices <name>` | Collected. `Reached` says `ssh, legacy`. `access.ssh_options_added` names the `-o KexAlgorithms=+...` (and further) options. After the run the device's block in `testbed.yaml` has that `ssh_options:` line | The options added. The exact `ssh -vv` refusal line. `ssh -V` of the host | |
| 4.2 | as 4.1 | `disconet-collector collect --yes --features none --devices <name> --no-legacy-ssh` after removing the `ssh_options:` line from the block | The device `FAILED` with cause `negotiation`. It is not logged into over Telnet (device log) | The failure message | |
| 4.3 | On one device: `crypto key zeroize rsa`, `crypto key generate rsa modulus 768`. Remove its line from `known_hosts` and its `ssh_options:` line | `disconet-collector collect --yes --features none --devices <name>` | Collected. `Reached` says `ssh, own client`. `access.relay` is `disconet-ssh` and `access.host_key_bits` is 768. The summary names the device and its key size | `show_run` line. The login dialog in `snapshots/<id>/<name>/connect.log` | |
| 4.4 | as 4.3 | the same with `--no-legacy-ssh` | Still collected through the own client (a short key goes that way whatever the flag says) | `show_run` line | |
| 4.5 | SSH version 1 only, if the 2950's image offers it. In this order, because the baseline forces version 2: first `ip ssh version 1` (on an image without that command, `no ip ssh version 2`), then `crypto key zeroize rsa` and `crypto key generate rsa modulus 512`; `transport input ssh telnet`. Check: `ssh -vv` from the host says `Protocol major versions differ` or shows an `SSH-1.5` banner | `disconet-collector collect --yes --features none --devices <name>` | Collected over Telnet: `Reached` says `telnet`. With `--no-telnet`: `FAILED`, with a message that names SSH version 1 | The banner the device sent (`nc 192.0.2.13 22` or the `ssh -vv` line), and the cause code of the `--no-telnet` run. If the image has no SSH v1: write "not available" | |

Restore a 2048-bit key on each device afterwards and remove their lines from
`known_hosts`.

## 5. Telnet

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 5.1 | 2950: `transport input telnet` on every VTY (SSH not offered). Its block in `testbed.yaml` edited to say `protocol: ssh` without a `port:` | `disconet-collector collect --yes --features none --devices <name>` | Collected over Telnet after SSH was found closed. `Reached` says `telnet`. After the run the block says `protocol: telnet` | How TCP/22 answered (refused or silent): `nc -vz 192.0.2.13 22`. Time from start to login | |
| 5.2 | as 5.1, then once more with the block saying `protocol: telnet` | the same with `--no-telnet` | `FAILED` both times; no Telnet session in the device's log; the message says Telnet was switched off (cause `telnet-off` for the second); the `Next:` command repeats `--no-telnet` | Cause code and message | |
| 5.3 | Line password only. On the 2950: `no aaa new-model`, `line vty 0 15`, `password <line password>`, `login` (not `login local`). In its block add a `credentials:` with `default:` holding only `password: "%ENV{DISCONET_LINE_PASSWORD}"` and `enable:` (see case 3 in `netstate/testbed.example.yaml`); `protocol: telnet` | `disconet-collector collect --features none --devices <name>` | It asks for `DISCONET_LINE_PASSWORD`. The device asks `Password:` only; no username is sent. Collected, privileged | `connect.log` of the device (it is redacted; check that the line password is not in it). `show_run` line | |
| 5.4 | as 5.3, but the block says `protocol: ssh` | the same command | Either it reaches Telnet after SSH is found closed, or it fails with a message that names the missing username as the cause | Which of the two, and the message | |

## 6. Privilege

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 6.1 | A user of privilege 1 (`username viewer privilege 1 secret ...`), and a wrong enable password: `export DISCONET_USERNAME=viewer DISCONET_PASSWORD=... DISCONET_ENABLE_PASSWORD=wrong` | `disconet-collector collect --yes --features none --devices <name>` | Collected in user EXEC: status not `FAILED`, a count under `No privilege`, `access.privilege` is `user-exec`. `show running-config` marked as a privilege gap, not as unsupported. The device's log shows the refused `enable` once per login | Which commands fell under `No privilege`, which under `Unsupported`. Whether `terminal width 0` was refused (`access.setup_refused`) | |
| 6.2 | Same user, `unset DISCONET_ENABLE_PASSWORD`, run with `< /dev/null` | the same command | A `Note:` that devices asking for an enable password are collected without privileged mode; the run goes on | The note | |
| 6.3 | Only if a device in the lab shows `#` after login and still refuses privileged commands | `disconet-collector collect --yes --features none --devices <name> --double-enable` | Collected, privileged; after the run its block has `double_enable: true` | Otherwise: "not available" | |

**Restore the baseline logins before section 7:** `export DISCONET_USERNAME=netops`
and the right `DISCONET_PASSWORD` and `DISCONET_ENABLE_PASSWORD` again.
`env | grep -c '^DISCONET_'` must print at least 3.

## 7. Protecting the account

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 7.1 | All devices on the baseline, same account. Clear the logs (`clear logging`). `export DISCONET_PASSWORD=definitely-wrong` | `disconet-collector collect --yes --features none` | One device `FAILED auth`; every other device `not attempted`. A `Stopped:` line. Exit code 3 (no device was collected) | **On every device, the number of failed logins.** Expected: failures on exactly one device, none on the others. How many failures that one device counted for the one login (the SSH client may offer the password more than once: write the number). Where to read it, best first: the AAA server's log, if the lab has one; `show logging` on images that have `login on-failure log` (15.x, 12.4T, 12.2(25)SE and later); on an image without it (a 2950 on 12.1EA has none), keep `debug ip ssh` or `debug aaa authentication` running on the console (`terminal monitor` is not needed there) and count the failures it prints. A device with no AAA log, no `login on-failure log` and no debug that shows a refused login cannot pass or fail this row: mark it "not observable" | |
| 7.2 | **Restore the right `DISCONET_PASSWORD` first** (`export` it again, and check with a plain `disconet-collector collect --yes --features none --devices <one name>` that it logs in). Two devices given a second credential set in their blocks (`DISCONET_USERNAME_2`, `DISCONET_PASSWORD_2`, a different local user) with a wrong `DISCONET_PASSWORD_2` | `disconet-collector collect --yes --features none` | The devices on the first set collected. One device of the second set `FAILED auth`, the other `not attempted` | Device logs as in 7.1 | |
| 7.3 | after 7.2, password corrected | `disconet-collector collect --retry-failed` | Only the two devices are logged in to; merged snapshot holds all | `show_run` of the merged snapshot | |

## 8. Fragile devices

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 8.1 | All VTY lines busy. Leave one line usable (`line vty 1 4` / `transport input none`, and the same for `5 15` on a switch) and hold it with a Telnet or SSH session opened by hand | `disconet-collector collect --yes --features none --devices <name>`; after its first attempt fails, close your manual session | A line saying it waits before trying again; the device then collected on a further attempt. `connect_attempts` is 2 or 3, `earlier_errors` holds the first failure | What the device answered while full (TCP refused, or closed after connect). The waits between attempts, from `collect.log` | |
| 8.2 | as 8.1, but keep the line busy throughout | the same command | `FAILED` with cause `closed` or `no-answer` after three attempts in all; no login was refused, so nothing counts against the account | Cause code and message | |
| 8.3 | A command that times out. Pick the slowest device and connection (Telnet to the 2950) | `disconet-collector collect --yes --devices <name> --command-timeout 2` (then `1` if nothing timed out) | Some commands `Failed` with a timeout, the device still finishes. In `collect.log`: the session was recovered in place (break key), or a fresh login was made, at most three | **For the command sent right after each timeout: open its `raw/*.txt` and check that it holds that command's own output**, not the tail of the one that timed out. `relogins` from `show_run`. Which commands timed out | |
| 8.4 | A session cleared mid-run. Start the run with all groups on the 1841; from the console run `show users`, then `clear line vty <n>` on the Collector's line | `disconet-collector collect --yes --devices <name>` | The device is logged in to again and the run finishes; `relogins` is 1. Commands sent before the clear are not sent twice, except the one that was cut | The line in `collect.log` about the reopened session. Whether any command is missing | |
| 8.5 | Heavy commands. The 2960 or 2950 with as many MAC addresses and interfaces as the lab gives | `disconet-collector collect --yes --devices <name>` (all groups) | `show running-config`, `show interfaces`, `show mac address-table` (or its failure, see section 10) complete | From the manifest, the `seconds` of the five slowest commands on each device, over SSH and over Telnet | |
| 8.6 | Ctrl-C. Start a run of all devices with all groups | `disconet-collector collect --yes`, press Ctrl-C once while devices are in session | `Stopping: waiting for ... to finish`; no traceback; a partial snapshot; the retry command; exit code 130. On the devices: `show users` shows no session left behind | Then the same with Ctrl-C pressed twice: it abandons at once. Check `show users` again after a minute | |
| 8.7 | after 8.6 | `disconet-collector collect --retry-failed` | Only the unfinished devices are collected; the merge holds all | `show_run` | |

## 8a. Paths that are off by default

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 8a.1 | Baseline. The 1841 has at least one dynamic ARP entry (`show ip arp`) | `disconet-collector collect --yes --features none --devices <1841's name> --verify-reachability --probe-limit 3 --session-log` | A `Probes:` line in the summary with at most 3 pings. This is the one thing the Collector sends that is not a `show` command | **The exact lines sent**: `grep -n 'ping ' snapshots/<id>/session.log`. Each must be `ping <address>` and nothing else, to an address in the device's ARP table. From the console during the run, `show users` and, if enabled, the device's command accounting | |
| 8a.2 | as 8a.1 | `ls -l snapshots/<id>/session.log` and read it | Mode `-rw-------`. Every device's session transcript, redacted: no password, no `enable secret` value, no community | Anything in it that should have been replaced | |
| 8a.3 | A switch that is a CDP neighbour of the 1841 and is NOT in the testbed (comment its block out by hand, or use `--testbed` with a copy that holds only the 1841) | `disconet-collector collect --yes --features none --devices <1841's name> --crawl --crawl-scope 192.0.2.0/28` (your lab subnet) | A `Crawl:` line in the plan and in the summary. The switch is visited, collected, and its block appended to the testbed. Nothing outside the scope is contacted | The `Crawl:` lines; the appended block; with a scope that does not contain the switch, that it is "declined" and not contacted (device log) | |
| 8a.4 | Baseline | `disconet-collector collect --yes --features none --no-finalize` after putting a wrong `os:` (`iosxe`) on one IOS device | The run collects; no `Testbed:` correction lines; `testbed.yaml` is byte for byte what it was (`cmp testbed.yaml <a copy made before>`) | Then run 8a.5 on this same run | |
| 8a.5 | The run of 8a.4, with one device powered off or its address changed to a dead one before the run | `disconet-collector finalize --dry-run`, then `disconet-collector finalize` | `--dry-run` prints the changes (the `os` correction, `disabled <name>: not reached`) and writes nothing (`cmp` again). `finalize` writes them: the unreached device's block is commented out with the reason, not deleted; a `.bak` is kept | Both outputs. Then uncomment the block by hand and check `disconet-collector collect --yes --features none --devices <name>` still reads the file | |
| 8a.6 | Logins unset. `export DISCONET_USERNAME=netops DISCONET_PASSWORD=definitely-wrong DISCONET_ENABLE_PASSWORD=x`. Clear the device logs | `disconet-collector init --addresses hosts.txt --output check.yaml --check` | The login check stops after two password refusals in a row and says so in one line; the remaining devices are not tried. Exit code 1 | The line. Failed-login counts on each device, observed as in 7.1: at most two devices have any. **Restore the right password afterwards** | |
| 8a.7 | A complete run | `disconet-collector export --sign` | A key is created on first use (`~/.config/disconet/export_ed25519.pem`, mode 600) and the public key line is printed | The public key line. Then `disconet-collector verify snapshots/<id>.export.tar.gz --public-key '<that line>'`: `Signature:` verified, `Result: OK`. Then change one byte of a copy of the archive: `verify` must exit 1 | |

## 9. Jump host (if the lab has a Linux host between you and the devices)

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 9.1 | A Linux host with `ssh`, `telnet`, `bash` and `timeout` that reaches the devices. `export DISCONET_JUMP_USERNAME=... DISCONET_JUMP_PASSWORD=...` | `disconet-collector init --subnet 192.0.2.0/28 --jump-host <its address> --output jump.yaml` | The sweep runs from the jump host; the testbed has a `jump-host` block and `proxy: jump-host` on each device | Output; what the jump host's shell history or auth log shows | |
| 9.2 | The jump host's own `~/.ssh/known_hosts` holds none of the devices | `disconet-collector collect --testbed jump.yaml --yes --features none` | Devices collected; `Reached` ends `via jump host`; `access.host_key_trust` is `accepted-new-on-jump-host` on the first run and `jump-host` on the second | `show_run` for both runs | |
| 9.3 | A Telnet-only device behind the jump host, written as `protocol: ssh` | the same command with `--devices <name>` | Telnet is typed on the jump host; `Reached` says `telnet, via jump host` | `connect.log` | |
| 9.4 | A device with a 768-bit key behind the jump host | the same | `FAILED`, with one sentence saying the Collector's own client cannot be used behind a jump host (or collected over Telnet if the device offers it) | The message | |

## 10. Commands the images do not have

Old IOS spells some commands differently (`show mac-address-table` on IOS
12.1 and 12.2 where newer images say `show mac address-table`), and lacks
others. The Collector records such a command as `unsupported` and goes on.
The list is what is needed to add aliases.

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 10.1 | Baseline, privileged | `disconet-collector collect --yes` (all groups, all devices) | The section `Normal on old software, not failures` | **For each device image: the complete list** from the end of `snapshots/<id>/failures.txt` ("Commands some devices do not support"). For each command on that list that the device does have under another spelling, the spelling that works (try it by hand) | |
| 10.2 | after 10.1 | `grep -l . snapshots/<id>/*/raw/*.txt \| wc -l` and look at three or four files per device | Raw text is complete and belongs to its command. `state/*.json` exists for the commands the table counts as answered and parsed | Commands whose status is `unparsed` (from the manifest), per image | |

## 11. Export, verify, support bundle

| # | Preparation | Command | Look for | Record | Pass / fail |
|---|---|---|---|---|---|
| 11.1 | A complete run (after a `--retry-failed` merge, the merged one) | `disconet-collector export` | It names the merged run as the one it ships. No `THIS IS NOT THE WHOLE ESTATE` warning | Output | |
| 11.2 | after 11.1 | `disconet-collector verify snapshots/<id>.export.tar.gz` | `Result: OK`, exit code 0 | Output | |
| 11.3 | after 11.1. Read the real passwords into variables of their own, without echo: `read -rs LOGIN_PW; read -rs ENABLE_PW`, then check neither is empty: `[ -n "$LOGIN_PW" ] && [ -n "$ENABLE_PW" ] && echo set` must print `set`. **An empty variable makes `grep` match every line and invalidates the count** | `tar -xzOf snapshots/<id>.export.tar.gz \| grep -cF -e "$LOGIN_PW" -e "$ENABLE_PW"` | `0` | The number. Also `tar -tzf`: no `collect.log`, `connect.log`, `known_hosts` or `disconet.db` in the list | |
| 11.4 | after 11.1, on a run that includes a device reached with legacy algorithms (4.1) | `tar --wildcards -xzOf snapshots/<id>.export.tar.gz '*/manifest.json' \| grep -n ssh_options` | The output must not be empty: it must show `"ssh_options_added"` and `"testbed_ssh_options"` for each device that logged in (an empty output means the `tar` command failed, not that the row passed). Any `"ssh_options"` line holds only `-o ...=+...` algorithm options. Nothing you wrote into the testbed yourself | Output | |
| 11.5 | A run with a partial result: `disconet-collector collect --yes --features none --devices <one name>`, then | `disconet-collector export` | It still ships the last run of the whole testbed, not the one-device run, and says later runs are not in the archive | Output | |
| 11.6 | The failed run of 7.1 | `disconet-collector support-bundle --snapshot snapshots/<id of 7.1>` | The list of files it holds. Then `tar -tzf` the archive: `version.txt`, `manifest.json`, `failures.txt`, `collect.log`, a `connect.log` for the failed device only; no `raw/`, no `state/`, no testbed | With `LOGIN_PW` set as in 11.3 and the wrong password of 7.1 in `WRONG_PW` (check both are non-empty): `tar -xzOf <archive> \| grep -cF -e "$LOGIN_PW" -e "$WRONG_PW"` must print 0. Read the failed device's `connect.log` in it: is anything in it that should not travel? | |
| 11.7 | A run where a device logged in and then had failed commands (8.3) | `disconet-collector support-bundle --snapshot snapshots/<id of 8.3>` | That device's `connect.log` in the bundle ends at the note that the rest is not packed; no `show` output in it | Whether any device output is in the bundle | |

## 12. What to send back

1. For the plain run (2.1), the wrong-password run (7.1), the timeout run
   (8.3) and one run of your choice that surprised you: the archive
   `disconet-collector support-bundle --snapshot snapshots/<id>` writes.
   Read each before sending.
2. `collect.log` of any run where a row failed, if it is not already in one
   of those bundles.
3. The unsupported-command lists of section 10, per device image, with the
   spellings that work.
4. This checklist with the pass/fail column and the "Record" notes filled
   in, including the counts of failed logins from the device logs (7.1, 7.2).
5. The collecting host's details from section 0.

Do not send an export archive, a snapshot's `raw/` or `state/` files, the
testbed or `known_hosts`: none is needed, and they describe your lab.
