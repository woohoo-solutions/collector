# Installing the DiscoNet Collector on a host without network access

This is for the person who installs, upgrades or removes the Collector on a
machine that cannot reach the internet: a jump host or an engineer's
workstation inside a management network. Nothing here needs a network
connection, a compiler or root.

## Requirements

Check these first. The install fails, or the first collection does, when one
is missing.

| Needed | Check | Notes |
|---|---|---|
| Linux on x86_64 with glibc 2.28 or newer | `uname -m`, `ldd --version` | RHEL, Rocky and Alma 8 or newer, Debian 10 or newer, Ubuntu 20.04 or newer. Linux only for now: Windows, macOS, ARM and musl-based Linux such as Alpine are not covered by this bundle |
| Python 3.11 or 3.12, with its `venv` module and pip | `python3.12 -m venv --help`, `python3.12 -m pip --version` | On Debian and Ubuntu the `python3.11-venv` or `python3.12-venv` package. Other Python versions are refused by pip |
| `tar`, `sha256sum`, GnuPG's `gpg` and `gpgv` | | to unpack and verify the bundle |
| Disk | | about 165 MB for the unpacked bundle (150 MB more for the archive while it is being unpacked) and about 0.7 GB per installed environment |
| To collect: the OpenSSH client, `ssh` and `ssh-keyscan` | `command -v ssh ssh-keyscan` | the `openssh-client` package (Debian, Ubuntu) or `openssh-clients` (RHEL family). Not in the bundle |
| To collect from Telnet devices: `telnet` | `command -v telnet` | the `telnet` or `inetutils-telnet` package. Not in the bundle |

The three client programs are needed only by `collect` and `init`; `export`,
`verify`, `finalize` and `support-bundle` need none of them. `collect` says
at its start which one is missing, and goes on with what is there:

- **no `ssh`**: devices are logged into through the Collector's own SSH
  client or over Telnet, and no device behind a jump host can be reached;
- **no `ssh-keyscan`**: host keys are read by the Collector's own SSH client
  instead;
- **no `telnet`**: a device that offers only Telnet cannot be logged into
  from this machine, unless it is reached through a jump host that has
  `telnet`.

A jump host, if you use one, needs its own `ssh` (and `telnet` for Telnet
devices behind it), and `bash` and `timeout` for `init --jump-host`.

Nothing else: the compiled parts (pyATS, Genie and unicon, `cryptography`,
`lxml` and others) are prebuilt and need only glibc.

## What the Collector is

A command (`disconet-collector`) that logs in to routers, switches and
firewalls, sends read-only `show` commands from one allowlist, stores what
they answer with secrets replaced, and packs a collection into one archive.
It connects to your devices and to nothing else, so everything it does works
on a host without internet access. `README.md` in the bundle is the
operator's guide.

The installation also provides `disconet-ssh`, the Collector's own SSH client
for devices the system's OpenSSH refuses outright (an RSA host key under 1024
bits, for example). The Collector starts it where it is needed; you do not
run it yourself.

## What you received

One archive, its signature and its checksum, for example for version 0.5.0:

    disconet_collector-0.5.0-offline-linux-x86_64.tar.gz
    disconet_collector-0.5.0-offline-linux-x86_64.tar.gz.asc
    disconet_collector-0.5.0-offline-linux-x86_64.tar.gz.sha256

The archive unpacks to one directory:

| Path | What it is |
|---|---|
| `wheels/` | the Collector and every package it depends on, as wheels, for Python 3.11 and 3.12 |
| `requirements-py3.11.txt`, `requirements-py3.12.txt` | exactly what is installed on that Python, each line pinned to the SHA-256 of a file in `wheels/` |
| `SHA256SUMS`, `SHA256SUMS.asc` | checksums of every other file in the directory, and our signature over them |
| `sbom-py3.11.cdx.json`, `sbom-py3.12.cdx.json` | software bill of materials (CycloneDX 1.6) of what each install puts on the machine |
| `pip-audit-py3.11.json`, `pip-audit-py3.12.json` | result of the known-vulnerability check made when the bundle was built |
| `THIRD-PARTY-NOTICES.txt` | licence, source location and licence text of every third-party package in `wheels/` |
| `README.md` | the operator's guide |
| `testbed.example.yaml` | an annotated example testbed, the one the guide refers to (also installed inside the package) |
| `SECURITY-POSTURE.md` | what the software connects to, reads and writes; for your security review |
| `INSTALL-OFFLINE.md`, `SECURITY.md`, `CHANGELOG.md`, `BUILD-INFO.txt` | this document, how to report a vulnerability, what changed, and which commit and tools built the bundle |
| `LICENSE`, `NOTICE` | the Collector's own licence (Apache-2.0) and its notice |

## Verify

Do this before anything is installed, on the offline host or on the machine
that carries the files to it.

Our release-signing key has this fingerprint:

    111B 1886 A5B8 AD1A 5C94  972D C2D0 B57E 5D97 A563

Compare it with the Security page of woohoo-solutions.com, not only with this
document or with `SECURITY.md`: both are inside the bundle you are checking,
and a substituted bundle would bring its own copies.

1. **Get our public key once, and make a keyring that holds only it.**
   Download the public key file from the Security page of
   woohoo-solutions.com, then:

       gpg --show-keys --with-fingerprint <the public key file>
       gpg --dearmor < <the public key file> > woohoo-release.gpg

   The first command must show one `pub` line with the fingerprint above. The
   second writes `woohoo-release.gpg`, a keyring with that key and nothing
   else; your own GnuPG keyring is not touched.

2. **Check the archive's signature against that keyring and unpack it:**

       gpgv --keyring ./woohoo-release.gpg \
            disconet_collector-0.5.0-offline-linux-x86_64.tar.gz.asc \
            disconet_collector-0.5.0-offline-linux-x86_64.tar.gz
       tar -xzf disconet_collector-0.5.0-offline-linux-x86_64.tar.gz
       cd disconet_collector-0.5.0-offline-linux-x86_64

   `gpgv` must say `Good signature` and exit with status 0. It checks against
   the one key in `woohoo-release.gpg` and nothing else, so a signature made
   with any other key ends in `Can't check signature: No public key`, and a
   changed archive in `BAD signature`. In either case stop and tell us. Keep
   the `./`: a keyring name without a slash is looked for in GnuPG's own
   directory instead. (`gpg --verify` is not enough here: it accepts a
   signature by any key you have ever imported.)

3. **Check every file in the directory:**

       gpgv --keyring ../woohoo-release.gpg SHA256SUMS.asc SHA256SUMS
       sha256sum --check --strict SHA256SUMS

   `gpgv` must again say `Good signature`, and every line of `sha256sum` must
   end in `OK`. The two checks together mean that each wheel is the file we
   built the bundle from.

If you were given only the `.sha256` file and no signature, `sha256sum
--check disconet_collector-0.5.0-offline-linux-x86_64.tar.gz.sha256` shows
that the archive arrived whole, but not who made it. Ask for the signature.

## Install

Run these commands from inside the unpacked bundle directory, where "Verify"
step 2 left you (`cd disconet_collector-0.5.0-offline-linux-x86_64`): pip
reads `wheels/` and the requirements file from the current directory.

Each version goes into a directory of its own, so that an upgrade never
overwrites what is running and going back is one command. `/opt/collector`
is an example. `/opt` belongs to root on most systems, so an administrator
creates the directory once and gives it to the account that runs the
Collector:

    sudo mkdir -p /opt/collector
    sudo chown "$USER": /opt/collector

Nothing after that needs root. Any other directory that account may write
to works the same way, for example `~/opt/collector`; use that path
wherever this document says `/opt/collector`.

    python3.12 -m venv /opt/collector/0.5.0
    /opt/collector/0.5.0/bin/python -m pip install --no-index --find-links wheels \
        --require-hashes -r requirements-py3.12.txt
    ln -sfn 0.5.0 /opt/collector/current

On Python 3.11, use `python3.11` and `requirements-py3.11.txt`.

- `--no-index` makes pip look nowhere but in `wheels/`. It does not try the
  network.
- `--require-hashes` makes pip refuse any file whose SHA-256 is not the one
  in the requirements file, so nothing can be added to or swapped in
  `wheels/` unnoticed.

Check the result:

    /opt/collector/current/bin/disconet-collector --version   # disconet-collector 0.5.0
    /opt/collector/current/bin/python -m pip check            # No broken requirements found.

To have `disconet-collector` on your `PATH`, link it (`ln -s
/opt/collector/current/bin/disconet-collector ~/.local/bin/`) or add
`/opt/collector/current/bin` to `PATH`. The link is enough: the Collector
starts its short-key SSH client through its own Python, not from the `PATH`.

If pip says `No matching distribution found`, the Python is not 3.11 or 3.12,
the machine is not x86_64, or its glibc is older than 2.28. If it says `THESE
PACKAGES DO NOT MATCH THE HASHES`, a file in `wheels/` is not the one we
shipped: stop, and verify the bundle again.

The install puts 128 packages into the environment (130 on Python 3.12), most of them parts of
Cisco's pyATS, Genie and unicon, which the Collector uses to log in to
devices and to parse their output. `SECURITY-POSTURE.md` says which of them
the Collector actually uses, which licences they carry, and which other
commands appear in the environment's `bin/` directory.

### First run

The Collector is run from a working directory of your choice, which holds
your testbed and the collected data. Make it a directory only you can enter:

    mkdir -m 700 ~/collector && cd ~/collector

Then follow "Quick start" in `README.md`: `disconet-collector init` writes
the testbed from your management subnets, `disconet-collector collect` asks
for the logins at the terminal and collects. Keep passwords out of the
testbed. The command allowlist and the example testbed are inside the
installed package,
`/opt/collector/current/lib/python3.*/site-packages/netstate/commands.yaml`
and `testbed.example.yaml` beside it; `disconet-collector init --help` prints
the example's path.

## Where the Collector keeps its data

Not in the environment you just created. Installing, upgrading and removing
the software does not touch any of this. All paths are relative to the
directory the command is run from unless you name others (`--testbed`,
`--base-dir`, `--output`, `--key`):

| What | Where | Holds |
|---|---|---|
| the testbed, which `init` writes or you do | `testbed.yaml` or the file `--testbed` names | device names, addresses, platforms, `%ENV{...}` references; a password only if you wrote one there |
| backups of the testbed | `testbed.yaml.bak`, then `.bak.1`, `.bak.2` | the testbed as it was before `collect`, `finalize` or `init --force` changed it |
| a remembered answer to `collect`'s start question | `testbed.settings.yaml` beside the testbed, only if you asked for it | the feature groups and the number of workers |
| pinned SSH host keys | `known_hosts` beside the testbed | each device's host key, with a comment saying when and how it was accepted |
| snapshots | `snapshots/<id>/` (or under `--base-dir`) | raw `show` output with secrets replaced, parsed state, the redacted session transcript, the run's log, its manifest and `failures.txt` |
| the estate database | `disconet.db` in the snapshots directory | every run of every device, configuration text included |
| exports | `<id>.export.tar.gz` beside the snapshot, or where `--output` says | one snapshot packed to send |
| support bundles | `<id>.support.tar.gz` beside the snapshot, or where `--output` says | a run's log, manifest and failure messages, and the login part of each failed device's session transcript; no answer to a show command and no testbed |
| the report of an internal error | `disconet-collector-error-<time>.log` in the working directory | a redacted traceback |
| export signing key, only if you use `export --sign` | `~/.config/disconet/export_ed25519.pem` (or the file `--key` names), mode 600 | the private key your exports are signed with |

Directories the Collector creates are mode 700 and files 600, whatever your
umask. Apart from the signing key in the last row, the Collector keeps
nothing in your home directory, and nothing in `/etc` or `/var`; it has no
cache or configuration file of its own.

## Upgrade

1. Verify and unpack the new bundle as above.
2. Read `CHANGELOG.md` in the new bundle: its "Upgrading" notes say whether
   the new version reads the snapshots and the database the old one wrote,
   and whether anything must be cleaned up by hand.
3. Install the new version beside the old one and switch to it (here, 0.5.0
   beside an installed 0.4.5):

       python3.12 -m venv /opt/collector/0.5.0
       /opt/collector/0.5.0/bin/python -m pip install --no-index --find-links wheels \
           --require-hashes -r requirements-py3.12.txt
       /opt/collector/0.5.0/bin/disconet-collector --version
       ln -sfn 0.5.0 /opt/collector/current

4. Check it on data you already have, before the next collection: export
   the newest snapshot again and verify the result.

       disconet-collector export --testbed testbed.yaml --output /tmp/check.export.tar.gz
       disconet-collector verify /tmp/check.export.tar.gz
       rm /tmp/check.export.tar.gz

Keep the previous version's directory until the new one has done a real
collection.

Do not upgrade by running `pip install` into the existing environment: a
failure half-way would leave neither version working, and there would be
nothing to go back to.

What carries over: everything in the table above. The testbed, pinned host
keys, snapshots, the database and the signing key are outside the
environment and are used by the new version as they are. Before the first
upgrade that the changelog marks as changing the database, copy `disconet.db`
(with the tool not running); the database is the one file an older version
may not be able to read after a newer one has written to it.

The allowlist is part of the version. An archive records the SHA-256 of the
allowlist its collection used, and `verify` compares it with the installed
one; whoever receives your exports should verify them with the version that
collected them, or expect `verify` to say that the two differ.

## Rollback

Point `current` back at the previous version (here, 0.4.5):

    ln -sfn 0.4.5 /opt/collector/current
    /opt/collector/current/bin/disconet-collector --version

That restores the software. Your data is left as it is. Snapshots are text
and JSON files and stay readable. If the changelog of the newer version said
it changed the database, put back the copy of `disconet.db` you made before
upgrading; runs collected with the newer version in between are still in
their snapshot directories. Nothing the newer version wrote is deleted or
rewritten by rolling back.

## Uninstall

Remove the software:

    rm -rf /opt/collector/0.5.0      # one version
    rm -rf /opt/collector            # all versions and the `current` link

and any link to `disconet-collector` you put on your `PATH`. Nothing else was installed: no
service, no system package, no file outside that directory.

The data stays. It describes your network in detail, configurations included,
so remove it when the work is finished or when the software goes:

    rm -rf ~/collector/snapshots                       # collections, the database, exports beside them
    rm -f  ~/collector/testbed.yaml* ~/collector/testbed.settings.yaml ~/collector/known_hosts
    rm -f  ~/collector/disconet-collector-error-*.log
    rm -rf ~/.config/disconet                          # the export signing key, if one was made

and any export or support bundle you wrote elsewhere with `--output`,
encrypted or not.

The unpacked bundle and the archive can be deleted at any time after
installing; keep the archive if you want to be able to reinstall this exact
version.
