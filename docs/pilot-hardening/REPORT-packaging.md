# Pilot hardening: offline bundle, security posture, lint gate and secret paths

Scope: this repository (package `netstate`, distribution `disconet-collector`,
Apache-2.0), brought to the packaging pattern the six tools share, with the
lint and type-check gate of the family and an audit of the paths by which a
credential could leave a run. The brief (BRIEF-packaging.md) is deleted; this
report replaces it. Written 2026-12-07 against 0.4.2 (released from `main`
the same day; nothing was tagged or released by this work).

## What was added

| | Files |
|---|---|
| Offline bundle tooling, copied unchanged from the reference (netlicense) | `tools/bundle_common.sh`, `lock_bundle.sh`, `build_offline_bundle.sh`, `test_offline_install.sh`, `sign_release.sh`, `bundle_wheelhouse.py`, `bundle_sbom.py`, `third_party_notices.py`, `bundle-tools.in`, `bundle-tools.txt` |
| What is particular to this repository | `tools/bundle.conf`, `tools/licence-overrides.toml` |
| Hash-pinned runtime locks (Linux x86_64, glibc 2.28) | `constraints/bundle-py3.11.txt` (128 pins), `constraints/bundle-py3.12.txt` (130), held to `constraints/py3.1x.txt` |
| Customer documents | `docs/INSTALL-OFFLINE.md`, `docs/SECURITY-POSTURE.md`, `CHANGELOG.md`; `SECURITY.md` and `NOTICE` extended |
| CI | job `offline-bundle` in `.github/workflows/tests.yml`; `ruff check .` and `mypy` before the suite in `offline-suite` |
| Tests | `tests/test_packaging.py`, `tests/test_security_posture.py`, `tests/test_secret_paths.py` |
| Fix | `netstate/collector.py`, `_load_testbed` (below) |

The release flow is as it was: `release.yml` still publishes the sdist and
wheel to PyPI by Trusted Publishing on a `v*` tag, and nothing in it was
touched (`test_the_release_to_pypi_is_as_it_was`). The bundle is a second
artefact, built by hand or by CI, signed by hand. `constraints/py3.1x.txt`
and `tools/lock_dependencies.sh` are unchanged and remain the dev and test
lock; the bundle locks are compiled under them, so the bundle ships exactly
the versions the suite runs on, plus setuptools and wheel, which pyATS
requires at run time and the tested lock leaves out by design.

## What was run, and the result

All on 2026-12-07, Ubuntu 24.04 (glibc 2.39), Python 3.11 and 3.12.

| Command | Result |
|---|---|
| `tools/build_offline_bundle.sh --out <scratch>` | exit 0. 160 wheels, archive 150 MB, directory 165 MB. Per Python: installed from the wheelhouse alone with the index off, `pip check` clean, four smoke commands, SBOM validated (CycloneDX 1.6; 127 components on 3.11, 129 on 3.12), `pip-audit`: "No known vulnerabilities found, 11 ignored" |
| `tools/test_offline_install.sh <the archive>` | exit 0, "offline install test passed for Python 3.11 3.12" |
| the install commands of INSTALL-OFFLINE.md, typed as written (3.12), proxies pointed at a dead port | `disconet-collector 0.4.2`, `No broken requirements found.`, environment 1.2 GB |
| `sha256sum --check --strict SHA256SUMS` in the bundle | every file OK |
| `tools/sign_release.sh --key <throwaway> --allow-other-key <copy>` in a scratch `GNUPGHOME` | signed; `gpg --verify` of the archive and of `SHA256SUMS` good, `.sha256` OK. Without `--allow-other-key` the script refuses a key that is not the one in SECURITY.md. The owner's key was never involved |
| `ruff check .`, `mypy` (ruff 0.17.6, mypy 2.4.1) on both Pythons | clean |
| `python -m unittest discover -s tests -t .` on both Pythons | see "Suite" at the end |

The sdist fallback of `bundle_wheelhouse.py`, which the pattern document
marks as not run in the reference, ran here: five packages have no wheel
(`backports-ssl`, `backports-ssl-match-hostname`, `f5-icontrol-rest`,
`pyftpdlib`, `tftpy`), each was built from its hash-checked sdist to a pure
wheel, and both Pythons installed them offline.

**Not run:** the AlmaLinux 8 step of the CI job (`docker run --network
none`): this machine has no Docker daemon. The workflow runs on pull
requests and on `main` only, and this work opens no pull request, so **the
`offline-bundle` job and the new lint steps have not yet run on GitHub**.
The job text is the reference's, which is green in netlicense. The first
pull request from this branch is their first run.

## Lint and type check

Family rules: ruff `line-length = 100`, `target-version = "py311"`, select
`F, E, W, I, B, UP`; mypy `python_version = "3.11"` on `netstate` with
`check_untyped_defs`, `warn_unused_ignores`, `warn_redundant_casts`, tests
at `check_untyped_defs = false`. Both run in CI before the suite on both
Pythons and a finding fails the job. This repository has no `dev` extra by
decision (development tools are never installable from the package), so
ruff, mypy and `types-PyYAML` are pinned in `constraints/dev.txt` beside
hypothesis and installed from there.

The source was brought to the rules by ruff's safe fixes and a few hand
changes, each behaviour-preserving (commit "Lint: imports sorted, ..."); the
suite passed before and after on both Pythons. What could not be cleared
without rewriting working code is **not gated**, named rule by rule, never
as a non-blocking check and never as a whole file or module:

| Not gated | Count today | Why it waits |
|---|---|---|
| ruff E501, line over 100 columns | 1,432 | the code was written to a longer line; re-wrapping 1,400 lines by hand is a rewrite, and ruff has no safe fix |
| ruff B023, closure reads its loop variable | 15 (3 in `netstate/collector.py`, 12 in the export tests) | binding the variable changes what the closure sees; each needs its own test |
| ruff E741, a variable named `l` | 10 (all in `tests/test_parser_fuzz.py`) | renames inside the property tests; mechanical, left for a change that touches that file |
| mypy, `netstate.collector`: `arg-type`, `assignment`, `attr-defined`, `call-overload`, `misc`, `no-redef`, `union-attr` | 18 | the code that logs in to devices; an `Optional` narrowed by a guard mypy cannot follow, or a name reused for two types |
| mypy, `netstate.export`: `arg-type`, `assignment`, `union-attr` | 16 | the same shapes |
| mypy, `netstate.platforms`: `union-attr` | 12 | `re.match(...)` results used after a guard elsewhere |
| mypy, `netstate.naming`: `assignment` | 1 | |

Every other rule and every other error code is enforced on those files too,
and the other fourteen modules are checked in full. The list can only
shrink: `tests/test_packaging.py`
(`test_what_is_not_yet_gated_is_named_rule_by_rule_and_never_a_whole_module`)
fails if a rule, a code or a module is added to it. Counts were taken with
the ignores removed (`ruff check . --select E501,E741,B023 --statistics`;
mypy with the four overrides deleted: 47 errors in 4 files).

## Secret paths

The Collector handles device logins and reads configurations that hold
SNMP communities and keys. Each path by which one could reach a terminal,
a log, an archive or a file others can read was walked, by reading and by
a planted-secret run.

**One leak found and fixed.** `collect` reported a testbed pyATS refused
to load in pyATS's own words, and pyATS quotes what it found wrong. Three
shapes of mistake printed a credential on the terminal: a password written
as a list, a string set beside the credential sets under `credentials:`,
and an `%ENC{...}` value pyATS could not decode. Reproduced through the
command line before the fix, with made-up values. Now the message has every
value the export's redaction would replace taken out, a file that is not
YAML is reported by problem and position only, and the original exception
is no longer chained (a traceback would have printed it). Nothing reached a
file by this path: the run stops before a snapshot exists.
`tests/test_secret_paths.py` holds it: twelve cases on the cleaning itself
and four in which the installed pyATS does the refusing; those four fail on
the code before the fix. CHANGELOG.md tells an operator what to do about a
password that was shown.

**Walked and found sound** (one whole `collect -v --session-log` and
`export` through the command line against unicon's mock device, umask 022,
a made-up login password in the testbed, enable password in the
environment, and two passwords, a community and an OSPF key in the
configuration the device shows; now `AWholeRunKeepsEverySecretToItself`):

- stdout and stderr of both commands: none of the six values;
- every file the run wrote (raw text, `connect.log`, `session.log`,
  `collect.log`, the manifest, the database): none;
- every member of the archive: none, the testbed in it redacted, no log
  among the members;
- modes: every directory 0700, every file 0600;
- home and temporary directories: empty afterwards.

Also read: the device password is typed into the session and never placed
on a command line (the short-key client is started with the user name, the
port and the `known_hosts` path only); `known_hosts` and the signing key
are created 0600; unicon's own `<device>-*.log` in the temporary directory
is swept at the start of a run.

**What looked like a leak and is not.** With a wrong password, unicon's
mock device answers "Valid commands:" and lists what it would accept at
that prompt, which is the right password. That is the mock listing its own
script, not something a device does; the wrong password that was typed is
not in any output.

**Disclosed, not changed** (in SECURITY-POSTURE.md, "Limits"): the
transcript is clear text in a 0600 file while a session runs; a testbed's
mode is the operator's; the libraries under the Collector start `git
version`, `uname`, `lsb_release` and `file` with the command's environment,
which holds the passwords when they are exported as the README shows; a
credential stored under a key whose name says nothing of a secret is not
recognised by the cleaning or by the export.

**Not covered:** a real device, a jump host, the real `ssh` and
`ssh-keyscan` (the mock is a local program), Telnet, `--crawl`, and secrets
in syntax the redaction patterns do not know (REPORT-parsers.md).

## Network claims and how each was checked

- Which files can open a connection or start a process: an AST scan of the
  package, exact (`TheCollectorReachesOutFromFourFiles`).
- A collection connects to nothing but its device: the recorded run
  (Python audit events: no connect, bind or name lookup), and `strace -f`
  of the same run by hand on 2026-12-07: no `connect`, `bind`, `sendto` or
  `listen` to a network address in any process; only lookups of
  `/var/run/nscd/socket`.
- `export` opens no socket and starts no process: the recorded run.
- The strace run is where the local lookups (`git`, `uname`, `lsb_release`,
  `file`, `ldconfig`, `gcc`/`ld` for `ctypes.util.find_library`) and the
  `pyats.conf` paths in the posture document come from.

## The hygiene gate and the new files

`tests/test_hygiene.py` reads every tracked file for public addresses and
for names of a client's shape, and two things in the new files read as
either. Both were settled in the gate's own terms, and nothing was taken out
of its scope:

- A four-part release (`backports-ssl-match-hostname` and `pyvmomi` have
  one) reads as an address. The gate already blanked the pins of the lock
  files in `constraints/`; a hash-pinned lock ends a pin with the backslash
  that continues it onto its hashes, so the same rule now takes that form
  too. A new test holds that only a pin is blanked and an address anywhere
  else in a lock file is still found.
- `PIP_NO_INDEX` and `PIP_NO_CACHE_DIR`, pip's own environment variables
  in `tools/bundle_common.sh`, have the shape of a site name. They are added
  by name to the gate's short list of names that are no hostname, beside
  `os.access`'s modes.

## Licences

Nine packages in the wheelhouse are copyleft or reciprocal; the list, with
who requires each, is in SECURITY-POSTURE.md under its own heading, and a
test holds the table to the lock. GPL-3.0: `yamllint`, required by
`pyats.topology`; it is installed and never loaded by a collection (held by
test). The scout's note that `text-unidecode` is not in this stack is out of
date: it is (through `cookiecutter`, which `pyats[full]` adds), and has an
override electing the Artistic licence, as in DiscoNet. `asyncssh` is
shipped under EPL-2.0. Dev-only tools (hypothesis is MPL-2.0) are in no
extra and not in the bundle lock (held by test). `NOTICE` said the product
uses its dependencies "without bundling them"; it now says that the PyPI
artefacts do not contain them and the offline bundle does.

## Vulnerability audit

pip-audit 2.10.1 on both locks: 11 rows, six advisories, three packages
(python-engineio 4.9.1, python-socketio 5.11.2, setuptools 79.0.1), all
accepted in `tools/bundle.conf` and justified one by one in
SECURITY-POSTURE.md. Checked here, not copied: pyATS 26.10's own metadata
forbids the fixed releases (`pyats.log`: `python-engineio<4.10.0`,
`python-socketio<5.11.3`; `pyats.easypy`: `setuptools<80.0.0`), and a whole
collection loads none of `socketio`, `engineio`, `aiohttp`, `setuptools`,
`pkg_resources`. Four tests hold the exception: unreachable, not imported
by the package, still forced by pyATS, and the build's list equal to the
document's.

## Decisions for the owner

1. **The bundle's version.** A bundle built from this branch calls itself
   0.4.2 and contains a fix the 0.4.2 on PyPI does not have. Release a
   0.4.3 (version in `netstate/__init__.py`, tag, the usual flow) before a
   bundle goes to a customer.
2. **asyncssh under EPL-2.0** and **text-unidecode under the Artistic
   licence**: `tools/licence-overrides.toml` records both elections; they
   are yours to confirm.
3. **Shipping GPL-3.0 yamllint** inside the wheelhouse, with its text and
   source location: the default the brief proposed. The alternative is that
   the customer mirrors PyPI.
4. **Signing.** `tools/sign_release.sh --key <your fingerprint> <bundle
   directory>` on your machine; the key in SECURITY.md is the one it
   expects.
5. **CI on branches.** `tests.yml` runs on pull requests and `main` only,
   so nothing here has run on GitHub yet.
6. **The 47 mypy findings** are worth a pass of their own with a device in
   the loop: most are guards mypy cannot follow, but that is where a real
   `None` would hide.
7. `pyats[full]` brings most of the 127 packages and all six accepted
   advisories. Depending on plain `pyats`, `genie` and `unicon` instead was
   not evaluated here.

## Suite

`python -m unittest discover -s tests -t .`, 2026-12-07, at the locked
versions with hypothesis installed: **1,114 tests, OK (2 skipped)** on Python
3.12 and on Python 3.11, a little over a minute each. Before this work the
suite had 1,055; the 59 added are the three new files and one test of the
hygiene gate. The two skips are the ones the suite had before. `ruff check .`
and `mypy` are clean on both.

## Generic bundle scripts brought to the common set, 2026-12-08

On 2026-12-08 the generic bundle scripts under `tools/` (`bundle_common.sh`, `lock_bundle.sh`, `build_offline_bundle.sh`, `test_offline_install.sh`, `sign_release.sh`, `bundle_wheelhouse.py`, `bundle_sbom.py`, `third_party_notices.py`, `bundle-tools.in` and `bundle-tools.txt`) were brought to the common set: each is byte for byte the same file in netlicense, MoP_Generator, OutputDiff, DiscoNet, the collector and netassess. Here that changed `build_offline_bundle.sh` alone: the `own wheel:` lines of `BUILD-INFO.txt`, which print nothing here because `BUNDLE_LOCAL_WHEELS` is empty. The same day `tools/licence-overrides.toml` gained the entry for lxml, whose Linux wheel statically links GNU libiconv (LGPL-2.1-or-later), with the licence text in `tools/licence-texts/LGPL-2.1.txt`.
