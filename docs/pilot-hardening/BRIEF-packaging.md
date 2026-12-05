# Pilot hardening brief: ISP-readiness packaging across all six tools

Scout findings from a read-only pass on 2026-12-05. Paths like /home/user/<repo> refer to the scout's container; read them as repo-relative. Verify before relying on any claim.

## Architecture

All six are pure-Python setuptools projects (py3-none-any wheels), one package each, no compiled code of their own.

- collector (/home/user/collector, public, Apache-2.0, remote woohoo-solutions/collector, on PyPI as disconet-collector 0.4.1): package `netstate/`; entry points `disconet-collector = netstate.cli:main`, `disconet-ssh = netstate.legacyssh:main` (pyproject.toml:54-56). Key modules: netstate/collector.py (SSH sessions, redaction at source), netstate/private.py (0600/0700 writes, umask 077), netstate/hostkeys.py, netstate/export.py, netstate/signing.py, netstate/commands.yaml (allowlist, package-data). tools/: lock_dependencies.sh, check_wheel.py, scrub_scan.py, check_dco.sh. THE REFERENCE for packaging.
- DiscoNet (/home/user/DiscoNet, proprietary, v1.5.0): package `disconet/` (425 .py incl. disconet/tests shipped inside the package); entry `disconet = disconet.cli:main`. Depends on disconet-collector from PyPI. Outbound code: disconet/providers.py (anthropic / local endpoint / template), disconet/lifecycle.py (Anthropic web_search). Posture doc already exists: docs/SECURITY-AND-DATA.md. Delivered as a service per that doc (only the Collector runs at the customer).
- MoP_Generator (/home/user/MoP_Generator, proprietary, v0.2.6): package `mopgen/`; entry `mopgen = mopgen.cli:main`; data in mopgen/data/ (yaml, house.docx). Outbound: mopgen/prose/{client,provider,engine}.py (anthropic or template). Needs external `soffice` for PDF (mopgen/render/pdf.py). Private writes: mopgen/common/fsio.py.
- OutputDiff (/home/user/OutputDiff, distribution name `mig-copilot` v0.1.0): package `mig_copilot/`; entry `mig-copilot = mig_copilot.cli:main`; snapshot.py (pyATS collection), llm.py (Anthropic), tests in mig_copilot/tests. No .github, no LICENSE, no constraints.
- netassess (/home/user/netassess, proprietary, v0.1.0): package `netassess/`; entry `netassess = netassess.cli:main`; imports DiscoNet and netlicense at runtime but does not declare them (pyproject.toml:11-15). netassess/licensing.py + netassess/keys/ (trust anchors), netassess/render/pdf.py (headless Chromium). No .github.
- netlicense (/home/user/netlicense, proprietary, v0.1.0): package `netlicense/`; entry `netlicense = netlicense.cli:main`; only dependency cryptography. No .github.

Dependency stacks (resolved on py3.12): collector 129 packages; DiscoNet[docx] 150; netassess+DiscoNet+netlicense 143 third-party; OutputDiff 143; MoP 20; netlicense 3 (cryptography, cffi, pycparser).

## Baseline

Nothing in /home/user was modified (all six `git status` clean at the end). Work was done on copies under /tmp/claude-0/s/393110809336/scratchpad/isp (src/, dist/, venvs v-*, wheelhouse wh-col). Python 3.12.3, uv venvs.

BUILD (`python -m build --installer uv -o dist/<repo> src/<repo>`, then `twine check --strict`): all six build sdist + wheel.
- collector 0.4.1: twine PASSED. 28 files in wheel, LICENSE+NOTICE included, no tests.
- MoP_Generator mopgen 0.2.6: twine PASSED. No licence file in the wheel (the repo has none).
- netlicense 0.1.0: twine PASSED. No License field in metadata.
- DiscoNet 1.5.0: twine --strict FAILED (no long_description / readme). Wheel is 2.1 MB and ships 130 files under disconet/tests.
- OutputDiff mig_copilot 0.1.0: twine --strict FAILED (no readme); no licence metadata or file; ships mig_copilot/tests.
- netassess 0.1.0: twine --strict FAILED (no readme); setuptools warns `project.license` as a table is deprecated, with a 2027-02-18 removal date. The wheel contains no *.pub trust anchor.

TESTS (py3.12, `python -m unittest discover`), full suites, all green:
- collector: `uv pip install -c constraints/py3.12.txt -e .`; `-s tests -t .` -> 963 tests, 48 s, OK (2 skipped). (The first run on a copy without .git gave 7 errors in tests.test_hygiene from `git ls-files`; re-run with .git present: 23 tests OK.)
- DiscoNet: `-c constraints/py3.12.txt -e '.[docx]'`, `DISCONET_COLLECTOR_TESTS=<collector checkout>`, `-s disconet/tests -t .` -> 4895 tests, 1335 s, OK (10 skipped).
- MoP_Generator: `-c constraints/py3.12.txt -e .`; `-s tests -t .` -> 1424 tests, 256 s, OK (31 skipped, need DiscoNet).
- netassess: DiscoNet + netlicense + `netassess[docx]` under DiscoNet's constraints; `-s tests -t .` -> 1451 tests, 96 s, OK (2 skipped).
- netlicense: `-e .`; `-s tests -t .` -> 234 tests, 3.6 s, OK.
- OutputDiff: `-e .` (unpinned); `-s mig_copilot/tests -t .` -> 206 tests, 8.7 s, OK.
No lint/type tooling is configured in any repo. Python 3.11 and 3.13 were not run.

PIP-AUDIT (`pip-audit -r <freeze> --no-deps --disable-pip`):
- MoP (20 packages) and netlicense (3): no known vulnerabilities.
- collector, DiscoNet, netassess stack, OutputDiff: the same 3 packages each (pip-audit counts 11 rows, 6 distinct advisories): python-engineio 4.9.1 (PYSEC-2026-3032, -3033; fix 4.13.2), python-socketio 5.11.2 (PYSEC-2026-1854, -3042; fix 5.16.2), setuptools 79.0.1 (PYSEC-2026-3447, GHSA-xmj3-9gf7-h52w; fix 84.1.0). engineio/socketio are required by pyats-log; setuptools is a runtime requirement of genie-libs-clean, genie-libs-health, genie-trafficgen, ixnetwork-restpy and pyats-easypy. Whether the pyATS pins allow the fixed versions was not checked.

OFFLINE INSTALL PROOF (collector only): `python3.12 -m pip wheel -r <129 pins> --no-deps -w wh-col` -> 129 wheels, 114 MB; adding the collector wheel, `uv pip install --offline --no-index --find-links wh-col disconet-collector` succeeded and `disconet-collector --version` printed 0.4.1. `pip download --only-binary=:all:` failed on backports-ssl==0.0.9 (sdist only on PyPI), so the wheelhouse must be made with `pip wheel`.

LICENCES (pip-licenses on the DiscoNet[docx] venv): mostly Apache-2.0/MIT/BSD/PSF. Flags:
- yamllint 1.38.0, GPL-3.0-or-later, required by pyats-topology (unavoidable with pyATS).
- text-unidecode 1.3, Artistic OR GPL (via python-slugify; not installed in the collector stack).
- asyncssh 2.24.1, EPL-2.0 OR GPL-2.0-or-later (direct dependency; elect EPL-2.0).
- LGPL: paramiko 5.1.0 (LGPL-2.1), chardet 4.0.0, CairoSVG 2.9.1 (LGPL-3.0-or-later, DiscoNet's docx extra, direct).
- MPL-2.0: certifi, tqdm, pathspec, bidict.
- Metadata UNKNOWN: cookiecutter, pyftpdlib, setuptools (need a manual entry in the notices).
- MoP stack: MIT/BSD/Apache/PSF only. netlicense stack: Apache-2.0 OR BSD-3 (cryptography), MIT-0 (cffi), BSD-3 (pycparser); netlicense itself reports UNKNOWN.

## Standards and conventions

Reference = collector:
- collector/SECURITY.md: private reporting by email, GPG fingerprint, 5-working-day acknowledgement, 90-day disclosure, explicit in-scope list tied to the README's read-only rules, "only the latest release gets fixes".
- collector/.github/workflows/release.yml: on tag v*; tools/check_wheel.py --tag (tag must equal netstate.__version__); build; twine check --strict; check_wheel.py on the wheel (allowlist present, no tests/tools); offline suite on 3.11 and 3.12 at locked versions; PyPI Trusted Publishing through a `pypi` environment. It produces no SBOM, no checksums file, no signature, no GitHub release assets and no wheelhouse. Actions are pinned by tag, not by SHA (release.yml:28,30,45).
- collector/.github/workflows/tests.yml: matrix 3.11/3.12 on ubuntu-24.04, install with `-c constraints/py<ver>.txt -e .`, unittest discover, plus a build job (build, twine --strict, check_wheel). dco.yml also exists.
- Pinning convention: bounded ranges in pyproject with a comment per dependency; exact pins per Python in constraints/py3.11.txt and py3.12.txt generated by tools/lock_dependencies.sh (pip freeze of a clean install, excluding pip/setuptools/wheel). No hashes anywhere (0 `--hash` lines in any constraints file).
- Files: LICENSE, NOTICE, CONTRIBUTING.md, SECURITY.md; version single-sourced from netstate/__init__.py (pyproject.toml:59).
- Tests: stdlib unittest only, offline, names read as sentences; tests/test_hygiene.py scans tracked files for real addresses/hostnames.

Other repos against that standard:
- DiscoNet: constraints/ + tools/lock_dependencies.sh + tests.yml (3.11/3.12; checkout@v4 and setup-python@v5, older than the collector's v5/v6). No release workflow, no SECURITY.md (docs/SECURITY-AND-DATA.md is a customer-facing data-handling paper and the model for a posture doc), no NOTICE. Version duplicated in pyproject.toml:7 and disconet/__init__.py:3. Docs: README, OPERATING.md, TESTING.md, docs/RUN-GUIDE.md.
- MoP_Generator: constraints/ + lock script + tests.yml (installs LibreOffice for the PDF tests); dynamic version; README, OPERATING.md, TESTING.md. No LICENSE file, SECURITY.md or release workflow.
- netassess: no .github, no constraints, unbounded deps (pyproject.toml:16-19,24), static version duplicated (pyproject.toml:7, netassess/__init__.py:20), README + docs/ARCHITECTURE.md; install doc is `pip install -e` from checkouts (README.md:45-47).
- netlicense: no .github, no constraints, `cryptography>=41` with no upper bound (pyproject.toml:11), dynamic version, README only.
- OutputDiff: no .github, no constraints, five bare dependency names (pyproject.toml:10-16), no LICENSE, README/RUNBOOK.md/HANDOFF.md.
- No CHANGELOG, SBOM, checksums, signing, wheelhouse, or install/upgrade doc for an offline host in any repo.
- All six declare requires-python >=3.11 with no upper bound; CI and classifiers cover 3.11 and 3.12 only.

## Risks found

Offline install
1. No offline install path exists. The collector quick start is `pip install disconet-collector` from PyPI (collector/README.md:114-115); netassess is `pip install -e /path/to/...` from three checkouts (netassess/README.md:45-47).
2. Wheelhouse is platform-bound. The pyATS stack has 37 non-pure distributions; pyats/genie/unicon wheels are cp312 manylinux2014 x86_64, one set per Python minor. On this host (glibc 2.39) pip picked manylinux_2_34 wheels for cryptography, bcrypt and pynacl, which will not install on glibc < 2.34 (RHEL 8 is 2.28). A wheelhouse must be built per Python and for the oldest target glibc. Windows only via WSL2 (collector/README.md:109-110).
3. backports-ssl 0.0.9 is sdist-only, so `pip download --only-binary` fails; the bundle needs `pip wheel` on a connected build host.
4. No hash pinning: 0 `--hash` lines in any constraints file; collector/tools/lock_dependencies.sh:38-40 writes a plain `pip freeze`. The script also strips setuptools from the pins (same lines), yet setuptools 79.0.1 is a runtime requirement of five pyATS packages and carries two advisories.
5. Unpinned stacks: OutputDiff/pyproject.toml:10-16, netassess/pyproject.toml:16-19, netlicense/pyproject.toml:11. Installed alone, netlicense resolves cryptography 51.0.1; DiscoNet requires <51 (DiscoNet/pyproject.toml:52). The netassess+DiscoNet+netlicense stack needs one shared constraints file.
6. netassess does not declare DiscoNet or netlicense (pyproject.toml:11-15, deliberate against dependency confusion), so a bundle installer must sequence them; nothing does that today.
7. External binaries not installable by pip: `soffice` for MoP PDFs (MoP_Generator/.github/workflows/tests.yml:36-40, mopgen/render/pdf.py:61), a Chromium-family browser for netassess PDFs (netassess/netassess/render/pdf.py:29-31), system OpenSSH for the collector (netstate/hostkeys.py:39).

Procurement review
8. Known vulnerabilities ship in the locked set: python-engineio==4.9.1 and python-socketio==5.11.2 (collector/constraints/py3.12.txt:95,97; DiscoNet/constraints/py3.12.txt:112,114), plus setuptools 79.0.1. No audit job in any CI and no written exception.
9. Redistributing a wheelhouse distributes GPL-3.0 yamllint (required by pyats-topology), LGPL paramiko/chardet/CairoSVG and MPL packages. collector/NOTICE names only six direct deps "without bundling them", which stops being true for a bundle. No third-party notices file anywhere.
10. Licence metadata inconsistent: MoP_Generator declares LicenseRef-Proprietary (pyproject.toml:11) but has no LICENSE file; OutputDiff has neither field nor file; netlicense has a LICENSE but no license field (reports UNKNOWN); netassess uses the deprecated table form (pyproject.toml:10). Copyright holder is "WooHoo OÜ" in DiscoNet/LICENSE:1 but "Sinisa Padezanin" in netassess/LICENSE:1 and netlicense/LICENSE:1.
11. SECURITY.md exists only in collector. No SBOM, checksums or signature for any artefact; collector release.yml publishes to PyPI only.
12. `twine check --strict` fails for DiscoNet, netassess and OutputDiff (no readme in metadata). DiscoNet's wheel ships its test suite (DiscoNet/pyproject.toml, `include = ["disconet*"]` under [tool.setuptools.packages.find]); OutputDiff's wheel ships mig_copilot/tests.
13. Version drift possible: static version in pyproject and in __init__ for DiscoNet (pyproject.toml:7, disconet/__init__.py:3), netassess (pyproject.toml:7, __init__.py:20), OutputDiff (pyproject.toml:7, __init__.py:7). No CHANGELOG or upgrade notes in any repo.
14. netassess ships with no trust anchor: netassess/netassess/keys/ holds only README.md (keys/README.md:8 "empty in the repository on purpose"); the wheel I built has no *.pub, so a release built straight from the repo cannot accept any licence. No build check enforces the manual copy step.

Secrets, files, outbound
15. OutputDiff writes device output with default umask and no redaction: mig_copilot/snapshot.py:303-304, 382-383, 570. No equivalent of netstate/private.py. Its commands are operational show commands (no running-config in mig_copilot/commands.yaml), so exposure is topology and addresses rather than credentials. On a failed connect it points the user at unicon's full SSH dialog log (snapshot.py:424-426, cli.py:310), which it neither redacts nor places in a private directory. I did not verify whether unicon masks passwords there.
16. netassess writes evidence (matched config lines, questionnaire, result.json) with default permissions: netassess/service.py:210, 276-278; result.py:103; cli.py:285; adapter/evidence_store.py:103, 236. No chmod/umask call exists in the package.
17. OutputDiff has no offline mode for triage/report/naive: llm.py:73, 222, 271 call Anthropic only; no template or local provider as in DiscoNet (providers.py:49-54) and MoP (mopgen/prose/engine.py:175-176). In an air-gapped site only `snapshot` and `diff` work.
18. DiscoNet defaults to the cloud model (disconet/providers.py:54) and lifecycle lookups use Anthropic web search (disconet/lifecycle.py:63, 974); acceptable under the service model in docs/SECURITY-AND-DATA.md:12-15 but must be stated per tool in a posture doc.
19. Good and worth citing in the posture doc: collector umask 077 and 0600/0700 writes (netstate/private.py:25-34, 100-102; cli.py:447-449), transcript redaction (collector.py:4691, 4743), "sends nothing except to your devices" (README.md:41); DiscoNet .env 0600 (disconet/wizard.py:227-229) and local endpoint restricted to loopback/private addresses (providers.py:206-233); MoP 0600/0700 atomic writes with O_NOFOLLOW (mopgen/common/fsio.py:20-21, 59-62), base URL pinned and telemetry spans off (mopgen/prose/client.py:4-6); netlicense key 0600 and home 0700 (netlicense/_util.py:196-202, installation.py:75), no network imports at all; netassess has no network imports and no external URLs in templates. No tracked secrets found in any repo (only test assertions match a private-key pattern).
20. Not verified: whether pyATS/unicon themselves emit any telemetry or write runinfo outside the working directory (OutputDiff/.gitignore lists `runinfo/` and `telemetry/`); Python 3.13 compatibility of pyATS 26.10 despite the open-ended requires-python.

## Proposed work items

Uniform deliverable set per tool release (one directory `<tool>-<version>-offline/` per Python minor and platform):
- `wheels/` : the tool's wheel plus every dependency wheel (pip wheel, manylinux2014/2_28-compatible, x86_64).
- `requirements.txt` with exact pins and `--hash=sha256:` for every file; install is `pip install --no-index --find-links wheels --require-hashes -r requirements.txt`.
- `sbom.cdx.json` (CycloneDX from the resolved environment), `THIRD-PARTY-NOTICES.txt` (name, version, licence, licence text), `SHA256SUMS` + detached signature `SHA256SUMS.asc`.
- `INSTALL.md` (prerequisites incl. Python/glibc/soffice/Chromium/OpenSSH, verify, install, smoke test, uninstall), `UPGRADE.md` (side-by-side venv, what state carries over, rollback), `SECURITY-POSTURE.md` (what the tool connects to, what it writes and with which modes, credentials handling, outbound calls and how to disable them, audit result and accepted exceptions), `SECURITY.md`, `CHANGELOG.md`.

P0 (needed for the pilot)
1. Shared build script, first in collector then copied: `tools/build_offline_bundle.sh <python-version>` producing the directory above and a tarball. Build wheels for the oldest supported glibc (e.g. inside a manylinux_2_28 container or with `--platform`), not the host's. Done: on a clean venv with networking disabled, the INSTALL.md commands install and `<tool> --version` runs; a test or CI job proves it for 3.11 and 3.12.
2. Hash-pinned lock: extend each tools/lock_dependencies.sh to emit hashes (and to keep setuptools in the pins, since pyATS needs it at run time). Add constraints/ + lock script to netassess (one file covering DiscoNet + netlicense + netassess), netlicense and OutputDiff; give those three bounded ranges in pyproject. Done: `pip install --require-hashes` succeeds from each lock; netlicense's cryptography range agrees with DiscoNet's (<51 today).
3. Vulnerability handling: add a pip-audit job to every tests.yml against the lock. Try raising python-engineio to >=4.13.2, python-socketio to >=5.16.2 and setuptools to the fixed line inside pyATS 26.10's own bounds; where pyATS forbids it, record an exception in SECURITY-POSTURE.md with reachability reasoning (pyats-log's web viewer is never started by these tools; confirm by grep before writing that). Done: audit job green or failing only on listed, justified IDs.
4. Licence hygiene: add LICENSE to MoP_Generator and OutputDiff; SPDX `license = "LicenseRef-Proprietary"` + `license-files` in netassess, netlicense, OutputDiff; one copyright holder everywhere (owner decision); `readme` in DiscoNet, netassess, OutputDiff. Generate THIRD-PARTY-NOTICES from the lock with manual entries for cookiecutter, pyftpdlib, setuptools; state the EPL-2.0 election for asyncssh; include GPL-3.0 text and source location for yamllint; update collector/NOTICE wording for the bundled case. Done: `twine check --strict` passes for all six; notices cover 100 % of locked packages with no UNKNOWN.
5. netassess trust anchor gate: a check_wheel.py for netassess that fails unless the wheel contains at least one netassess/keys/*.pub, and a documented release step that injects it. Done: release build fails without a key; wheel built with a test key accepts a licence signed by it.
6. File permissions: give netassess and OutputDiff owner-only output (umask 077 at CLI entry plus 0700 dirs / 0600 files, modelled on collector/netstate/private.py or mopgen/common/fsio.py). For OutputDiff also put the unicon connection log inside the private window directory. Done: tests assert modes of every written artefact under umask 022.
7. SECURITY.md in the five repos without one (copy the collector's structure, per-tool in-scope list), and SECURITY-POSTURE.md per tool using DiscoNet/docs/SECURITY-AND-DATA.md as the tone model. Each posture doc must state outbound behaviour exactly: collector none; netlicense none; netassess none; MoP Anthropic or `--provider template`; DiscoNet Anthropic/local/template plus web search; OutputDiff Anthropic for triage/report/naive.

P1
8. Release workflow for DiscoNet, MoP_Generator, netassess, netlicense, OutputDiff modelled on collector/.github/workflows/release.yml but ending in GitHub release assets (bundle, SBOM, SHA256SUMS) instead of PyPI; add tests.yml to netassess, netlicense, OutputDiff. Extend the collector's release.yml to attach bundle + SBOM + checksums as well. Pin actions by commit SHA. Done: tagging a version yields the full deliverable set; tag/version check as in collector/tools/check_wheel.py.
9. Wheel content checks per repo (check_wheel.py): no tests in the wheel (DiscoNet's disconet/tests, OutputDiff's mig_copilot/tests), required data files present (templates, frameworks, commands.yaml, house.docx). Excluding disconet/tests from the wheel touches the DISCONET test layout; if moving it is too invasive, exclude via packages.find and keep the sdist complete.
10. Single-source the version in DiscoNet, netassess, OutputDiff (`dynamic = ["version"]` from __init__ as the others do). Add CHANGELOG.md to all six, seeded from git history.
11. INSTALL.md / UPGRADE.md per tool. Upgrade notes must cover state that survives: netlicense home (ledger, install.key, licences), netassess assessments/, DiscoNet estates and known_hosts, MoP workspaces.
12. Declare the tested Python range honestly: either cap requires-python at <3.13 or add 3.13 to the lock and CI matrix after checking pyATS wheels exist.

P2
13. OutputDiff air-gap behaviour: at minimum a clear refusal sentence and documentation that triage/report/naive need the Anthropic API; a template/no-model report path if the owner wants the tool usable on site.
14. Verify and document that pyATS/unicon write nothing outside the working directory and send nothing (runinfo, telemetry), with a test that runs a mocked connect under a network-denied sandbox.
15. Evaluate dropping `pyats[full]` for plain pyats+genie+unicon to shrink the bundle and SBOM; only if both suites and the quiet-connect pin test still pass. The flagged engineio/socketio/yamllint come from core pyATS, so this reduces size, not those findings.

Order: 2 -> 1 -> 3/4 in collector first (smallest pyATS stack, proven here: 129 wheels, 114 MB, offline install works), then netlicense and MoP (tiny stacks), then DiscoNet, then netassess (depends on DiscoNet + netlicense locks), OutputDiff last.

## Open owner questions

1. Which tools are installed on the ISP's own hosts? docs/SECURITY-AND-DATA.md says DiscoNet is a service and only the Collector runs at the customer. If netassess, MoP, OutputDiff or DiscoNet itself also go on site, each needs the full offline bundle; otherwise a lighter vendor-side lock + SBOM is enough for them. Default if unanswered: full bundle for all six, collector first.
2. Target platform for the pilot ISP: OS/glibc (RHEL 8 = 2.28, RHEL 9 = 2.34, Ubuntu), Python minor (3.11 or 3.12), x86_64 only? Default: Linux x86_64, glibc >= 2.28, both 3.11 and 3.12.
3. Signing: the bundle checksums need a signature only the owner can make. Use the GPG key whose fingerprint is in collector/SECURITY.md, or a separate release key? Default: the work produces SHA256SUMS and a `sign_release.sh` that the owner runs with that key.
4. Copyright holder: WooHoo OÜ (DiscoNet, collector, MoP authors field) or Sinisa Padezanin (netassess/LICENSE, netlicense/LICENSE)? MoP_Generator and OutputDiff have no LICENSE at all. Default: WooHoo OÜ everywhere, DiscoNet's LICENSE text.
5. Redistributing GPL-3.0 yamllint (and LGPL/MPL packages) inside a wheelhouse you hand to customers: accept with notices and source pointers, or have the customer mirror PyPI themselves? Default: ship with THIRD-PARTY-NOTICES.
6. OutputDiff's product name: the distribution and CLI are `mig-copilot`; should the pilot artefacts carry that name or be renamed? Default: keep `mig-copilot`, no rename before the pilot.

