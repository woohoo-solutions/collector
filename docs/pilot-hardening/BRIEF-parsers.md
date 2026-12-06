# Pilot hardening brief: Mutation-test and fuzz the parsers in DiscoNet, collector and netassess

Scout findings from a read-only pass on 2026-12-05. Paths like /home/user/<repo> refer to the scout's container; read them as repo-relative. Verify before relying on any claim.

## Architecture

Scratch (all work, nothing in repos touched; git status clean in all three): /tmp/claude-0/s/393110809336/scratchpad/mutfuzz (venv/, repo copies DiscoNet/ collector/ netassess/ netlicense/, mutmut work dirs na_mut/ col_mut/ dn_mut/, fuzz/ harnesses).

"Parser" means three different things here; there is no parsers/ package anywhere.

DiscoNet (/home/user/DiscoNet, v1.5.0, 63 modules, 84.9k LOC, flat package disconet/):
- Config readers (text of running-config -> model): acl 917, bgpconfig 1331, cryptoconfig 1540, fhrp 925, ifconfig 1108, igpconfig 1616, keychain 488, l2vpnconfig 997, mcastconfig 1246, opsconfig 1196, policy 1265, qosconfig 653, routepolicy 595, switchconfig 630, teconfig 516, vrfconfig 629, plus management.py 2871 (276 regex calls, the densest). All 43 are registered in one list: disconet/statements.py:301 `_readers()`; `run_readers` at :436 runs them all over one config.
- Show-output readers, two paths per command: Genie-parsed JSON (`*_from_parse`) with a regex text fallback (`*_from_text`): switching.py 3765 (10 text readers, :667-:1399, :3281), protocols.py 3702 (:1119, :2989), services.py 3428 (:447, :522, :3202), topology.py 4396 (:904, :948, :968), igmp.py 276 (:104, :202), management.py:2709, routing.py 1281, lsdb.py 1189, rates.py 692, inventory.py 1023.
- Roughly 25 parser modules, ~36k LOC, ~20k statements. OS: iosxe, ios, iosxr, nxos, junos, asa.

collector (/home/user/collector, disconet-collector 0.4.1, package netstate/, 16.8k LOC, public Apache-2.0):
- netstate/collector.py 6765: `redact()` :1426 (secret stripping, 166 regex uses), `redact_transcript` :4638, `detect_os` :3021, `vrf_names_from_config` :2296, `neighbour_tables` :2077, banner readers :1392/:6479.
- netstate/platforms.py 1725 (per-OS show-version/address/MTU readers :51-:358, :1476-:1541), naming.py 1066 (interface names), inheritance.py 675 (Junos groups / IOS-XR patterns: `resolve_iosxr` :241, `resolve_junos` :610), readers.py 297 (`junos_paths` :92, `_junos_lldp_links_from_text` :205), testbed.py 302 (testbed text reader :68), crawl.py 428, export.py 2281 / store.py 1565 (manifest/tar).
- netstate/commands.yaml: 330 allowlisted commands (iosxe 76, ios 76, iosxr 68, nxos 53, junos 43, asa 14).

netassess (/home/user/netassess, 0.1.0, ~9.8k LOC core + vendors):
- netassess/vendors/: cisco_iosxe 1474, cisco_iosxr 1437, cisco_nxos 1412, cisco_asa 1075, juniper_junos 1533. Each is a set of probes over DiscoNet's redacted config paths, registered in `VENDOR.probes`.
- Shared: netassess/probes.py 571 (`split_banners` :315, `stanzas` :410, `remote_url` :509), aaa.py 147, lines.py 242 (evidence line selectors + scrub), adapter/junos_groups.py 212, adapter/reader.py 1081.
- It has no parser of its own for raw text: it calls netstate `redact`, `junos_paths` and disconet `services._config_paths` (tests/fixtures.py:219-258).

## Baseline

Environment: Python 3.12 venv via uv; box has 4 cores, shared with other scouts (load 2-4 throughout), so every time below is pessimistic.

Install (worked, ~7 s from cache):
- uv pip install -c /home/user/DiscoNet/constraints/py3.12.txt -e /home/user/collector
- uv pip install -c /home/user/DiscoNet/constraints/py3.12.txt -e '/home/user/DiscoNet[docx]'
- uv pip install hypothesis mutmut cosmic-ray pytest pytest-xdist coverage pytest-timeout atheris -> hypothesis 6.170.29, mutmut 3.10.0, cosmic-ray 8.9.0, atheris 3.1.0, pytest 9.2.0.
- netassess/netlicense used via PYTHONPATH.
- Side effect: the two editable installs left gitignored disconet_collector.egg-info/ and disconet.egg-info/ in /home/user/collector and /home/user/DiscoNet (shown only by git status --ignored). I did not remove them.

Full suites (run on copies):
- DiscoNet: `DISCONET_COLLECTOR_TESTS=<collector> python -m unittest discover -s disconet/tests -t .` -> Ran 4895 tests in 1361 s, OK (skipped=7). TESTING.md says about 2 minutes; contention accounts for part of the gap, not measured on an idle box.
- collector: `python -m unittest discover -s tests -t .` -> Ran 963 tests in 47.5 s, OK (skipped=2).
- netassess: `python -m pytest -q` -> 1449 passed, 2 skipped, 1 error, 1901 subtests in 91 s. The error is a pytest artefact: helper `testbed()` at tests/test_oracle.py:66 is collected as a test. The documented runner is unittest (README.md:239). Any pytest-based tool needs `--deselect tests/test_oracle.py::testbed`.

Parser-subset runtimes (decides mutation feasibility):
- DiscoNet, 53 parser test files under pytest: 1992 tests in 242 s. Without the fixture-wide tests (`-k "not Counter and not Baseline and not Fixtures and not Recovery"`): 1791 tests in 152 s. The slow ones are 5-14 s each and run every reader over all 16 fixtures (e.g. test_widening_fixtures.py:66 14.4 s, test_statements.py Baseline 12.7 s).
- collector: test_collector_redaction 71 tests 0.03 s, test_redaction_battery 91 tests 0.24 s, test_platforms 24 tests 0.39 s, test_crawl 0.07 s, test_store 0.9 s, test_collector_export 2.7 s.
- netassess: the five test_vendor_* files 1.05-2.55 s each (151-191 tests), test_probes 0.76 s, test_aaa 0.36 s, test_matched_lines 3.6 s, test_adapter_reader 6.3 s, test_oracle 11.9 s.

Coverage:
- collector own suite, branch coverage 81% total: naming.py 30%, legacyssh 34%, ledger 45%, testbed.py 48%, platforms.py 50%, inheritance.py 58%, readers.py 76%, collector.py 91%, export.py 95%.
- DiscoNet parser subset, line coverage: most readers 88-98% (acl 88, qosconfig 89, routing 90, bgpconfig 92, management 94, switching 95, protocols 96, services 97, routepolicy 98).

Mutation trials (mutmut 3.10, `--max-children 2`, all ran clean):
- netassess probes.py + aaa.py vs test_probes + test_aaa: 426 mutants in 72 s; 318 killed, 103 survived, 5 timeout. Many survivors are in `_row`/`_rows`/`split_banners`, which the vendor tests I left out exercise.
- collector inheritance.py + readers.py vs three collector test files: 1335 mutants in 33 s; 1116 "no tests", 83 killed, 136 survived.
- DiscoNet routepolicy.py vs test_leaking + test_policy + test_services + test_vrfconfig (fixture-wide tests excluded): 1120 mutants in 273 s; 857 killed (76.5%), 263 survived. This is the one trial with a correct test selection.
- DiscoNet igmp.py + routepolicy.py with a wrong selection: 1505 mutants in 385 s; numbers not meaningful beyond throughput.
- Practical rate: 4-11 mutants/s, i.e. about 14k-40k mutants/hour with 2 workers; plan on ~15k/hour for DiscoNet, ~25k/hour for collector and netassess. About 2.3-2.8 mutants per statement.
- cosmic-ray installs (`cosmic-ray --version` -> 8.9.0) but was not exercised.

Fuzz trials (harnesses in scratchpad fuzz/):
- hypothesis runs: 32 text-in parsers x 400 examples (lines from real fixtures plus junk), 15 s: 0 exceptions (fuzz/probe.py).
- Mutated real configs through all 43 DiscoNet config readers: 1111 configs in 150 s, 0 crash sites, slowest single call 0.46 s (`management.management_plane`) (fuzz/cfgfuzz.py).
- Mutated configs through all netassess vendor probes: 4422 configs in 120 s, 0 crash sites (fuzz/nafuzz.py).
- Shape-mutated Genie JSON from the demo snapshot into 34 `*_from_parse`-style functions: 186,792 inputs in 60 s, 18 distinct crash sites in 8 functions (fuzz/shapefuzz.py); see risks.

## Standards and conventions

Test runner and layout:
- All three repos are unittest.TestCase style and documented as `python -m unittest discover` (DiscoNet TESTING.md stage 2; collector .github/workflows/tests.yml:46; netassess README.md:239). pytest runs them but is not a dependency or CI tool anywhere.
- DiscoNet tests live inside the package: disconet/tests/ (130 files, 4895 tests). Engine tests are duplicated there (test_collector_*.py, test_inheritance.py, test_platforms.py) from before the extraction.
- collector: tests/ (27 files, 963 tests). netassess: tests/ (27 files, 1452 test functions).
- Show-output fixtures are almost all inline string literals inside the test files.

Fixtures and goldens:
- DiscoNet tests/fixtures/widening/: 16 running-configs (13 plain + 3 Junos groups variants; iosxr 5, junos 6, iosxe 3, nxos 2), 84,822 lines, sanitised from three production networks (README there). Raw logs are deliberately not committed (`_raw/` gitignored). Goldens are `<device>.expected_gaps.json` and baseline_statements.json, regenerated by tools/config_gaps.py and tools/statement_baseline.py.
- DiscoNet demo/snapshots/20261026T091405Z: synthetic (manifest `synthetic: true`), 11 devices (iosxr 4, junos 3, iosxe 3, ios 1), ~41 raw files per device, 347 state JSONs. No NX-OS or ASA in it. Generators in tools/synth/.
- No real-device show-output captures are committed in any of the three repos. bugreport/ (189 files) holds repro scripts, no captures.
- netassess: tests/oracle/*.yaml (asa, iosxe, iosxr, junos, nxos; 335-646 lines each) are per-control verdict oracles with cited sources; tests/fixtures.py holds lab configs and `device_view()`, which pushes every test config through the real `redact()` and splitter.

Existing property/fuzz/mutation tooling: none. No hypothesis, atheris, mutmut or cosmic-ray reference in any repo. The redaction batteries (collector tests/test_redaction_battery.py 3605 lines; DiscoNet copy 2232) are hand-enumerated.

CI and pinning:
- DiscoNet .github/workflows/tests.yml: Python 3.11 and 3.12 matrix, `pip install -c constraints/py<ver>.txt -e '.[docx]'`, boundary test, then the full unittest suite; 30-minute timeout. It checks out collector at the installed version for test_sales_kit.
- collector .github/workflows/: tests.yml (same pattern plus build and twine check), dco.yml, release.yml.
- netassess: no .github/ directory, no constraints, unpinned jinja2/pyyaml.
- Exact pins in constraints/py3.11.txt and py3.12.txt (DiscoNet and collector), regenerated by tools/lock_dependencies.sh. No dev/test extra exists in any pyproject; there is no lint or type-check config.
- Guard tests a new test file must satisfy: test_hygiene.py (no client identifiers in fixtures), test_netstate_boundary.py, test_platforms.py (no OS key string literal outside platforms.py), test_sales_kit.py (pins the published test count, so adding tests moves a number in the sales kit).

## Risks found

1. mutmut 3 does not mutate module-level code, and that is where the parsing logic is. The row regexes are module constants: switching.py 62 module-level compiles (e.g. :660-663), protocols.py 73, services.py 85, collector.py 71, cisco_iosxe.py 32. Confirmed in the generated mutants file: `_XR_EXT_SET = re.compile(...)` is carried over verbatim. A mutation score from mutmut says nothing about regex correctness; that needs property tests or a hand-rolled regex mutator.

2. Line coverage overstates test strength. disconet/routepolicy.py has 98% line coverage and no test file of its own, but only 76.5% of its 1120 mutants are killed (263 survivors: iosxr_vrf_policies 68, junos_policies 62, iosxe_vrf_policies 44, junos_vrf_policies 40, _junos_vrf_statement 32). Example survivor: routepolicy.py:396 `read += [...]` -> `read = [...]` (ledger credit only checked by the slow fixture-count tests I excluded).

3. The real-config goldens pin counts, not values. tests/test_widening_fixtures.py:66-78 compares stanza and statement counts per fixture; a reader that credits a line but extracts the wrong value passes. And `run_readers` swallows every reader exception (disconet/statements.py:449-452), so a crashing reader only shifts a count.

4. The public collector cannot defend its own parsers. Own-suite coverage: naming.py 30%, testbed.py 48%, platforms.py 50%, inheritance.py 58%. No collector test imports netstate.inheritance or netstate.testbed; their tests live in DiscoNet (disconet/tests/test_inheritance.py, test_junos.py). In the trial 1116 of 1335 mutants in inheritance.py + readers.py were reached by no test in the three collector files selected. Mutation runs on netstate must use the DiscoNet tests too, and the killing tests belong in collector.

5. Genie-JSON readers crash on off-schema shapes; defensive checks are inconsistent. 18 crash sites in 8 functions in 60 s, including:
   - disconet/switching.py:920 `_trunks_from_parse`: AttributeError when "interface" is a string (953 hits).
   - disconet/services.py:386 and :399 `_vrfs_from_parse`; :244, :260, :269 `_junos_vrfs_from_parse` (TypeError on scalar where list/dict expected).
   - disconet/rates.py:178 and :516 (`physical-interface` scalar).
   - disconet/topology.py:405 and :1037.
   The netstate/platforms.py version/address/MTU readers survived all of it. Not checked: which callers wrap these in try/except, so user-visible impact is unconfirmed. Real triggers would be a Genie schema change, a Junos single-vs-list quirk, or a damaged state file.

6. Crash-fuzzing of text parsers looks low-yield. Zero exceptions across ~5,900 mutated real configs through every DiscoNet config reader and every netassess probe, and 12,800 hypothesis examples into 32 text readers. Fuzz effort should go to semantic properties instead (redaction never leaks a planted secret, redact is stable when re-applied, line count preserved, netassess never turns unknown/fail into pass when a line is truncated).

7. No malformed-input tests exist for parsers. assertRaises count is 0 in test_protocols, test_management, test_services, test_junos, test_inheritance, every *config test, collector test_platforms and both redaction files, and all netassess vendor tests.

8. Loose-assertion-only tests (only assertIn/assertTrue/assertFalse/assertIsNone): DiscoNet 771 of 4712, collector 179 of 956, netassess 207 of 1452. In netassess they concentrate in the vendor probes: cisco_iosxe 36, cisco_asa 35, cisco_nxos 31 (junos only 5). Examples: netassess tests/test_vendor_cisco_iosxe.py:368 (single assertTrue on a verdict), :232 (value plus substring of detail); collector tests/test_collector_redaction.py:49 and :382 (substring checks, no check of the whole output line).

9. No committed real show-output captures and no NX-OS or ASA device in the demo snapshot. NX-OS and ASA text readers are tested only on inline literals; ASA has 14 allowlisted commands and one netassess fixture config.

10. Tooling friction to plan for:
   - Fixture-wide tests (5-14 s each) cover every reader, so mutmut would run them for every mutant; they must be deselected for mutation runs and run once at the end.
   - netassess under pytest needs `--deselect tests/test_oracle.py::testbed`.
   - mutmut 3 needs `also_copy` of the package, tests, tools, demo, constraints, docs and datasheet (tests resolve repo-root paths); config goes in pyproject `[tool.mutmut]` with `source_paths` and `pytest_add_cli_args_test_selection`.
   - Adding tests changes the count pinned by test_sales_kit.py.

## Proposed work items

Scale: about 75k mutants in total (DiscoNet parser modules ~52k, collector ~14k, netassess ~10k). Compute is about one day; survivor triage is the bottleneck (expect 20-25% survivors). Triage by function, highest survivor count first, and cap effort per module. Run on Python 3.12 with the constraints file. Keep mutmut config and survivor lists out of the shipped packages (a dev-only config or a tools/ script).

P0. Harness (half a day)
- Per repo: a mutmut config with per-module test selections, the fixture-wide tests deselected, and `also_copy` as in risks 10. A dev extra or requirements file pinning hypothesis and mutmut. A script that prints score per function.
- Done when: `mutmut run` completes clean on one module per repo from a fresh checkout, and the commands are written into TESTING.md / CONTRIBUTING.md.

P1. collector redaction (highest value: a miss leaks a customer secret)
- Mutate `redact` and its helpers in netstate/collector.py (:804-:1426, :4551-:4740, :6479) against test_collector_redaction + test_redaction_battery (0.3 s per run, so thousands of mutants in minutes).
- Hypothesis properties: a planted secret after any known keyword never appears in the output; line count preserved; re-applying redact changes only lines that already carry the marker; control characters in front of a keyword do not defeat it; `redact_transcript` removes every spelling of a supplied secret.
- Done when: every surviving mutant in the redaction functions is killed or listed as equivalent with a reason, and the properties run in the unittest suite with a fixed seed and a bounded example count.

P2. collector structure readers
- inheritance.py (`resolve_iosxr` 324 mutants, `_JunosResolver.merge` 159), readers.py (`junos_paths`, `_junos_lldp_links_from_text`), testbed.py, naming.py, platforms.py version/address readers.
- Run mutation with DiscoNet's tests included, then move or copy the killing tests into collector/tests.
- Properties: `junos_paths(inherit=False)` on brace-balanced text keeps every leaf; a config with no groups resolves to itself; interface name abbreviate/expand round-trips for every platform.
- Done when: collector's own suite covers naming, inheritance, testbed and platforms at 85% or better and no mutant in those modules is "no tests".

P3. netassess vendor probes (a wrong pass is an audit finding)
- Mutate the five vendors plus probes.py, aaa.py, lines.py, adapter/junos_groups.py with the matching test_vendor_* file plus test_probes, test_aaa, test_matched_lines (1-4 s per run). Order: cisco_asa, cisco_nxos, cisco_iosxe (most loose-assertion tests), then iosxr, junos.
- Properties: deleting or truncating a line never moves a verdict from fail/unknown to pass for controls where presence is what passes; `lines.scrub` output never contains text after a secret keyword other than the marker; every probe returns an Observation for any config (never raises).
- Done when: survivors in verdict-deciding branches are killed; the rest are documented.

P4. DiscoNet small readers with thin or no direct tests
- routepolicy.py (263 known survivors, no test file), igmp.py (no test file), keychain, teconfig, switchconfig, qosconfig, vrfconfig, acl (88% coverage, the lowest).
- Done when: each has a direct test file asserting parsed values, not counts, and survivors are triaged.

P5. DiscoNet show-output readers
- The `*_from_text` and `*_from_parse` pairs in switching.py, topology.py, protocols.py, services.py, management.py:2709, rates.py.
- Because their regexes are module constants, add per-reader table tests (one captured-style output per OS, full expected structure with assertEqual) and a differential property: where both a Genie parse and raw text exist in the demo snapshot, the text reader and the parse reader agree.
- Fix or guard the 18 shape-crash sites (risks 5) after checking the callers, and add the shape fuzz as a bounded regression test.
- Done when: every text reader has a full-structure golden per supported OS and the shape fuzz reports zero uncaught exceptions.

P6. DiscoNet large config readers, function-sampled
- management.py, bgpconfig, igpconfig, cryptoconfig, l2vpnconfig, mcastconfig, opsconfig, ifconfig, policy, fhrp.
- Run mutation per module, triage only functions with more than about 20 survivors.
- Done when: a per-module score table is recorded and the top survivor clusters are killed.

P7. Wrap-up
- Run all three full suites, including the fixture-wide tests excluded during mutation.
- Add the mutated-config crash fuzz (all 43 readers via `statements._readers()`, all vendor probes) as a short seeded test in each suite.
- Record final scores and the accepted-equivalent list in each repo's testing doc. Update the count test_sales_kit.py pins.

Out of scope for a multi-day run: docgen.py, cli.py, htmlgen/docxgen/xlsxgen, diagram.py, export/store tar handling, the collector login/enable dialog code.

## Open owner questions

1. Are real show-output captures (especially NX-OS and ASA) available privately to sanitise into fixtures? Without them, P5 goldens are built from synthetic and inline text only.
2. New tests change the test count that test_sales_kit.py pins and the sales kit quotes. Is it acceptable for that published number to move during this work?

