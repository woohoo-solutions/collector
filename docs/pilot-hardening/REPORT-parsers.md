# Pilot hardening: mutation testing and fuzzing of the collector's parsers

Scope: the text readers in this repository (package `netstate`), worked in
the brief's order: redaction first, then the structure readers. The brief
(BRIEF-parsers.md) is deleted; this report replaces it.

## How to reproduce

```bash
pip install -c constraints/py3.12.txt -c constraints/dev.txt -e . hypothesis mutmut pytest
python -m unittest discover -s tests -t .                      # property tests in their short profile
NETSTATE_FUZZ=long python -m unittest tests.test_parser_fuzz   # long profile, randomised
python tools/mutation_run.py netstate/collector.py redact ... --tests tests/test_redaction_battery.py ...
```

- `constraints/dev.txt` pins hypothesis, mutmut and pytest (with their own
  dependencies) exactly, on top of the runtime lock. They are in no extra and
  never installed by `pip install .`.
- `tests/fuzzing.py` holds the hypothesis profiles: `netstate-short` (default,
  60 examples, derandomised, no example database) and `netstate-long`
  (`NETSTATE_FUZZ=long`, 3000 examples per property, randomised, about 40 s
  for the file). `long_fuzz` in the same module marks any test that should
  run only in the long profile. The `differing_executors` health check is
  suppressed: mutmut runs the suite in-process more than once, and the
  properties keep no state on the TestCase instance.
- Without hypothesis the property tests skip with a reason; the regression and
  mutant-killing tests beside them are plain unittest and always run.
- `tools/mutation_run.py` copies the tracked tree to a work directory, fences
  every top-level definition that is not a target with `# pragma: no mutate
  start/end`, writes `[tool.mutmut]` into the copy's pyproject only and runs
  mutmut 3.10. Fencing is required: unfenced, mutmut wrote a 69 MB mutant file
  for collector.py and did not finish generating in 20 minutes.

**CI runs the property tests.** `.github/workflows/tests.yml` installs
hypothesis from `constraints/dev.txt` after the package (and keys the pip
cache on that file too), so the property classes run in the short profile
on Python 3.11 and 3.12. A local install without hypothesis still skips
them with a reason.

## Limits of the method

- mutmut 3 mutates code inside functions only. Every `re.compile` at module
  level, which is where most of the parsing grammar lives (collector.py has
  about 70), is never mutated. A mutation score here says nothing about
  those regexes; the hypothesis properties are what covers them.
- Survivors reported as "timeout" are counted as killed (the mutant hung or
  ran past mutmut's limit, which the suite detects).

## Module 1: redaction (`netstate/collector.py`)

Functions: `redact`, `_secret_line`, `_object_names`, `_banner_text_end`,
`_asa_bare_snmp_host`, `_ntp_key_number`, `_junos_secret_data`,
`_eem_asks_for_secret`, `_ssh_names`, `_junos_ssh_names`, `_asa_ssh_setting`,
`clean_text`, `_printed`, `_secret_spellings`, `redact_transcript`.
Tests: test_collector_redaction, test_redaction_battery, test_parser_fuzz.

| | mutants | killed (incl. timeout) | survived | no tests | score |
|---|---|---|---|---|---|
| before | 726 | 671 | 53 | 2 | 92.4% |
| after | 726 | 723 | 1 | 2 | 99.6% |

Remaining, each explained:

- `_eem_asks_for_secret` mutant 21 (drops `re.IGNORECASE` where an EEM
  pattern that is not a valid regex is compiled escaped): **equivalent**. An
  invalid regex holds a character such as `(` or `[` that no secret prompt
  (`Password:`, `PIN: ` ...) contains, so its escaped literal never matches a
  prompt in either case.
- `_junos_ssh_names` mutant 1, `_asa_ssh_setting` mutant 1 ("no tests"):
  **not measurable by mutmut**. Both run once at import to build the module
  constants `_SSH_ALGORITHM_LINE` / `_JUNOS_SSH_ALGORITHM_LINE`, before
  mutmut's trampoline can switch a mutant on. The regexes they build are
  exercised by the battery's SSH algorithm tests.

Survivors killed by new tests (tests/test_parser_fuzz.py `RedactEdges`,
`SecretSpellings`, and the property classes): description-table state at the
first line and after the table ends; EEM `answering` state before the first
action; Junos `login` message depth (`blocks[-1:]`); SNMP host community with
and without `version`; value glued to `{`; NTP key number only for `key`;
`^C` banner with text on its opening line; `_junos_secret_data` kept words
and leaf end; `_secret_spellings` order, escaping and an empty secret;
`redact_transcript` keeping non-DEBUG lines.

### Properties (tests/test_parser_fuzz.py)

- A secret planted after any of 34 keyword forms (IOS, IOS-XE, IOS-XR,
  NX-OS, ASA, Junos braces and set form; keywords also in capitals) never
  reaches the output, with in front of the line: terminal escapes, NUL, BEL,
  zero-width and BOM characters, pager prompts erased by backspaces or CR; as
  line ends: LF, CRLF, lone CR, blank lines; around it: prompt echo, `%
  Invalid input`, `% Authorization failed`, 5000-character lines; and the
  whole output given twice.
- A second pass over the written raw file (`redacted + "\n"`, as
  `_write_raw` writes it) changes nothing and counts nothing.
- Any string, lone surrogates (undecodable bytes) and control characters
  included, gives one output line per cleaned input line and a changed-line
  count equal to the lines that differ. Arbitrary bytes decoded as
  surrogateescape, latin-1 or replace do not stop a following secret line
  from being redacted.
- `redact_transcript` removes every spelling of every testbed secret (as
  typed, as a repr prints it, with doubled backslashes).

### Bugs fixed (each with a regression test that fails before the fix)

1. **Secret leak: pager prompt after a lone CR.** `redact` splits lines on a
   lone carriage return, but `_PAGER_PROMPT` anchored only after `\n`, so in
   `...\r --More-- <BS>... snmp-server community X RO` the prompt stayed in
   front of the next line and hid the community from every rule anchored at
   the line's start: the community was written in clear. The prompt is now
   recognised after a lone CR too.
   Test: `test_redaction_battery.AControlCharacterDefeatsNoRule.test_a_pager_prompt_after_a_bare_carriage_return_is_read_as_at_a_line_start`.
2. **Quadratic time on long blank runs (hang).** `_JUNOS_SECRET_DATA`
   (`\s+.*##`) tried every split of a blank run; `_JUNOS_ANNOTATION` in
   collector.py, inheritance.py and readers.py tried a match at every
   position in it. 256k blanks between two words took 22 s in `redact` and
   50 s in `junos_paths`; a megabyte, about an hour. Rewritten to match the
   same strings linearly (`\s.*##`; a run is entered only at its start).
   Tests: `test_parser_fuzz.RedactStaysLinearOnLongLines` (300k blanks, bound
   3 s; before the fix `redact` and `junos_paths` failed it, after it each
   takes milliseconds).

### Behaviour recorded, not changed

- `redact` normalises line ends to `\n` and drops the trailing line break
  (`str.splitlines`), so `redact(redact(x))` can differ from `redact(x)` by
  one trailing empty line when `x` ends in blank lines. On what is written to
  disk (`redacted + "\n"`) a second pass is exact; the property test checks
  that form.
- A free-text line (banner, Junos login `message`, description) still loses
  what follows `password`, `secret`, `community` and the like: deliberate
  (`_DESCRIPTION_SECRET`), and the conservative side.

## Module 2: structure readers (`netstate/readers.py`)

Functions: `junos_paths`, `junos_leaf_paths`, `_junos_walk`, `_far_port`,
`_junos_lldp_links_from_text`, `_hostname_from`, `device_version`,
`device_serials`. Tests: test_collector_collection, test_nxos_field_run,
test_platforms, test_crawl, test_parser_fuzz.

| | mutants | killed | survived | no tests | score |
|---|---|---|---|---|---|
| before | 367 | 125 | 180 | 62 | 34.1% |
| after | 367 | 359 | 8 | 0 | 97.8% |

The collector's own suite barely exercised this module (the brief's point
that its tests lived in DiscoNet holds). New full-structure tests
(`HostnameFromTheDeviceItself`, `VersionAndSerials`, `JunosPaths`,
`JunosLldpBrief`) pin whole outputs with `assertEqual`, the ledger credit
of every hostname line, and the LLDP brief table's column-boundary cases
(no Parent Interface column, a chassis id that is no MAC, a port id that is
a MAC, Port info ending one short of the System Name column, a word under
System Name with no Port info).

Remaining, all **equivalent**:

- `_hostname_from` 55, 76: `str.count("\n", None, end)` is `count("\n", 0, end)`.
- `_junos_lldp_links_from_text` 15: `rindex("System Name")` for `index`; the
  header holds the phrase once.
- `_junos_lldp_links_from_text` 103, 106: `_far_port(port, None|"XXXX")` for
  `_far_port(port, "")`; `port` is never empty there (a row has at least one
  word after the chassis id), so the description argument is never returned,
  and "XXXX" is no interface name.
- `device_version` 12, `device_serials` 2, 11: the empty-OS default becomes
  `"XXXX"`, or the OS is upper-cased; `platform_for` is case-insensitive and
  knows neither `""` nor `"XXXX"`.

Properties (`JunosPathProperties`): a random brace-balanced tree written as
Junos text, with LF or CRLF, gives exactly its statements on their paths,
leaves and blocks; without `groups` inheriting changes no path and
`resolve_junos` / `resolve_iosxr` return the text unchanged; any string
(lone surrogates and control characters included) is read by `junos_paths`,
both resolvers and the LLDP brief reader without an exception. A long run
(`NETSTATE_FUZZ=long`, 3000 examples per property) found nothing further.

No crash was found in this module by fuzzing; the quadratic
`_JUNOS_ANNOTATION` it shared with collector.py and inheritance.py is fixed
under module 1 (`RedactStaysLinearOnLongLines.test_junos_paths`).

## Module 3: configuration inheritance (`netstate/inheritance.py`)

All top-level functions and `_JunosResolver`. Tests: test_parser_fuzz,
test_collector_collection.

| | mutants | killed (incl. timeout) | survived | no tests | score |
|---|---|---|---|---|---|
| before | 956 | 313 | 609 | 34 | 32.7% |
| after | 956 | 943 | 13 | 0 | 98.6% |

No collector test exercised IOS-XR groups before (resolve_iosxr: 9 of 328
mutants killed). Now one synthetic configuration per platform uses every
construct the resolver reads or refuses (IOS-XR: regex interface patterns,
first group to set a knob wins, explicit overrides, non-interface group
content, an unreadable regex, a group without `end-group`, an apply inside a
stanza, an undefined group; Junos: `<wildcard>` and quoted patterns, list
and single-value leaves, nested group-created containers, inactive groups
and statements, `protect:`, engine groups, every `apply-groups-except` case
the documentation leaves open, comments, annotations, a stray `}`), and
`InheritanceGoldens` compares the whole `ResolvedConfig` (lines with their
line numbers and origins, groups, applications, exceptions, overrides,
unresolved, structure) and the ledger credit of `resolve`. The expected
values were generated from the resolver and checked by hand against the
module's documented semantics; no disagreement was found.

Remaining, all **equivalent**:

- `resolve_iosxr` 132: `_XrPattern.line_no` is never read.
- `resolve_iosxr` 285: a top-level `!` taken as a one-line stanza is flushed
  to the same place, and `inherit` ignores a stanza that is no interface.
- `_junos_tree` 37: `inactive = None` for `False`; only its truth is read.
- `_is_pattern` 6: `len >= 1` for `> 1`; a one-character word cannot both
  start with `<` and end with `>`.
- `_matches` 24: also stripping `X` from a pattern word changes nothing; once
  its quotes are gone it starts with `<` and ends with `>`.
- `merge` 51: the origin of an explicit node is always `explicit`, the default.
- `merge` 62, 157: `keys` is read for membership only.
- `merge` 97: the default word of an empty key, `""` or `"XXXX"`, is in
  neither case a single-value knob.
- `merge` 150, 154, 155: the `path` / `excepted` handed to a container a
  group creates are read only for explicit statements at that level, and
  there are none; the contexts were filtered for exceptions before.
- `resolve` 18: `dataclasses.replace(resolved, device="")` equals `resolved`.

Behaviour recorded, not changed: a stray `;` inside a Junos group is carried
into the effective configuration as an empty statement, as written.

## Module 4: platform readers (`netstate/platforms.py`)

The version, serial, address and MTU readers and the detectors:
`_fabric_in`, `_iosxe_version`, `_iosxe_version_text`, `_iosxr_version`,
`_nxos_version`, `_clean_serials`, `_serials_under`, `_iosxe_serials`,
`chassis_rank`, `_iosxr_serials`, `_nxos_serials`, `_junos_serials`,
`_junos_serials_text`, `_junos_version`, `_junos_addresses`, `_whole_mtu`,
`_mappings`, `_iosxe_ip_mtu`, `_iosxr_ip_mtu`, `_nxos_ip_mtu`,
`_junos_ip_mtu`, `_junos_ip_mtu_text`, `_asa_version`, `_asa_serials`,
`_asa_addresses`, `_asa_aliases`, `detect`, `hint_from_banner`. The
`Platform` class's own methods (session set-up, prompts) were not mutated:
they are not parsers. Tests: test_platforms, test_parser_fuzz,
test_collector_collection, test_nxos_field_run.

| | mutants | killed | survived | no tests | score |
|---|---|---|---|---|---|
| before | 748 | 237 | 98 | 413 | 31.7% |
| after | 751 | 737 | 14 | 0 | 98.1% |

(Three more mutants after the fixes below: the new conditions.)

### Bugs fixed (regression tests fail before the fix)

3. **Crash on a non-ASCII digit in an MTU.** `_whole_mtu` tested
   `str.isdigit()`, which accepts `²`, and then called `int()`, which
   refuses it: `Protocol inet, MTU: 1500²` in the text of a Junos `show
   interfaces` raised ValueError out of `_junos_ip_mtu_text`. Digits of
   another script (`١٥٠٠`) were read as 1500. Now only ASCII digits are an
   MTU; anything else is no MTU, which is what the reader already returns for
   `Unlimited`. Tests: `PlatformAddressAndMtuReaders.test_whole_mtu`,
   `test_junos_mtu_from_the_text`.
4. **A boolean read as a serial.** `_serials_under` took `sn: true` (a bool
   is an int to `isinstance`) as the serial `TRUE`. Test:
   `PlatformSerialReaders.test_serials_are_cleaned_sorted_and_upper_case`.

Properties (`PlatformReadersTakeAnyShape`): a parse of any shape built from
the readers' own keys, scalars of every type (None, bools, NaN, text) and
lists where maps are expected, through every platform's version, serial and
MTU readers and both address readers, gives a result of the documented type
(serials non-empty strings, MTUs positive ints) and never raises; any text
through every text reader and both detectors likewise. Clean in the long
profile too.

Remaining, all **equivalent**: the defaults `"XXXX"` for `""` in
`_fabric_in` 4, `_nxos_version` 25, `chassis_rank` 5 and 9, `_junos_addresses`
55, `_whole_mtu` 6, `_junos_ip_mtu` 27, `_asa_addresses` 27 (an invalid mask
is no prefix either way) and `hint_from_banner` 4 (no marker, rank word,
family name or `0/0` is in `xxxx`); `_nxos_version` 21 (`"XX XX"` as the
join of the two image names: the one marker, `aci-n9000`, cannot span it);
`_junos_serials` 1 and `_junos_ip_mtu_text` 2, 5 (`""` or `None`, read only
for type or truth); `_whole_mtu` 4 (`str(None)` is no digit either).

### Fixed afterwards, at the owner's request: the same pattern in export

6. **Export crashed on a non-ASCII digit in a markup index.**
   `netstate/export.py` `_markup_slot` tested a `%{...}` path segment with
   `str.isdigit()` and then called `int()`. `MARKUP` captures `[\w.-]+`,
   and `\w` matches `²`, so a testbed holding `%{testbed.custom.hosts.²}`
   raised ValueError out of the export; `%{...hosts.١}` was read as index 1.
   Now only ASCII digits index a list; anything else names no value, and the
   export gives its existing warning for an unresolved reference. Test:
   `test_collector_export_testbed.AMarkupIndexIsAsciiDigits`.

## Module 5: the testbed read as text (`netstate/testbed.py`)

All functions. Tests: test_parser_fuzz, test_collector_collection,
test_collector_enable.

| | mutants | killed (incl. timeout) | survived | no tests | score |
|---|---|---|---|---|---|
| before | 250 | 61 | 107 | 82 | 24.4% |
| after | 250 | 234 | 16 | 0 | 93.6% |

A synthetic testbed with live, anchored and disabled blocks (marker, reason,
banner, comments above and after), and the rarer shapes (notes between two
disabled blocks, a disabled block without a reason, a commented name line
with no marker, a file ending in a disabled block, a lone marker), are
pinned whole. Properties (`TestbedProperties`): a testbed without disabled
blocks splits losslessly (preamble + blocks + trailer is the file, line for
line) with one block per device in order; any text gives every block a
non-empty credential set and never raises. Clean in the long profile.

Remaining, all **equivalent**: `_split_blocks` 24, 25, 26, 27, 29, 31, 65,
91, 97, 113, 114 (initial or reset values of `name`, `disabled`, `armed`,
`pending_reason` that are overwritten before they are read, or read only for
truth); `_split_blocks` 73 (the append at a disabled name line is dead: the
marker that arms it has already closed the current block);
`credential_set_of` 5, 8 and `block_address` 5, 8 (`split("#")` with no or a
larger limit: `[0]` is the same).

Finding, not changed: `credential_set_of` reads only a block's own lines. A
device that takes its credentials through a YAML merge key (`<<: *base`,
the anchors `_DEVICE_LINE` accepts) is reported as set `1` whatever the
anchor's set is, so a retry would count its sets wrongly. Fixing it means
resolving anchors in the text reader or reading the set from pyATS; that is
a design decision for the owner. The test pins today's behaviour and says so.

## Module 6: the collector's other readers (`netstate/collector.py`)

`config_stanzas`, `_banner_end`, `_asa_output`, `vrf_names_from_config`,
`neighbour_tables`, `detect_os`. Tests: test_parser_fuzz,
test_collector_enable, test_platforms, test_probes, test_redaction_battery.

| | mutants | killed (incl. timeout) | survived | no tests | score |
|---|---|---|---|---|---|
| before | 142 | 90 | 36 | 16 | 63.4% |
| after | 142 | 139 | 3 | 0 | 97.9% |

`StanzasAndBanners` pins the stanza split with line numbers (as run and as
written, IOS-XR groups resolved or not) and every banner rule `_banner_end`
documents (`^C` only at a line's end, a typed delimiter alone or at the end
of text, `*`-like characters only alone, a delimiter inside a line opening
no banner, `#\` only for the stanza split, a following `banner` line or an
ASA closing nothing, a lone `!` a separator, a banner never closed read
line by line). `VrfNamesAndNeighbourTables` pins each platform's VRF
declarations (once each, in order, CRLF, indented ones not counted) and both
neighbour-table layouts.

Remaining, all **equivalent**: `vrf_names_from_config` 10 (`"XXXX"` declares
no VRF), `config_stanzas` 3 (`current = None` for `[]`, read only for truth),
`config_stanzas` 8 (`nested=None` for `False`; `resolve` takes its truth).

## Module 7: interface and hostname spellings (`netstate/naming.py`, part)

Covered: `normalise_interface`, `abbreviate_interface`, `_is_fixed_type`,
`_starts_with_type`, `is_interface_name`, `interface_capacity`,
`interface_match_key`, `capacity_label`, `is_loopback`, `is_tunnel`,
`hostname_key`, `normalise_hostname`, `natural_key`. Tests: test_parser_fuzz,
test_platforms, test_crawl, test_collector_collection, test_nxos_field_run.

| | mutants | killed | survived | no tests | score |
|---|---|---|---|---|---|
| whole module, before | 669 | 62 | 33 | 574 | 9.3% |
| covered functions, after | 202 | 189 | 13 | 0 | 93.6% |

`InterfaceAndHostnameSpellings` pins a table of 42 interface spellings
(abbreviated, full, Junos units, bundles, management and internal ports,
unknown types, padding) through every function above with no OS and as
IOS-XR, Junos and NX-OS read them, a hostname table, and the natural order.
Property (`NamingProperties`): any string is read by each of them without
an exception; `normalise_interface` and `hostname_key` are idempotent.

### Bug fixed (regression test fails before the fix)

5. **`natural_key` raised on a superscript digit.** It split names on `\d`
   and called `int()` on every part `str.isdigit()` accepted; `¹` is a digit
   to `isdigit()` but neither to `\d` nor to `int()`, so a name holding one
   raised ValueError, which the function's own docstring says must never
   happen (it would take a whole diagram down). Now `isdecimal()`, which
   agrees with `\d`. Found by the long fuzz profile. Test:
   `test_the_hostname_table_and_natural_order`.

### The round trip the brief asked for

Short form → full form holds for every abbreviation of every platform, and
every full form is an interface name. Full form → `abbreviate_interface` →
`normalise_interface` gives back the same interface except for six types,
pinned in `ABBREVIATION_ROUND_TRIP_EXCEPTIONS` so any change shows:
IOS-XR `tunnel-ip` (labelled `tu`, read back as `Tunnel`), NX-OS `Ethernet`
(`Et`; NX-OS reads `Eth`), `mgmt` (`mg`), `nve` (`nv`), ASA `BVI` (`BV`) and
`Redundant` (`Re`). `abbreviate_interface` is a diagram-label shortener the
collector itself never calls, so its output was not changed from here; if a
label is ever parsed back, give it the platform and use the platform's own
abbreviation.

### Fixed afterwards, at the owner's request: short forms of logical interfaces

7. **`is_physical` took the short form of a logical interface for a port.**
   It judged the spelling it was given, so `Tu1` was physical while
   `Tunnel1` was not, and likewise `Nu0`/`Null0`, `Vl10`/`Vlan10`,
   `Di1`/`Dialer1`, `Vi1`/`Virtual-Access1`, `BV1`/`BVI1` and IOS-XR's
   `ti1`/`tunnel-ip1` and `tt1`/`tunnel-te1` (40 short forms across the
   platforms). A short form is now judged as the name it stands for: with an
   optional `os_name` by that platform's expansion; without one, a name is a
   port only where no platform's expansion of it is logical. No short form is
   a port on one platform and logical on another, so the answer without an
   OS is never a guess. Test:
   `InterfaceAndHostnameSpellings.test_a_short_form_of_a_logical_interface_is_no_physical_port`
   (every platform abbreviation, with and without its OS); the interface
   table now has `Tu1`, `Nu0` and `tt5` as not physical.

Remaining, all **equivalent**: `normalise_interface` 29, 33 (no platform
abbreviation expands to a spelling whose case differs from the canonical
table's); `abbreviate_interface` 4 (`"XXXX"` is no interface), 19, 20, 21
(`Port-channel` falls through to `prefix[:2]`, which is `Po` as well);
`is_interface_name` 4, `is_loopback` 4, `is_tunnel` 4 (`"XXXX"` defaults);
`natural_key` 7, 8, 9 (the constants inside each run's tag never decide an
order the first tag has not), 19 (keeping empty runs adds an empty word run
at each end of a name, which ties).

Not covered: the rest of naming.py, the hostname convention and site
heuristics (`_is_role_word` through `_strip_leading_role`, `location_codes`,
`site_of`, `site_groups`, `device_name_index`, `NameIndex`), and
`is_physical`, `is_internal`, the VRF and built-in-name predicates, and
`is_system_id` / `is_chassis_id` beyond what the tables reach: about 470
mutants. They name and group devices for documents rather than read device
output, and covering them in a reasonable time was not possible within this
run's budget.

## Summary

| module | before | after | bugs fixed |
|---|---|---|---|
| redaction (collector.py) | 92.4% | 99.6% | 2 (secret leak; quadratic regexes, also in readers/inheritance) |
| readers.py | 34.1% | 97.8% | 0 |
| inheritance.py | 32.7% | 98.6% | 0 |
| platforms.py (readers) | 31.7% | 98.1% | 2 (MTU crash on `²`; bool read as serial) |
| testbed.py | 24.4% | 93.6% | 0 |
| collector.py (stanzas, banners, VRFs, neighbours) | 63.4% | 97.9% | 0 |
| naming.py (interface and hostname spellings) | 9.3% (whole module) | 93.6% (covered functions) | 2 (`natural_key` crash; short forms of logical interfaces read as ports) |
| export.py (`_markup_slot` only) | not measured | not measured | 1 (markup index crash on `²`) |

Every survivor in the covered functions is listed above as equivalent with a
reason. Not covered at all: the remainder of naming.py (above), and
collector.py beyond the functions named in modules 1 and 6 (sessions, login
and enable dialogs, collection, manifest), export.py and store.py, which
the brief put out of scope.

Hand-overs:

- `credential_set_of` and YAML merge keys (module 5), and the six
  abbreviation round-trip exceptions (module 7): design decisions for the
  owner.
- DCO: the two brief commits that opened the branch carried no
  `Signed-off-by`. At the owner's request the branch was rebased with
  `--signoff` (messages only; the tree at every commit is unchanged) and
  force-pushed with a lease, so `tools/check_dco.sh origin/main HEAD` passes
  for every commit.
