"""Writing the testbed file, and correcting it once the devices have answered.

Building a pyATS testbed by hand is the part of a collection that costs an
afternoon and produces nothing. It is also where the failures come from:

* **Credentials in the file.** Nothing generated here carries one: the file
  carries ``%ENV{...}`` and the secrets live in the environment of the
  process that collects.
* **The 300-character SSH option string, pasted.** Every file written here
  defines it once as an anchor and refers to it.
* **The two jump-host spellings.** ``proxy: jump-host`` works until the jump
  host refuses ``ssh -l <user> <ip>``, and then it has to become an explicit
  ``command:`` with a leading space. Both are generated.
* **`double_enable`.** A fleet-wide property of how an estate is built, so it
  is held per OS rather than added per device after each failure.
* **Placeholder names.** A device is named for its address until it says its
  own hostname, and :func:`finalize` renames it afterwards.

The file is written as text rather than dumped with PyYAML, for three reasons:
a dumper cannot emit the ``&anchor``/``*alias`` pair that fixes the duplication
above, it cannot keep the comments that make the file editable by hand, and the
key order it produces is alphabetical, which no engineer reads.

:func:`write` is what `disconet-collector init` ends with, and
:func:`finalize_run` is `disconet-collector finalize`: a function, so that
whatever runs a collection can correct the testbed straight after it.

Moved here from DiscoNet (`disconet/testbedgen.py`). The block reader both
halves rest on was already here, in `netstate.testbed`.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from netstate import private
from netstate.collector import RedactingFilter
from netstate.inventory import Host, dedupe
from netstate.platforms import DEFAULT_OS, platform_for, platform_keys
from netstate.probe import TELNET, TELNET_PORT

# The testbed's block reader and the hostname reader live with the engine,
# which reads the same file and the same output while it collects.
from netstate.readers import HOSTNAME_IN_CONFIG, VERSION_COMMAND, _hostname_from  # noqa: F401 - re-exported: callers read them from here
from netstate.resilience import FAILURE_NOT_ATTEMPTED as NOT_ATTEMPTED
from netstate.testbed import (  # noqa: F401 - re-exported: callers read them from here
    _DEVICE_LINE,
    _DEVICES_KEY,
    _TOP_LEVEL_KEY,
    ENV_ENABLE,
    ENV_JUMP_PASSWORD,
    ENV_JUMP_USERNAME,
    ENV_PASSWORD,
    ENV_USERNAME,
    _commented,
    _split_blocks,
    _uncomment,
    block_address,
    credential_set_of,
    credential_sets,
    disabled_devices,
    placeholder_name,
)

log = logging.getLogger(__name__)
# Held to the redaction the engine's own loggers are held to (collector.LOGGERS).
log.addFilter(RedactingFilter())

# How the command line that writes and corrects these files is called, in the
# comments it leaves in them.
# How `init` opens the note on a device a list named and no port answered
# for; finalize drops the note once a run has collected the device.
SILENT_NOTE = "listed; "
INIT = "disconet-collector init"
FINALIZE = "disconet-collector finalize"
COLLECT = "disconet-collector collect"
# The same comments as DiscoNet wrote them, still recognised in a file it built.
_FINALIZE_SPELLINGS = (f"`{FINALIZE}`", "`disconet finalize`")

# The legacy algorithm list, defined once here and once in the generated file.
# Taken from the estate that needed it: older IOS-XE images offer only these,
# modern OpenSSH refuses them outright, and the failure reads as "unreachable"
# rather than as a crypto negotiation — which is why it costs so much time.
#
# Every entry is a '+' addition to OpenSSH's defaults rather than a replacement,
# so the same option string is safe on a modern IOS-XR box in the same testbed.
# No StrictHostKeyChecking here: host keys are the collector's pinned policy
# (netstate.hostkeys), which goes in front of whatever a testbed says.
LEGACY_SSH_OPTIONS = (
    "-o KexAlgorithms=+diffie-hellman-group-exchange-sha1,"
    "diffie-hellman-group14-sha1,diffie-hellman-group1-sha1 "
    "-o HostKeyAlgorithms=+ssh-rsa "
    "-o PubkeyAcceptedAlgorithms=+ssh-rsa "
    "-o Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc "
    "-o MACs=+hmac-sha1"
)

DEFAULT_JUMP_NAME = "jump-host"


# A device name pyATS and the document generator can both live with.
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


class TestbedError(RuntimeError):
    """The plan cannot be turned into a testbed file."""


def safe_name(name: str, address: str = "") -> str:
    """A device name that will not break the testbed or the document."""
    cleaned = SAFE_NAME.sub("_", (name or "").strip()).strip("_")
    if set(cleaned) <= {"."}:
        # `.` and `..` are path components, not hostnames.
        cleaned = ""
    return cleaned or placeholder_name(address or "unnamed")


def unique_names(hosts: Sequence[Host], reserved: Iterable[str] = ()) -> dict[str, str]:
    """Address to device name, with collisions resolved rather than dropped.

    Two devices with the same name in a testbed is not an error pyATS reports
    clearly — the second silently replaces the first, and a device disappears
    from the collection without anything saying so. ``reserved`` are names
    the file gives to something else, such as the jump host. An address
    listed twice is one device, named as its first mention.
    """
    assigned: dict[str, str] = {}
    taken: set[str] = set(reserved)
    for host in hosts:
        if host.address in assigned:
            continue
        base = safe_name(host.name, host.address)
        name = base
        suffix = 2
        while name in taken:
            name = f"{base}_{suffix}"
            suffix += 1
        taken.add(name)
        assigned[host.address] = name
    return assigned


@dataclass
class JumpHost:
    """The SSH jump host, if the estate is behind one."""

    address: str
    name: str = DEFAULT_JUMP_NAME
    port: int = 22
    # The explicit form, needed when the jump host will not accept
    # `ssh -l <user> <ip>`. The generated command carries a leading space, which
    # is what stops unicon inserting `-l <user>` in front of it.
    explicit_command: bool = False
    # The username the explicit command logs in to the DEVICE as — which is the
    # device account, not the jump host account. Only used in that form.
    # Empty writes the device login's %ENV name, which a retry can move on to
    # its next credential set.
    device_username: str = ""
    # Questions the jump host asks before handing over a shell, as
    # {pattern, response}. A banner that only the second and later concurrent
    # sessions see is the classic "only the first device connects" failure.
    login_prompts: list[dict[str, str]] = field(default_factory=list)
    # The jump host account's name, where it was given outright. Written into
    # the file as it is, since a username is no secret; empty writes the
    # %ENV name, as the password always is.
    username: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "name": self.name,
            "port": self.port,
            "explicit_command": self.explicit_command,
            "device_username": self.device_username,
            "login_prompts": list(self.login_prompts),
            **({"username": self.username} if self.username else {}),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> JumpHost:
        return cls(
            address=str(payload.get("address", "")),
            name=str(payload.get("name") or DEFAULT_JUMP_NAME),
            port=int(payload.get("port") or 22),
            explicit_command=bool(payload.get("explicit_command")),
            device_username=str(payload.get("device_username") or ""),
            login_prompts=[dict(item) for item in payload.get("login_prompts") or []],
            username=str(payload.get("username") or ""),
        )


@dataclass
class EstatePlan:
    """Everything `init` gathered, before any of it reaches a file.

    Held apart from the file it produces so it can be corrected by the login
    check and rendered again, and so the renderer can be tested without a
    terminal. `scope`, `timezone`, `traffic` and `multicast` are DiscoNet's:
    the Collector carries them for a plan DiscoNet saved and writes none of
    them into a testbed.
    """

    name: str = "estate"
    hosts: list[Host] = field(default_factory=list)
    jump: JumpHost | None = None
    # OS keys of devices that need `enable` sent a second time after login.
    # Fleet-wide by OS because that is how it is true in practice.
    double_enable_os: tuple[str, ...] = ()
    legacy_ssh_os: tuple[str, ...] = ()
    default_os: str = DEFAULT_OS
    multicast: bool = False
    # The subnets the address file declared, as text. They are the fence a
    # crawl may not leave: a switch a router names is visited only if its
    # address sits in one of them.
    networks: tuple[str, ...] = ()
    created_at: str = ""
    # What the document calls the network: `production`, `laboratory`, or
    # empty, in which case it claims neither.
    scope: str = ""
    # The network's IANA time zone (Europe/Amsterdam), written by hand: the
    # failure chapter reads each sample's hour in it. Empty, the hour is read
    # on the collecting machine's clock. Checked where the estate is loaded.
    timezone: str = ""
    # The daily-curve template traffic estimates assume before data replaces
    # it: `trough_hour`, `peak_hour`, `ratio`, written by hand. Read by
    # DiscoNet where the estate is loaded, and by nothing here.
    traffic: dict[str, Any] = field(default_factory=dict)
    # The two ways in that weaken a login, which a collection takes only when
    # asked (`allow_legacy_ssh` / `allow_telnet` under the testbed's
    # `custom:`): logging in again with the legacy algorithms a refusal
    # names, and falling back to telnet. Both off unless `init` was told yes.
    allow_legacy_ssh: bool = False
    allow_telnet: bool = False

    def __post_init__(self) -> None:
        self.created_at = self.created_at or datetime.now(UTC).isoformat(
            timespec="seconds"
        )

    def wants_double_enable(self, host: Host) -> bool:
        return (host.os or self.default_os) in self.double_enable_os

    def wants_legacy_ssh(self, host: Host) -> bool:
        # A host that proved it needs the options during the login check carries
        # the note itself, which beats the fleet-wide answer: evidence over
        # assumption, the same rule the rest of the tool follows.
        if host.telnet:
            # SSH options on a telnet session are not an answer to anything.
            return False
        if host.note == "legacy_ssh":
            return True
        return (host.os or self.default_os) in self.legacy_ssh_os

    @property
    def uses_legacy_ssh(self) -> bool:
        return any(self.wants_legacy_ssh(host) for host in self.hosts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "created_at": self.created_at,
            "default_os": self.default_os,
            "double_enable_os": list(self.double_enable_os),
            "legacy_ssh_os": list(self.legacy_ssh_os),
            "multicast": self.multicast,
            "networks": list(self.networks),
            "scope": self.scope,
            "timezone": self.timezone,
            **({"traffic": dict(self.traffic)} if self.traffic else {}),
            "allow_legacy_ssh": self.allow_legacy_ssh,
            "allow_telnet": self.allow_telnet,
            "jump": self.jump.as_dict() if self.jump else None,
            "hosts": [host.as_dict() for host in self.hosts],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> EstatePlan:
        """The plan back from its file. Tolerant of a hand-edited one.

        A device or jump host may be written as its address alone, and a
        list of one entry without the list. A value no reading makes sense
        of raises AttributeError, TypeError or ValueError.
        """
        jump = payload.get("jump")
        if isinstance(jump, str) and jump.strip():
            jump = {"address": jump.strip()}
        return cls(
            name=str(payload.get("name") or "estate"),
            hosts=[
                Host(address=item.strip()) if isinstance(item, str) else Host.from_dict(item)
                for item in _listed(payload.get("hosts"))
            ],
            jump=JumpHost.from_dict(jump) if isinstance(jump, dict) else None,
            double_enable_os=tuple(str(x) for x in _listed(payload.get("double_enable_os"))),
            legacy_ssh_os=tuple(str(x) for x in _listed(payload.get("legacy_ssh_os"))),
            default_os=str(payload.get("default_os") or DEFAULT_OS),
            multicast=bool(payload.get("multicast")),
            networks=tuple(str(x) for x in _listed(payload.get("networks"))),
            created_at=str(payload.get("created_at") or ""),
            scope=str(payload.get("scope") or ""),
            timezone=str(payload.get("timezone") or "").strip(),
            traffic=dict(payload["traffic"]) if isinstance(payload.get("traffic"), dict) else {},
            allow_legacy_ssh=payload.get("allow_legacy_ssh") is True,
            allow_telnet=payload.get("allow_telnet") is True,
        )


def _listed(value: Any) -> list[Any]:
    """The entries of a list in a hand-edited plan, where one may stand without it.

    `networks: 10.0.0.0/24` is one network, not eleven characters.
    """
    if isinstance(value, (str, dict)):
        return [value]
    return list(value or [])


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

HEADER = """\
# pyATS testbed for {name}.
#
# Written by `disconet-collector init` on {created_at}, from {count} management address(es).
# Edit it freely — it is an ordinary testbed file, and nothing in the
# Collector depends on having generated it.
#
# CREDENTIALS ARE NOT IN THIS FILE. %ENV{{...}} is resolved by pyATS from the
# environment of the process that collects. `disconet-collector collect` asks
# at the terminal for the ones that are not set and keeps them in memory for
# that run; for a run without a terminal, export them first. That is
# deliberate and worth keeping: a testbed with a working password in it is a
# credential sitting in whatever your laptop syncs to.
#
# `os:` selects the command allowlist in netstate/commands.yaml and must be
# one of: {os_keys}. Where it was guessed rather than known, the line
# says so — `disconet-collector collect` replaces every guess with what the
# device itself said, after the run, and keeps the file as it was beside it.
#
# An annotated example of every other form a device block can take (Telnet,
# a jump host, a second login, a line password, `enable` twice) is installed
# with the Collector as netstate/testbed.example.yaml.
"""

TESTBED_BLOCK = """
testbed:
  name: {scalar_name}
  credentials:
    default:
      username: "%ENV{{{env_username}}}"
      password: "%ENV{{{env_password}}}"
    enable:
      password: "%ENV{{{env_enable}}}"
"""

CUSTOM_HEAD = "  custom:"

OPT_INS_BLOCK = """\
    # Asked for when the testbed was set up (`init --allow-legacy-ssh`,
    # `init --allow-telnet`). `disconet-collector collect` tries both ways in
    # by default and records which one each device needed, so these lines
    # change nothing for it; they matter to a tool that runs the engine with
    # both off. `false` here switches a way in off for every device, and
    # --no-legacy-ssh / --no-telnet on a run are final.
{lines}"""

LEGACY_BLOCK = """\
    # Older images offer only legacy SSH algorithms, which modern OpenSSH
    # refuses outright — the failure reads as "unreachable", so no amount of
    # credential fixing touches it. Defined once here as a YAML anchor and
    # referred to below with *legacy_ssh, so the next missing algorithm is
    # corrected in one place, not once per device (this file: {count}).
    #
    # Every entry ADDS to OpenSSH's defaults ('+'), so this is safe to share
    # with devices that negotiate normally. Devices that do not need it simply
    # have no ssh_options key.
    legacy_ssh: &legacy_ssh "{options}"
"""

SERVERS_BLOCK = """\
  # `servers:` is a key INSIDE this `testbed:` block. At the top level, pyATS
  # fails with SchemaUnsupportedKeyError: only testbed, devices and topology
  # are valid there.
  servers:
    {name}:
      server: {name}
      address: {address}
      credentials:
        default:
          username: {username}
          password: "%ENV{{{env_password}}}"
"""

JUMP_DEVICE_BLOCK = """\
  # The jump host itself. A device named as a `proxy:` is not collected from —
  # it is how the estate is reached, not part of it.
  {name}:
    os: linux
    type: linux
    credentials:
      default:
        username: {username}
        password: "%ENV{{{env_password}}}"
    connections:
      cli:
        protocol: ssh
        ip: {address}
        port: {port}
"""

LOGIN_PROMPTS_BLOCK = """\
    custom:
      # Questions this jump host asks before it hands over a shell. The Collector
      # adds them to the login dialog of every device reached through it: the
      # router behind the jump host is one SSH session spanning both, so the
      # router's login is where the answer has to be given. A banner that only
      # the second and later concurrent sessions see is the usual reason a run
      # reaches the first device and no others.
      login_prompts:
"""


def _quote(text: str) -> str:
    """A YAML double-quoted scalar. Addresses and names, not free prose."""
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _scalar(text: str) -> str:
    """A name as YAML will read it back as text: quoted where it would not.

    `2026`, `true`, `1e3` and `~` are a number, a boolean and a null to YAML,
    and the testbed loader refuses a name that is not a string.
    """
    try:
        plain = yaml.safe_load(text) == text
    except yaml.YAMLError:
        plain = False
    return text if plain else _quote(text)


def render_device(
    plan: EstatePlan, host: Host, name: str, indent: str = "  "
) -> list[str]:
    """One device block."""
    os_name = host.os or plan.default_os
    # Quoted where YAML would read the name as a number, a date or a boolean
    # (a switch whose hostname is `2960`): a device's name must be text.
    lines = [f"{indent}{_scalar(name)}:"]
    if host.name and safe_name(host.name, host.address) != name:
        lines.append(f"{indent}  # named {host.name} in {host.source or 'the source list'}")
    guessed = "" if host.os else f"   # guessed — `{FINALIZE}` corrects it"
    lines.append(f"{indent}  os: {os_name}{guessed}")
    lines.append(f"{indent}  type: router")
    if host.platform:
        lines.append(f"{indent}  platform: {host.platform}")
    if plan.wants_double_enable(host):
        lines.append(f"{indent}  custom:")
        lines.append(
            f"{indent}    # Logs in to a 'hostname#' prompt and is still not"
            f" privileged: it"
        )
        lines.append(
            f"{indent}    # wants `enable` typed a second time. The Collector sends it"
            f" before"
        )
        lines.append(f"{indent}    # anything else, including `terminal length 0`.")
        lines.append(f"{indent}    double_enable: true")
    lines.append(f"{indent}  connections:")
    lines.append(f"{indent}    cli:")
    if host.telnet:
        if host.listed_protocol == TELNET and not host.port:
            lines.append(
                f"{indent}      # listed as telnet: the login crosses the network in clear"
            )
        else:
            lines.append(
                f"{indent}      # answered on TCP/{TELNET_PORT} and not on 22: telnet, so the"
                f" login crosses the network in clear"
            )
        lines.append(f"{indent}      protocol: telnet")
        lines.append(f"{indent}      ip: {host.address}")
        lines.append(f"{indent}      port: {TELNET_PORT}")
    else:
        lines.append(f"{indent}      protocol: ssh")
        lines.append(f"{indent}      ip: {host.address}")
        if host.port:
            # The port that answered when the address was asked. An address
            # nothing asked has none written, and ssh's own default applies.
            lines.append(f"{indent}      port: {host.port}")
    if plan.jump:
        if plan.jump.explicit_command:
            user = plan.jump.device_username or f"%ENV{{{ENV_USERNAME}}}"
            # The leading space inside the quotes is load-bearing: it stops
            # unicon prefixing the command with `-l <user>`. Telnet takes no
            # user on its command line: the device asks, and unicon answers.
            hop = (
                f" telnet {host.address} {TELNET_PORT}" if host.telnet
                else " ssh " + (f"-p {host.port} " if host.port not in (0, 22) else "")
                + host.address + " " + user
            )
            lines.append(f"{indent}      proxy:")
            lines.append(f"{indent}        - device: {plan.jump.name}")
            lines.append(f"{indent}          command: {_quote(hop)}")
        else:
            lines.append(f"{indent}      proxy: {plan.jump.name}")
    if plan.wants_legacy_ssh(host):
        lines.append(f"{indent}      ssh_options: *legacy_ssh")
    if host.note and host.note != "legacy_ssh":
        # Under the name, not after the last key: a comment that ends a
        # block is read as the heading of the next device, and travelled
        # with that one when either was edited.
        lines.insert(1, f"{indent}  # {host.note}")
    return lines


def render(plan: EstatePlan) -> str:
    """The whole testbed file, as text."""
    if not plan.hosts:
        raise TestbedError(
            f"there are no devices to write. Give `{INIT}` a file of management "
            f"addresses (--addresses) or a subnet to sweep (--subnet)."
        )
    # One block per address, as a source list is read: two blocks for one
    # device would collect it twice, under two names.
    hosts = dedupe(plan.hosts)
    names = unique_names(hosts, reserved=(plan.jump.name,) if plan.jump else ())
    out: list[str] = [
        HEADER.format(
            name=plan.name,
            created_at=plan.created_at,
            count=len(hosts),
            os_keys=" or ".join(f"`{key}`" for key in platform_keys()),
        ).rstrip(),
        TESTBED_BLOCK.format(
            scalar_name=_scalar(plan.name),
            env_username=ENV_USERNAME,
            env_password=ENV_PASSWORD,
            env_enable=ENV_ENABLE,
        ).rstrip(),
    ]
    opt_ins = [
        f"    {key}: true"
        for key, wanted in (("allow_legacy_ssh", plan.allow_legacy_ssh), ("allow_telnet", plan.allow_telnet))
        if wanted
    ]
    if plan.uses_legacy_ssh or opt_ins:
        out.append(CUSTOM_HEAD)
    if opt_ins:
        out.append(OPT_INS_BLOCK.format(lines="\n".join(opt_ins)).rstrip())
    if plan.uses_legacy_ssh:
        affected = sum(1 for host in hosts if plan.wants_legacy_ssh(host))
        out.append(
            LEGACY_BLOCK.format(options=LEGACY_SSH_OPTIONS, count=affected).rstrip()
        )
    if plan.jump:
        out.append(
            SERVERS_BLOCK.format(
                name=plan.jump.name,
                address=plan.jump.address,
                username=_quote(plan.jump.username or f"%ENV{{{ENV_JUMP_USERNAME}}}"),
                env_password=ENV_JUMP_PASSWORD,
            ).rstrip()
        )
    out.append("\ndevices:\n")

    if plan.jump:
        block = JUMP_DEVICE_BLOCK.format(
            name=plan.jump.name,
            address=plan.jump.address,
            port=plan.jump.port,
            username=_quote(plan.jump.username or f"%ENV{{{ENV_JUMP_USERNAME}}}"),
            env_password=ENV_JUMP_PASSWORD,
        )
        if plan.jump.login_prompts:
            prompt_lines = [LOGIN_PROMPTS_BLOCK.rstrip()]
            for prompt in plan.jump.login_prompts:
                prompt_lines.append(
                    f"        - pattern: {_quote(prompt.get('pattern', ''))}"
                )
                prompt_lines.append(
                    f"          response: {_quote(prompt.get('response', ''))}"
                )
            # The custom block sits between the credentials and the connections,
            # which is where a reader looks for it.
            block = block.replace("    connections:", "\n".join(prompt_lines) + "\n    connections:")
        out.append(block.rstrip())
        out.append("")

    for host in hosts:
        out.extend(render_device(plan, host, names[host.address]))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_crawled_device(entry: dict[str, Any], indent: str = "  ") -> list[str]:
    """One device block for a switch the crawl visited, from the manifest's record.

    Rendered from the record rather than from a plan, because the crawl
    already decided the proxy and the quirks by copying them from the device
    that named the switch; the block says where it came from so the file
    reads as a history.
    """
    lines = [f"{indent}{_scalar(str(entry['name']))}:"]
    reported = entry.get("reported_as") or ""
    lines.append(
        f"{indent}  # found by the crawl: named {reported + ' ' if reported else ''}by "
        f"{entry.get('via', '?')} on {entry.get('via_interface') or '?'}, hop {entry.get('depth', '?')}"
    )
    lines.append(f"{indent}  os: {entry['os']}")
    lines.append(f"{indent}  type: router")
    custom = entry.get("custom") or {}
    if custom.get("double_enable"):
        lines.append(f"{indent}  custom:")
        lines.append(f"{indent}    double_enable: true")
    lines.append(f"{indent}  connections:")
    lines.append(f"{indent}    cli:")
    lines.append(f"{indent}      protocol: ssh")
    lines.append(f"{indent}      ip: {entry['address']}")
    proxy = entry.get("proxy")
    if isinstance(proxy, list):
        lines.append(f"{indent}      proxy:")
        for hop in proxy:
            if isinstance(hop, dict):
                lines.append(f"{indent}        - device: {hop.get('device', '')}")
                if hop.get("command"):
                    lines.append(f"{indent}          command: {_quote(str(hop['command']))}")
            else:
                lines.append(f"{indent}        - {hop}")
    elif proxy:
        lines.append(f"{indent}      proxy: {proxy}")
    return lines


def append_crawled(path: Path | str, entries: Sequence[dict[str, Any]], backup: bool = True) -> list[str]:
    """Add the crawl's devices to the testbed, so finalize names them and the next run has them.

    Only a file whose last section is `devices:` — every file `init` writes
    — takes the blocks; anything else is left alone and the caller told, since
    appending under some other key would break the file. A device already in
    the file is skipped, and so is one finalize commented out, by its name or
    its address: appended again, it would come back live beside its own
    disabled block.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    loaded = yaml.safe_load(text) or {}
    if not isinstance(loaded, dict) or list(loaded)[-1:] != ["devices"]:
        raise TestbedError(
            f"{path} does not end with its devices: section, so the crawled devices "
            f"were not added to it; add them by hand from the manifest's crawl record"
        )
    present = set((loaded.get("devices") or {}).keys())
    disabled = disabled_devices(text)
    present |= set(disabled)
    disabled_addresses = {address for address in disabled.values() if address}
    added: list[str] = []
    blocks: list[str] = []
    for entry in entries:
        if entry["name"] in present or entry.get("address") in disabled_addresses:
            continue
        present.add(entry["name"])
        added.append(entry["name"])
        blocks.append("\n".join(render_crawled_device(entry)))
    if not added:
        return []
    if backup:
        keep_backup(path, text)
    path.write_text(text.rstrip("\n") + "\n\n" + "\n\n".join(blocks) + "\n", encoding="utf-8")
    log.info("added %d crawled device(s) to %s", len(added), path)
    return added


# The backups written since one_backup_each was entered: the backup kept for
# each testbed, by the testbed's resolved path. None outside it, where every
# write keeps its own.
_BACKED_UP: dict[Path, Path] | None = None


@contextmanager
def one_backup_each() -> Iterator[None]:
    """Within, each testbed's .bak is written once: the file as it was before.

    One command can write the testbed several times — `init --check` writes
    it and writes it again with what the logins proved — and each write kept
    the file it replaced as .bak. The operator's own file,
    the one worth keeping, was gone by the second write, and the .bak the
    first one announced held the file that command had just written. The
    command line runs every command inside this; entered again inside, it
    is the same scope, so a command can hold it for its own callers too.
    """
    global _BACKED_UP
    if _BACKED_UP is not None:
        yield
        return
    outer = _BACKED_UP
    _BACKED_UP = {}
    try:
        yield
    finally:
        _BACKED_UP = outer


def keep_backup(path: Path | str, text: str) -> Path:
    """Keep ``text``, the file about to be replaced, beside it. Returns the backup written.

    The backup is ``path``.bak, and a backup that is already there is never
    written over: the first one is the operator's own file, and a second
    `init --force` or `finalize` that replaced it would leave no copy of it
    anywhere. The next goes to ``path``.bak.1, then .bak.2, and so on; a
    backup that already holds exactly this text is the backup, and nothing
    is written. The caller prints the name returned.

    Inside :func:`one_backup_each`, a file already backed up there keeps the
    backup it has, which is the file as it was before the command began.
    """
    path = Path(path)
    key = path.resolve()
    if _BACKED_UP is not None and key in _BACKED_UP:
        return _BACKED_UP[key]
    first = path.with_suffix(path.suffix + ".bak")
    backup_path = first
    number = 0
    while backup_path.exists():
        try:
            if backup_path.read_text(encoding="utf-8") == text:
                break
        except (OSError, UnicodeError):
            pass
        number += 1
        backup_path = first.with_name(f"{first.name}.{number}")
    else:
        # A testbed names a network's devices and addresses: the copy is the
        # owner's to read, like everything else the Collector writes.
        private.write_text(backup_path, text)
    if _BACKED_UP is not None:
        _BACKED_UP[key] = backup_path
    log.info("previous %s kept as %s", path, backup_path)
    return backup_path


def write(plan: EstatePlan, path: Path | str, backup: bool = True) -> Path:
    """Write the testbed, keeping a backup of whatever was there before (:func:`keep_backup`).

    An engineer who runs `init` a second time over a file they had been editing
    by hand should lose nothing, and a backup costs a copy.
    """
    path = Path(path)
    if backup and path.is_file():
        keep_backup(path, path.read_text(encoding="utf-8"))
    private.write_text(path, render(plan))
    log.info("wrote %s (%d device(s))", path, len(plan.hosts))
    return path


# --------------------------------------------------------------------------
# Finalising, once the devices have answered
# --------------------------------------------------------------------------


# What a connect failure is evidence FOR. These are read off the error text the
# collector already assembled, which carries both the exception and the hint it
# derived from the SSH dialog — so finalize is reading a diagnosis, not
# re-deriving one. The collector's hint is matched by its whole phrase: the
# word "legacy" alone is just as likely to be a device's name.
LEGACY_SSH_EVIDENCE = (
    "unable to negotiate",
    "no matching key exchange",
    "no matching host key",
    "no matching cipher",
    "no matching mac",
    "no hostkey alg",
    "invalid key length",
    "under 1024 bits",
    "offering only legacy crypto",
)
DOUBLE_ENABLE_EVIDENCE = (
    "authorization failed",
    "invalid input detected",
    "not privileged",
)
# A failure that happened INSIDE the second enable is not evidence for a second
# enable: the device already had one and refused it. What it is evidence of
# depends on why — `% Invalid input` means the device has no `enable` at all,
# which is an IOS-XR box declared as IOS-XE; `bad secret` means the password.
# Either way, suggesting double_enable for it would be reading the symptom as
# the cause, and was.
SECOND_ENABLE_MARKERS = ("second enable", "secondenableerror")
OS_MISMATCH_MARKERS = ("login prompt is ios-xr", "login prompt is ios-xe", "set os:")


# What a failure suggests as its own fix, in the words of the comment that
# says so where the fix is not applied.
SUGGESTION_NOTES = {
    "legacy_ssh": "legacy SSH algorithms (ssh_options) may be what this device needs",
    "double_enable": "a second enable (custom: {double_enable: true}) may be what this device needs",
}


@dataclass
class Outcome:
    """What one run proved about one device in the testbed."""

    name: str
    answered: bool = False
    hostname: str = ""
    os: str = ""
    platform: str = ""
    software: str = ""
    error: str = ""
    suggests: str = ""  # "os", "legacy_ssh", "double_enable" or ""
    # The OS the login prompt proved, when it differs from what was declared.
    # The one correction that does not need the device to have answered: it
    # is precisely the device that could not answer, because of this.
    corrected_os: str = ""
    # The run logged in again as that OS and collected the device under it,
    # so the correction is already proven and there is nothing to collect again.
    reconnected: bool = False
    # The ssh_options the login needed: what the collector added, from the
    # device's own refusal, before the client and the device could talk at
    # all. Written into the block as the exact line, whether or not the
    # device then answered — the negotiation is settled either way.
    ssh_options: str = ""
    # The protocol the run reached the device over where it is not what the
    # block declares: telnet, after the ssh client refused the host key.
    protocol: str = ""
    # The run sent `enable` a second time to every device (`--double-enable`)
    # and this one, on a platform that has an enable, was collected that way.
    # Written into its block, so the next run needs no flag to do the same.
    double_enable: bool = False

    @property
    def renames_to(self) -> str:
        """The name this device should have, or "" to leave it alone.

        Only a device that answered can be renamed, and only to something that
        differs from what it is already called. A hostname that is a truncated
        prompt, or that collides with another device, is handled by the caller.
        """
        if not self.answered or not self.hostname:
            return ""
        wanted = safe_name(self.hostname)
        return wanted if wanted != self.name else ""


def _suggestion(error: str) -> str:
    """What a connect failure names as its own fix, or "".

    Order matters. An OS mismatch is named first because every other hint is
    downstream of it; a second-enable failure is excluded next because it
    carries the same words as the privilege problem it is not.
    """
    lowered = (error or "").lower()
    if any(marker in lowered for marker in OS_MISMATCH_MARKERS):
        return "os"
    if any(marker in lowered for marker in LEGACY_SSH_EVIDENCE):
        return "legacy_ssh"
    if any(marker in lowered for marker in SECOND_ENABLE_MARKERS):
        return ""
    if any(marker in lowered for marker in DOUBLE_ENABLE_EVIDENCE):
        return "double_enable"
    return ""


def _detected_os(entry: dict[str, Any], root: Path | None = None) -> str:
    """The OS the prompt proved, from the manifest or from the dialog on disk.

    The manifest field is what a current collection writes, empty where the
    prompt proved nothing; the collector read the dialog itself, and its
    answer stands. The fallback reads unicon's own log, which a snapshot
    taken before the field existed still points at — and which is usually
    still in /tmp when the engineer is looking at a failure that happened
    ten minutes ago.
    """
    if "detected_os" in entry:
        return str(entry.get("detected_os") or "").lower()
    from netstate.collector import connect_dialog_tail, detect_os

    path = str(entry.get("connect_log") or "")
    if path and root is not None and not Path(path).is_absolute():
        path = str(Path(root) / path)
    return detect_os(connect_dialog_tail(path))


# The failures that say nothing about the device: this machine (no ssh or
# telnet program), the run's own settings (telnet ruled out, a host key it
# would not accept with nobody to ask, no credential loaded), a defect of the
# Collector, or a run stopped before the device's turn.
NO_EVIDENCE_CAUSES = frozenset({
    "no-client", "no-credential", "host-key", "telnet-off", "internal", "interrupted", "testbed",
    # A key this machine could not read and pin, and what a jump host's own
    # client or the jump host itself stopped: not the device either.
    "host-key-unpinned", "host-key-jump", "jump-host",
})


def _read_with(manifest: dict[str, Any], name: str, key: str) -> Any:
    """A run setting as it was for the run that read this device: in a merge, that run's own."""
    source_id = (manifest.get("device_sources") or {}).get(name)
    for source in manifest.get("merged_from") or []:
        if isinstance(source, dict) and source_id and source.get("snapshot_id") == source_id and key in source:
            return source[key]
    return manifest.get(key)


def learn_outcomes(snapshot: Any) -> dict[str, Outcome]:
    """Read a finished snapshot for everything the testbed got wrong.

    Takes the snapshot rather than the manifest so it reads through whichever
    store the run landed in — the estate database or the files — without caring
    which.
    """
    outcomes: dict[str, Outcome] = {}
    manifest = getattr(snapshot, "manifest", None) or {}
    for name, entry in (snapshot.devices or {}).items():
        if entry.get("failure_kind") == NOT_ATTEMPTED or entry.get("failure_cause") in NO_EVIDENCE_CAUSES:
            # The run stopped logging in before this device's turn (its
            # credential had been refused elsewhere), or what stopped it was
            # this machine or the run's own settings. Nothing is known of the
            # device, so its block is left as it is, like that of a device
            # the run did not name. 0.5.0 commented out a device that only
            # this machine's missing ssh client had failed.
            continue
        # What the testbed declared, and what the device was collected as. They
        # differ only where the collector logged in again as the OS the login
        # proved; an entry without `declared_os` was collected as declared,
        # which is every entry written before that reconnect existed.
        collected_os = str(entry.get("os") or "").lower()
        declared_os = str(entry.get("declared_os") or collected_os).lower()
        # The snapshot already calls a device by the hostname it gave; the
        # testbed still calls it by its placeholder, and that is the block
        # this outcome has to find and rename.
        outcome = Outcome(name=str(entry.get("testbed_name") or name), error=str(entry.get("error") or ""))
        outcome.answered = snapshot.produced_data(name)
        outcome.ssh_options = str(entry.get("ssh_options") or "")
        outcome.protocol = str(entry.get("protocol") or "")
        if not outcome.answered:
            # Only here. The dialog of a device that answered is its whole
            # session, and a prompt near its end (the jump host's, on the
            # way out) is no evidence about the device.
            detected = _detected_os(entry, getattr(snapshot, "root", None))
            if detected and detected != declared_os:
                outcome.corrected_os = detected
                outcome.os = detected
            outcome.suggests = "os" if outcome.corrected_os else _suggestion(outcome.error)
            outcomes[outcome.name] = outcome
            continue

        outcome.hostname = _hostname_from(snapshot, name, collected_os)
        platform = platform_for(collected_os)
        if platform is not None:
            facts = platform.version(snapshot.state(name, VERSION_COMMAND))
            outcome.software = facts.software
            outcome.platform = facts.platform
        # The OS is not re-derived. A device that answered answered through the
        # allowlist for the OS it was collected as, so that is already proven
        # right — a wrong one fails at the parser, not here. Where that is not
        # the declaration, the declaration is what gets corrected.
        outcome.os = collected_os
        outcome.double_enable = bool(
            _read_with(manifest, name, "double_enable")
            and platform is not None and platform.has_enable
        )
        if collected_os != declared_os:
            outcome.corrected_os = collected_os
            outcome.reconnected = True
        outcomes[outcome.name] = outcome
        if name != outcome.name:
            # A merged snapshot keys a device by the hostname it gave and keeps
            # the placeholder beside it; a testbed an earlier finalize renamed
            # calls the block by that hostname. Reachable under both, so the
            # block is found whichever name it wears.
            outcomes.setdefault(name, outcome)
    return outcomes


def learn_newest_outcomes(snapshots: Any) -> dict[str, Outcome]:
    """What several runs prove, oldest first, the newest word on each device winning.

    A round of a few devices is the newest evidence about those few and
    nothing else: it replaces what an older run found about a device it
    holds, under every name the older run reached that device by, and
    leaves what the older run found about the rest. One run is read as
    :func:`learn_outcomes` reads it.
    """
    outcomes: dict[str, Outcome] = {}
    for snapshot in snapshots:
        newer = learn_outcomes(snapshot)
        held = set(newer) | {outcome.name for outcome in newer.values()}
        outcomes = {
            key: outcome for key, outcome in outcomes.items()
            if key not in held and outcome.name not in held
        }
        outcomes.update(newer)
    return outcomes


@dataclass
class FinalizeReport:
    """What finalize changed, for printing and for the tests to assert on."""

    renamed: dict[str, str] = field(default_factory=dict)
    platform_set: dict[str, str] = field(default_factory=dict)
    os_corrected: dict[str, str] = field(default_factory=dict)
    # The devices whose os: was a guess and proved right: the marker is gone.
    os_confirmed: list[str] = field(default_factory=list)
    # Of those, the devices the run already collected under the corrected OS.
    collected_as_corrected: list[str] = field(default_factory=list)
    disabled: dict[str, str] = field(default_factory=dict)
    ssh_options_added: list[str] = field(default_factory=list)
    # The devices whose block now carries the exact ssh_options the run
    # logged in with, and what they are.
    ssh_options_set: dict[str, str] = field(default_factory=dict)
    # Kept for callers of 0.5.0; finalize no longer writes a protocol (see
    # TELNET_FALLBACK_NOTE), so it stays empty.
    protocol_set: dict[str, str] = field(default_factory=dict)
    # The devices the run reached over telnet after SSH failed, whose block
    # now says so in a comment and still says ssh.
    telnet_noted: list[str] = field(default_factory=list)
    double_enable_added: list[str] = field(default_factory=list)
    # The devices that need double_enable and did not get it, because their
    # `custom:` is shared ("an alias", "an anchor") or in a form finalize
    # cannot extend; said, so the fix found is not lost. Not a change.
    double_enable_withheld: dict[str, str] = field(default_factory=dict)
    revived: list[str] = field(default_factory=list)
    # The devices left live with a comment naming the fix their failure
    # suggests ("legacy_ssh", "double_enable"), which was not applied.
    suggested: dict[str, str] = field(default_factory=dict)
    # The devices that failed and were left live, with why they failed:
    # their name line defines an anchor other devices refer to, and
    # commented out with it, those devices would no longer load.
    kept_for_anchor: dict[str, str] = field(default_factory=dict)
    unchanged: list[str] = field(default_factory=list)
    backup: Path | None = None
    # Whether the file was written: not on a dry run, and not where it
    # already said everything the run proved.
    written: bool = False

    @property
    def changed(self) -> int:
        return (
            len(self.renamed) + len(self.platform_set) + len(self.os_corrected) + len(self.os_confirmed)
            + len(self.disabled) + len(self.ssh_options_added) + len(self.ssh_options_set)
            + len(self.protocol_set) + len(self.telnet_noted) + len(self.double_enable_added)
            + len(self.revived)
            + len(self.kept_for_anchor) + len(self.suggested)
        )


# The `testbed:` section, whatever follows the colon.
_TESTBED_KEY = re.compile(r"^testbed\s*:")


def check_blocks(
    text: str, blocks: list[tuple[str, list[str], bool]], path: Path | str
) -> None:
    """Refuse to edit a file whose devices are not the blocks it was split into.

    A device written in a form the name line does not match — quoted, in
    flow style, an alias, a merge key — is not a block of its own: its lines
    join the device above, and disabling that one commented both out with
    nothing said. What YAML reads as the devices is compared with the live
    blocks, and any difference stops the edit before a line is written. A
    file YAML cannot read is not judged here; each edit's own check refuses
    to make it worse.
    """
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError:
        return
    devices = loaded.get("devices") if isinstance(loaded, dict) else None
    if not isinstance(devices, dict):
        return
    live = [name for name, _lines, disabled in blocks if not disabled]
    named = [str(name) for name in devices]
    unread = [name for name in named if name not in live]
    unread += [name for name in live if name not in named]
    if unread:
        raise TestbedError(
            f"{path} was left as it was: the device(s) {', '.join(unread)} are not "
            f"written one to a block as this edits them, the name alone at two spaces "
            f"of indent (an &anchor after it is fine) and its keys below it. Write "
            f"them that way and run this again"
        )


def _reason_of(lines: list[str]) -> str:
    """The reason a disabled block carries, if it kept one."""
    if lines and lines[0].startswith("  # reason:"):
        return lines[0][len("  # reason:"):].strip()
    return ""


def _revive(lines: list[str], rendered: list[str]) -> list[str]:
    """A disabled block uncommented, to follow the lines already rendered.

    A revived block is followed by one blank line. One commented out with
    the blank lines that were above it would open with more, and the gap
    would grow by a line each time the device is disabled and revived.
    """
    out = _uncomment(lines)
    if rendered and not rendered[-1].strip():
        while out and not out[0].strip():
            out.pop(0)
    return out


def _anchor_used_elsewhere(lines: list[str], blocks: list[tuple[str, list[str], bool]]) -> str:
    """The anchor this block's name line defines (`  R1: &xr`) if another block refers to it; "" if not.

    Any other block counts, a disabled one too: revived, it needs the anchor
    as much as a live one does.
    """
    named = next((match for match in map(_DEVICE_LINE.match, lines) if match), None)
    if named is None or not named["anchor"]:
        return ""
    reference = re.compile(r"\*" + re.escape(named["anchor"][1:]) + r"(?![^\s,\]}#])")
    for _name, other, _disabled in blocks:
        if other is not lines and any(reference.search(line) for line in other):
            return named["anchor"]
    return ""


def _note_under_name(block: list[str], note: str) -> None:
    """Put a note straight under the device's name, past any comment above it."""
    for position, line in enumerate(block):
        if _DEVICE_LINE.match(line):
            block.insert(position + 1, note)
            return


def _comment_out(lines: Iterable[str], reason: str) -> list[str]:
    """Turn a device block into commented-out text, with the reason above it.

    Commented out rather than deleted, on purpose. A device that did not answer
    today is usually a device that will answer once a firewall rule or a
    credential is fixed, and retyping its address is exactly the tedium this
    whole feature exists to remove.
    """
    out = [
        "  # --- NOT REACHED in the last collection; left here, disabled ---",
        f"  # reason: {reason}" if reason else "  # reason: unknown",
        f"  # Uncomment when it is fixed, and re-run `{COLLECT} --devices <name>`.",
    ]
    out.extend(_commented(line) for line in lines)
    return out


def _edit_block(
    lines: list[str], outcome: Outcome, report: FinalizeReport, new_name: str
) -> list[str]:
    """Apply one device's corrections to its block, in place, comments kept."""
    out: list[str] = []
    seen_platform = False
    just_corrected = False  # a fresh "corrected by" comment was written
    for line in lines:
        stripped = line.strip()
        named = _DEVICE_LINE.match(line)
        if named and new_name and new_name != outcome.name:
            # An anchor stays on the name: the devices that refer to it
            # would not load without it.
            anchor = f" {named['anchor']}" if named["anchor"] else ""
            out.append(f"  {_scalar(new_name)}:{anchor}")
            out.append(f"    # was {outcome.name} before the device gave its own hostname")
            report.renamed[outcome.name] = new_name
            continue
        if stripped.startswith("os:"):
            # The guess marker goes whether or not the value changed: it has
            # been confirmed, by a device answering through that allowlist or
            # by its prompt saying otherwise.
            declared_here = stripped.split("os:", 1)[1].split("#", 1)[0].strip()
            if outcome.corrected_os and outcome.corrected_os != declared_here:
                out.append(f"    os: {outcome.corrected_os}")
                out.append(
                    f"    # corrected by `{FINALIZE}`: the login prompt is "
                    f"{outcome.corrected_os}, not what was declared"
                )
                report.os_corrected[outcome.name] = outcome.corrected_os
                if outcome.reconnected:
                    report.collected_as_corrected.append(outcome.name)
                just_corrected = True
            elif outcome.corrected_os:
                # The file already says what the prompt said — corrected on an
                # earlier run, against a snapshot that still carries the old
                # declaration. Nothing to do, and nothing to claim.
                out.append(line)
            else:
                confirmed = f"    os: {outcome.os}" if outcome.os else line
                if confirmed != line and outcome.os == declared_here:
                    # Only the guess marker went: the file is rewritten for
                    # it, so it is counted and said like any other change.
                    report.os_confirmed.append(outcome.name)
                out.append(confirmed)
            continue
        if just_corrected and stripped.startswith(
            tuple(f"# corrected by {spelling}" for spelling in _FINALIZE_SPELLINGS)
        ):
            # A fresh one was just written above; the old one is not stacked.
            continue
        if stripped.startswith("platform:"):
            seen_platform = True
            declared_here = stripped.split("platform:", 1)[1].split("#", 1)[0].strip().strip("'\"")
            if outcome.platform and outcome.platform != declared_here:
                out.append(f"    platform: {outcome.platform}")
                report.platform_set[outcome.name] = outcome.platform
            else:
                # Already what show version said, as after an earlier
                # finalize: claimed as set, the run that wrote nothing
                # printed a correction table and never said it matched.
                out.append(line)
            continue
        out.append(line)

    if outcome.platform and not seen_platform:
        # Straight after `type: router`, which is where the hand-written files
        # put it, so a generated file and an edited one keep the same shape.
        for position, line in enumerate(out):
            if line.strip().startswith("type:"):
                out.insert(position + 1, f"    platform: {outcome.platform}")
                report.platform_set[outcome.name] = outcome.platform
                break
    corrected = platform_for(outcome.corrected_os)
    if corrected is not None and not corrected.has_enable:
        # double_enable is meaningless on a platform with no `enable`. It got
        # here as a fleet-wide answer for the OS this device was wrongly
        # declared as, and left in place it would fail the next run the same
        # way it failed this one.
        out = _without_double_enable(out)
    if outcome.answered:
        # It has answered now; what `init` said of its silence is history.
        out = [line for line in out if not line.strip().startswith(f"# {SILENT_NOTE}")]
    if outcome.software:
        # Replaced rather than appended, so finalising twice does not stack up
        # a version history nobody asked for in the middle of a testbed.
        out = [line for line in out if not line.strip().startswith("# software:")]
        for position, line in enumerate(out):
            if line.strip().startswith("platform:"):
                out.insert(position + 1, f"    # software: {outcome.software}")
                break
    if outcome.ssh_options:
        out, changed = _with_exact_ssh_options(out, outcome.ssh_options)
        if changed:
            report.ssh_options_set[outcome.name] = outcome.ssh_options
    if outcome.protocol:
        out, changed = with_telnet_note(out, outcome.protocol)
        if changed:
            report.telnet_noted.append(outcome.name)
    if outcome.double_enable:
        out, changed, withheld = _with_double_enable(
            out, "the run that collected it sent `enable` a second time (--double-enable)"
        )
        if changed:
            report.double_enable_added.append(outcome.name)
        elif withheld:
            report.double_enable_withheld[outcome.name] = withheld
    return out


def finalize(
    testbed_path: Path | str,
    snapshot: Any,
    apply_suggestions: bool = True,
    backup: bool = True,
    write_file: bool = True,
    disable_unreached: bool = True,
) -> FinalizeReport:
    """Correct a testbed in place from what a collection proved.

    Five things happen and nothing else:

    * a device that gave a hostname is renamed to it;
    * `platform:` is set from `show version`, and the software version recorded
      as a comment beside it;
    * `os:` is set to what the login proved, where that is not what was
      declared — on a device the run could not collect because of it, which
      stays live, and on one the run collected after logging in again as that
      OS — and a `double_enable` the new platform has no use for is dropped;
    * a device that did not answer is commented out with the reason;
    * where the failure names its own fix — legacy SSH algorithms, a second
      enable — that fix is added to the commented-out block, so uncommenting it
      is the whole repair.

    And what the login itself proved is written where it was needed: the
    exact `ssh_options` the run added before the device would negotiate, the
    protocol and port it was reached over where that is not what the block
    says, and `double_enable` on the devices a run with `--double-enable`
    collected.

    Nothing is deleted, and the previous file is kept as `.bak`. This is the
    step that turns "the testbed is nearly right" into "the testbed is right",
    and it is worth running after every collection, not just the first.

    ``snapshot`` may be a list of runs, oldest first: each newer run's word on
    a device it holds wins (:func:`learn_newest_outcomes`), and the file is
    still checked, backed up and written once, as for one run.

    ``disable_unreached=False`` leaves a device that did not answer live:
    the fix its failure names is still written into its block, and the block
    is not commented out. It is what `collect` asks for when it corrects the
    testbed by itself after a run, so that the next run, or a retry of the
    failures, still finds the device.

    ``write_file=False`` works out every change and writes nothing — what
    `--dry-run` needs. It is a separate flag rather than a write-then-restore
    in the caller because a restore is not a dry run: a process that dies in
    between has modified the file it promised not to touch.
    """
    testbed_path = Path(testbed_path)
    text = testbed_path.read_text(encoding="utf-8")
    runs = snapshot if isinstance(snapshot, (list, tuple)) else [snapshot]
    outcomes = learn_newest_outcomes(runs)
    report = FinalizeReport()

    preamble, blocks, trailer = _split_blocks(text)
    if not blocks:
        raise TestbedError(
            f"{testbed_path} has no `devices:` section this can edit. "
            f"A testbed written by `{INIT}` always has one."
        )
    check_blocks(text, blocks, testbed_path)

    # Names are resolved against the whole file first: renaming A to B while B
    # already exists would produce a testbed with two B's, and pyATS drops one
    # of them without saying which.
    taken = {name for name, _, _ in blocks}
    renames: dict[str, str] = {}
    for name, _, _ in blocks:
        outcome = outcomes.get(name)
        wanted = outcome.renames_to if outcome else ""
        if not wanted or wanted in taken:
            continue
        renames[name] = wanted
        taken.discard(name)
        taken.add(wanted)

    # The names the live blocks are written under. A disabled block is not
    # revived under one of them: a device the crawl visited again after
    # finalize disabled it has a live block and a commented one under the
    # same name, and bringing both back would write the key twice.
    live = {renames.get(name, name) for name, _, disabled in blocks if not disabled}

    rendered: list[str] = list(preamble)
    for name, lines, disabled in blocks:
        outcome = outcomes.get(name)
        if disabled:
            revived_as = renames.get(name, name)
            if outcome is not None and revived_as in live:
                # Its twin is live under that name; this one stays as it was.
                rendered.extend(_comment_out(_uncomment(lines), _reason_of(lines)))
                continue
            if outcome is not None and (outcome.answered or outcome.corrected_os):
                live.add(revived_as)  # revived below, so the name is taken
            if outcome is not None and outcome.answered:
                # Disabled by an earlier finalize, and the run being read has
                # its answer — a retry got in, or a merge carried an earlier
                # read forward. A device that answered is not dead: brought
                # back live, renamed and corrected like any other.
                block = _edit_block(_revive(lines, rendered), outcome, report, renames.get(name, ""))
                rendered.extend(block)
                rendered.append("")
                report.revived.append(name)
                continue
            if outcome is not None and outcome.corrected_os:
                # Disabled by an earlier finalize for a failure whose cause is
                # now known: the declaration. Brought back, corrected, live.
                block = _edit_block(_revive(lines, rendered), outcome, report, "")
                _note_under_name(block, f"    # revived by `{FINALIZE}`: os: was wrong; collect again")
                rendered.extend(block)
                rendered.append("")
                report.revived.append(name)
                continue
            # No new evidence. Left exactly as it was, banner and all.
            rendered.extend(_comment_out(_uncomment(lines), _reason_of(lines)))
            continue
        if outcome is None:
            # In the testbed, not in the run: a jump host, or a device excluded
            # with --devices. Neither is evidence of anything, so it is left
            # exactly as it is.
            rendered.extend(lines)
            continue
        if not outcome.answered and outcome.corrected_os:
            # The failure was the declaration, and the declaration is now
            # fixed. Commenting the device out would make the engineer undo
            # the one edit that makes it work; it stays live, and says why.
            block = _edit_block(lines, outcome, report, "")
            if not any("collect again" in line for line in block):
                # Once. A device corrected on an earlier run and not yet
                # collected already says so.
                _note_under_name(block, "    # not collected yet — os: was wrong; collect again")
            rendered.extend(block)
            continue
        if not outcome.answered:
            repair = lines
            if outcome.protocol:
                repair, changed = with_telnet_note(lines, outcome.protocol)
                if changed:
                    report.telnet_noted.append(name)
            elif outcome.ssh_options:
                # The run already found the algorithms; what refused the
                # login came after them. The exact line goes in, live inside
                # the dead block, so reviving the device is one edit.
                repair, changed = _with_exact_ssh_options(lines, outcome.ssh_options)
                if changed:
                    report.ssh_options_set[name] = outcome.ssh_options
            elif apply_suggestions and outcome.suggests == "legacy_ssh":
                repair, changed = _with_ssh_options(lines)
                if changed:
                    report.ssh_options_added.append(name)
            elif apply_suggestions and outcome.suggests == "double_enable":
                repair, changed, withheld = _with_double_enable(lines)
                if changed:
                    report.double_enable_added.append(name)
                elif withheld:
                    report.double_enable_withheld[name] = withheld
            if not disable_unreached:
                if not apply_suggestions and outcome.suggests in SUGGESTION_NOTES and repair == lines:
                    # A fix the failure only suggests is said, not applied:
                    # nothing proved it, and the run may have been told not
                    # to use it. Once, however many runs suggest it.
                    note = f"    # suggested by the last run, not applied: {SUGGESTION_NOTES[outcome.suggests]}"
                    if not any(line.strip() == note.strip() for line in lines):
                        repair = list(lines)
                        _note_under_name(repair, note)
                        report.suggested[name] = outcome.suggests
                rendered.extend(repair)
                if repair == lines:
                    report.unchanged.append(name)
                continue
            anchor = _anchor_used_elsewhere(lines, blocks)
            if anchor:
                # Commented out, its anchor goes with it, the devices that
                # merge it no longer load, and every other correction in
                # the file was refused for as long as this one was down.
                # Left live instead, saying it failed; once, however many
                # runs it stays down.
                reason = " ".join(str(outcome.error or "unknown").split())
                kept = [
                    line for line in repair
                    if not (line.strip().startswith("# not collected —") and "kept live" in line)
                ]
                _note_under_name(
                    kept, f"    # not collected — {reason}; kept live: other devices use its anchor {anchor}"
                )
                if kept != repair:
                    report.kept_for_anchor[name] = outcome.error
                rendered.extend(kept)
                continue
            rendered.extend(_comment_out(repair, outcome.error))
            report.disabled[name] = outcome.error
            continue
        before = report.changed
        rendered.extend(_edit_block(lines, outcome, report, renames.get(name, "")))
        if report.changed == before:
            report.unchanged.append(name)

    if trailer:
        rendered.extend(trailer)
    new_text = "\n".join(rendered).rstrip() + "\n"
    if _refers_to_legacy_anchor(new_text) and not _defines_legacy_anchor(new_text):
        try:
            new_text = _with_legacy_anchor(new_text)
        except TestbedError as exc:
            raise TestbedError(f"{testbed_path} was left as it was: {exc}") from exc
    problem = _yaml_problem(new_text)
    if problem and not _yaml_problem(text):
        # Every edit above is meant to keep the file loading. Should one not,
        # the testbed that worked is kept as it is, rather than replaced by
        # one the next collection cannot read.
        raise TestbedError(
            f"the corrected {testbed_path} would not load ({problem}), so it was "
            f"left as it was"
        )

    if not write_file:
        log.info("%s: %d change(s) found; nothing written", testbed_path, report.changed)
        return report
    if new_text == text:
        # Written anyway, the unchanged file replaced its .bak, and a second
        # finalize lost the file as it was before the first.
        log.info("%s already matches the run(s); nothing written", testbed_path)
        return report
    if backup:
        report.backup = keep_backup(testbed_path, text)
    testbed_path.write_text(new_text, encoding="utf-8")
    report.written = True
    log.info("finalised %s: %d change(s)", testbed_path, report.changed)
    return report


def _with_ssh_options(lines: list[str]) -> tuple[list[str], bool]:
    """Add `ssh_options: *legacy_ssh` under this device's connection.

    Returns the lines and whether anything was added, so the report can say
    what happened rather than what was attempted. A block that already carries
    the option is left alone and reported as such.
    """
    # The key itself, not the word: a comment that mentions ssh_options, such
    # as the previous device's trailing note, is not the option.
    if any(line.strip().startswith("ssh_options:") for line in lines):
        return lines, False
    out = list(lines)
    for position, line in enumerate(out):
        if line.strip().startswith("ip:"):
            out.insert(position + 1, "        ssh_options: *legacy_ssh")
            out.insert(
                position + 1,
                f"        # added by `{FINALIZE}`: this device refused every "
                f"modern algorithm",
            )
            return out, True
    return out, False


def _with_exact_ssh_options(lines: list[str], options: str) -> tuple[list[str], bool]:
    """Set this device's `ssh_options` to the line the run logged in with.

    A line already there — the fleet anchor, an earlier run's answer — is
    replaced, because what the device accepted this time is the evidence;
    one that already says the same is left alone, so finalising twice
    changes nothing. Returns the lines and whether anything changed.
    """
    wanted = f'        ssh_options: "{options}"'
    out = list(lines)
    for position, line in enumerate(out):
        if line.strip().startswith("ssh_options:") and not line.strip().startswith("#"):
            if line == wanted:
                return lines, False
            out[position] = wanted
            return out, True
    for position, line in enumerate(out):
        if line.strip().startswith("ip:"):
            out.insert(position + 1, wanted)
            out.insert(
                position + 1,
                f"        # added by `{FINALIZE}`: the login needed these "
                f"algorithms, and no others were re-enabled",
            )
            return out, True
    return out, False


# Written under a device the run reached over telnet after SSH failed. The
# block keeps saying ssh: 0.5.0 rewrote it to `protocol: telnet` here, and a
# fallback once taken, for a busy VTY or a reset port, was then taken for
# good, with SSH never tried again.
TELNET_FALLBACK_NOTE = (
    "# the last run reached this device over telnet, in clear, after SSH failed; "
    "the next run tries SSH first. Write `protocol: telnet` here only if telnet is how it must be reached"
)


def with_telnet_note(lines: list[str], protocol: str) -> tuple[list[str], bool]:
    """Say under the connection that the run reached the device over telnet; change nothing else.

    A block that already says `protocol: telnet`, or already carries the
    note, is left alone. Its `ssh_options` stay: SSH is tried first again.
    ``lines`` are one device's block of the testbed; returns the block and
    whether it changed. Public, and part of the contract DiscoNet's
    finalize writes the note by (README, "For DiscoNet").
    """
    if protocol != TELNET:
        return lines, False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            if stripped.startswith(TELNET_FALLBACK_NOTE[:60]):
                return lines, False
            continue
        if stripped.startswith("protocol:"):
            declared = stripped.split("protocol:", 1)[1].split("#", 1)[0].strip()
            if declared == TELNET:
                return lines, False
    out = list(lines)
    for position, line in enumerate(out):
        # Above `ip:`, not below it: a comment that ends a block is read as
        # the head of the next one.
        if line.strip().startswith("ip:"):
            out.insert(position, f"        {TELNET_FALLBACK_NOTE}")
            return out, True
    return out, False


# 0.5.1's private name, kept for one minor release (removed in 0.6.0).
_with_telnet_note = with_telnet_note


def _with_double_enable(
    lines: list[str], why: str = "this device logged in and stayed unprivileged"
) -> tuple[list[str], bool, str]:
    """Add `custom: {double_enable: true}` to this device.

    Under the device's own `custom:` where it has one: a second `custom:`
    key is a duplicate, and YAML keeps only the last, so the settings under
    the first were lost. A `custom:` written in a form this cannot extend is
    left alone rather than doubled, and the third value says what it is
    written as ("an alias", "an anchor"), so the report can say the fix was
    found and is the engineer's to make. An alias is not rewritten as a
    merge (`<<: *site`): that is a change to the file's meaning, not a
    correction of it.
    """
    if any("double_enable" in line for line in lines):
        return lines, False, ""
    note = f"# added by `{FINALIZE}`: {why}"
    at = next((index for index, line in enumerate(lines) if line.strip().startswith("connections:")), None)
    if at is None:
        return lines, False, ""
    # The device's keys are indented as its `connections:` is.
    keys = lines[at][: len(lines[at]) - len(lines[at].lstrip())]
    out = list(lines)
    for position, line in enumerate(out):
        code = _code(line).rstrip()
        if not code.startswith(f"{keys}custom:"):
            continue
        value = code.split(":", 1)[1].strip()
        comment = line[len(_code(line)):]
        if not value:
            # Indented as the entries already under it, or two past the key.
            children = next(
                (entry for entry in out[position + 1:] if _code(entry).strip()), ""
            )
            indent = children[: len(children) - len(children.lstrip())]
            if len(indent) <= len(keys):
                indent = keys + "  "
            out[position + 1:position + 1] = [f"{indent}{note}", f"{indent}double_enable: true"]
            return out, True, ""
        if value.startswith("{") and value.endswith("}"):
            entries = value[1:-1].strip()
            entries = f"{entries}, double_enable: true" if entries else "double_enable: true"
            out[position] = f"{keys}custom: {{{entries}}}" + (f"   {comment}" if comment else "")
            out.insert(position, f"{keys}{note}")
            return out, True, ""
        if value.startswith("*"):
            return lines, False, "an alias"
        if value.startswith("&"):
            return lines, False, "an anchor"
        return lines, False, "written in a form finalize cannot extend"
    out[at:at] = [f"{keys}custom:", f"{keys}  {note}", f"{keys}  double_enable: true"]
    return out, True, ""


def _without_double_enable(lines: list[str]) -> list[str]:
    """Remove `double_enable` and the comment that explains it.

    The `custom:` key goes too when nothing else is left under it: an empty
    mapping is valid YAML and an odd thing to leave in a file.
    """
    out: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.strip() == "custom:":
            block = [line]
            index += 1
            while index < len(lines) and (
                lines[index].startswith("      ") or not lines[index].strip()
            ):
                block.append(lines[index])
                index += 1
            kept = [
                entry for entry in block[1:]
                if entry.strip() and not entry.strip().startswith("#")
                and "double_enable" not in entry
            ]
            if kept:
                out.append(block[0])
                out.extend(
                    entry for entry in block[1:]
                    if "double_enable" not in entry
                    and not (entry.strip().startswith("#") and "enable" in entry.lower())
                )
            continue
        out.append(line)
        index += 1
    return out


def _code(line: str) -> str:
    """The part of a line YAML reads: everything before a comment."""
    return line.split("#", 1)[0]


def _refers_to_legacy_anchor(text: str) -> bool:
    """Whether any device block, live or disabled, refers to `*legacy_ssh`.

    A disabled block is read as it will be once uncommented, because that is
    the whole repair finalize promises. A comment explaining the alias, as
    testbed.example.yaml has, refers to nothing.
    """
    _preamble, blocks, _trailer = _split_blocks(text)
    return any(
        "*legacy_ssh" in _code(line)
        for _name, lines, disabled in blocks
        for line in (_uncomment(lines) if disabled else lines)
    )


def _defines_legacy_anchor(text: str) -> bool:
    """Whether the file defines `&legacy_ssh` where YAML will read it.

    testbed.example.yaml ships the anchor commented out, and a comment
    defines nothing; a second live definition would be refused as firmly
    as a missing one.
    """
    return any("&legacy_ssh" in _code(line) for line in text.splitlines())


def _with_legacy_anchor(text: str) -> str:
    """Define the legacy SSH anchor, because something now refers to it.

    An alias with no anchor is not a warning in YAML, it is a parse error, so a
    file that gained `*legacy_ssh` has to gain `&legacy_ssh` in the same edit.
    It goes under `testbed:`, and a file without that section gains one: put
    in front of `devices:`, it landed under whatever section came before, or
    indented above the first key, and the file stopped parsing.
    """
    anchor = [CUSTOM_HEAD, *LEGACY_BLOCK.format(options=LEGACY_SSH_OPTIONS, count=1).rstrip().splitlines()]
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if _TESTBED_KEY.match(line)), None)
    if start is None:
        devices = next((i for i, line in enumerate(lines) if _DEVICES_KEY.match(line)), 0)
        lines[devices:devices] = ["testbed:", *anchor, ""]
        return "\n".join(lines) + "\n"
    end = next(
        (i for i in range(start + 1, len(lines)) if _TOP_LEVEL_KEY.match(lines[i])), len(lines)
    )
    for position in range(start + 1, end):
        # Only the testbed-level block, two spaces in. A device's own `custom:`
        # sits four spaces in, and an anchor put under it lands at the wrong
        # depth and stops the file parsing. The key is read as YAML reads it,
        # past a comment after it: matched as the bare line, `  custom:  # note`
        # was not it, a second `custom:` was appended, and YAML kept only that
        # one, so every fleet-wide setting under the first was lost.
        code = _code(lines[position]).rstrip()
        if not code.startswith("  custom:"):
            continue
        anchor_line = f"    legacy_ssh: &legacy_ssh \"{LEGACY_SSH_OPTIONS}\""
        value = code.split(":", 1)[1].strip()
        if not value:
            lines.insert(position + 1, anchor_line)
            return "\n".join(lines) + "\n"
        entries = _flow_entries(value)
        if entries is None:
            raise TestbedError(
                f"its testbed-level `custom:` is written as `{value}`, which finalize "
                f"cannot add the legacy_ssh anchor to without changing what it means. "
                f"Write it as a block, one `key: value` per line under `custom:`, "
                f"and finalize again"
            )
        # Rewritten in place as a block, its own entries kept and the anchor
        # first, as it goes under a block `custom:`.
        comment = lines[position][len(_code(lines[position])):]
        lines[position:position + 1] = [
            "  custom:" + (f"   {comment}" if comment else ""),
            anchor_line,
            *(f"    {entry}" for entry in entries),
        ]
        return "\n".join(lines) + "\n"
    # After the section's last line of its own, so the blank lines and
    # comments leading into the next section stay where they are.
    last = start
    for position in range(start + 1, end):
        if lines[position].startswith(" ") and lines[position].strip():
            last = position
    lines[last + 1:last + 1] = anchor
    return "\n".join(lines) + "\n"


def _flow_entries(value: str) -> list[str] | None:
    """The entries of a one-line flow mapping, `{a: 1, b: [x, y]}`, as block lines.

    None for anything else: an alias or an anchor, whose mapping other keys
    share; a mapping that runs on to the next line; an entry that does not
    read the same on a line of its own. Each of those is a form finalize
    cannot rewrite without the risk of changing what the file means, and the
    rewrite is checked by loading both forms rather than trusted.
    """
    if not (value.startswith("{") and value.endswith("}")):
        return None
    entries: list[str] = []
    depth, quote, current = 0, "", ""
    for character in value[1:-1]:
        if quote:
            quote = "" if character == quote else quote
        elif character in "'\"":
            quote = character
        elif character in "{[":
            depth += 1
        elif character in "}]":
            depth -= 1
        elif character == "," and depth == 0:
            entries.append(current.strip())
            current = ""
            continue
        current += character
    if current.strip():
        entries.append(current.strip())
    if quote or depth or not all(entries):
        return None
    try:
        inline = yaml.safe_load(f"custom: {value}")
        lines = "".join(f"  {entry}\n" for entry in entries)
        block = yaml.safe_load(f"custom:\n{lines}" if entries else "custom: {}")
    except yaml.YAMLError:
        return None
    return entries if inline == block and isinstance(inline.get("custom"), dict) else None


class _OneKeyOnceLoader(yaml.SafeLoader):
    """A SafeLoader that refuses a mapping holding one key twice.

    YAML keeps the last of two equal keys and says nothing, so a testbed
    with a second `custom:` loads, and loses every setting under the first.
    That is the fault finalize most needs to see in its own output. The
    check runs over the parsed nodes before anything is built: a merge key
    (`<<: *site`) is not a key of its own, and an entry that overrides what
    it merges is what a merge is for.
    """

    def construct_document(self, node: yaml.Node) -> Any:
        seen: set[int] = set()
        pending = [node]
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, yaml.MappingNode):
                keys: set[tuple[str, str]] = set()
                for key, value in current.value:
                    pending.extend((key, value))
                    if not isinstance(key, yaml.ScalarNode) or key.tag == "tag:yaml.org,2002:merge":
                        continue
                    if (key.tag, key.value) in keys:
                        raise yaml.constructor.ConstructorError(
                            None, None,
                            f"the key {key.value!r} is given twice in one mapping (line "
                            f"{key.start_mark.line + 1}), and YAML would keep only the last",
                            key.start_mark,
                        )
                    keys.add((key.tag, key.value))
            elif isinstance(current, yaml.SequenceNode):
                pending.extend(current.value)
        return super().construct_document(node)


def _yaml_problem(text: str) -> str:
    """Why YAML cannot read the text, as the next collection will need to, or "".

    A key given twice is a problem too, though YAML itself would load it.
    """
    try:
        yaml.load(text, Loader=_OneKeyOnceLoader)
    except yaml.YAMLError as exc:
        return str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return ""


# --------------------------------------------------------------------------
# Finalising from the last run, as one call
# --------------------------------------------------------------------------


@dataclass
class FinalizedRun:
    """What :func:`finalize_run` read and did."""

    testbed: Path
    # Every run read, oldest first; the newest word on a device wins.
    snapshots: list[Path]
    report: FinalizeReport

    @property
    def snapshot(self) -> Path:
        """The newest run read."""
        return self.snapshots[-1]


_UNDATED = datetime.min.replace(tzinfo=UTC)


def _instant(raw: str) -> datetime:
    """When a manifest says its run was made; undated sorts before every date."""
    try:
        parsed = datetime.fromisoformat((raw or "").strip())
    except ValueError:
        return _UNDATED
    # A naive timestamp is read as UTC, which is what `collect` writes.
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _runs_by_kind(base_dir: Path | str) -> tuple[list[tuple[Any, Path]], ...]:
    """Every run under ``base_dir`` as (whole, cut short, the rest), each keyed by when it was collected."""
    import json

    from netstate import store

    whole: list[tuple[Any, Path]] = []
    cut_short: list[tuple[Any, Path]] = []
    rest: list[tuple[Any, Path]] = []
    for directory in store.iter_snapshot_dirs(base_dir):
        try:
            manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Unreadable is not whole, but it is still a run: chosen when it
            # is all there is, it says what is wrong with it when it is read.
            manifest = None
        if not isinstance(manifest, dict):
            rest.append(((_UNDATED, False, directory.name), directory))
            continue
        key = (
            _instant(str(manifest.get("created_at") or "")),
            str(manifest.get("snapshot_id") or directory.name) == directory.name,
            directory.name,
        )
        if manifest.get("partial"):
            # A targeted re-collect read a command or two and nothing else:
            # never the estate, never a run finalize applies by itself. It
            # is read where it is named, by --snapshot.
            continue
        if manifest.get("retry_of") or manifest.get("devices_not_requested"):
            rest.append((key, directory))
        elif store.cut_short(manifest):
            cut_short.append((key, directory))
        else:
            whole.append((key, directory))
    return whole, cut_short, rest


def runs_to_finalize(base_dir: Path | str) -> list[Path]:
    """The runs a `finalize` with no --snapshot applies, oldest first.

    The newest run of the whole testbed, and every run collected after it.
    finalize corrects only the devices a run holds, so a later `collect
    --devices r5,r6` is the newest word on those two and nothing else: read
    alone, it left unapplied everything the whole run had proved about the
    rest. Applied in the order they were collected, the newer run's word on
    a device both hold wins, and what only the older one read is kept.
    Applying them again changes nothing. Where no run was of the whole
    testbed, the newest that was cut short stands in, and failing that the
    newest of any kind.
    """
    whole, cut_short, rest = _runs_by_kind(base_dir)
    estate = whole or cut_short or rest
    if not estate:
        return []
    first = max(estate, key=lambda run: run[0])
    newer = sorted((run for run in whole + cut_short + rest if run[0] > first[0]), key=lambda run: run[0])
    return [first[1]] + [directory for _key, directory in newer]


def newest_run(base_dir: Path | str) -> Path | None:
    """The newest run :func:`runs_to_finalize` would read, or None where there is none."""
    runs = runs_to_finalize(base_dir)
    return runs[-1] if runs else None


def _load_run(root: Path) -> Any:
    """One collect run, read from its directory, with what is wrong with it said in this command's words."""
    import json

    from netstate.collector import CollectionError, Snapshot

    manifest = Path(root) / "manifest.json"
    if not manifest.is_file():
        raise TestbedError(
            f"{root} is not a collect run (it has no manifest.json). Point --snapshot at a "
            f"directory `{COLLECT}` wrote."
        )
    try:
        json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise TestbedError(f"{manifest} cannot be read as a run's manifest: {exc}") from exc
    try:
        return Snapshot.load(root)
    except CollectionError as exc:
        raise TestbedError(str(exc)) from None


def finalize_run(
    testbed_path: Path | str | None = None,
    snapshot: Path | str | None = None,
    base_dir: Path | str = "snapshots",
    apply_suggestions: bool = True,
    backup: bool = True,
    write_file: bool = True,
    disable_unreached: bool = True,
) -> FinalizedRun:
    """Correct a testbed from the collect runs on disk: `disconet-collector finalize`.

    ``snapshot`` is one run's directory, and only it is read. Without it the
    runs are the ones :func:`runs_to_finalize` gives for ``base_dir``: the
    newest run of the whole testbed and every run after it, so a later run
    of a few devices does not hide what the whole one proved.
    ``testbed_path`` is by default the testbed the newest of them names. A
    function, so that whatever ran the collection can call it straight
    after: pass the snapshot directory `run_collect` wrote and the testbed
    it was given.

    Raises :class:`TestbedError` where there is no run or no testbed to read,
    and whatever :func:`finalize` raises. The previous file is kept as a
    backup that no later run overwrites (:func:`keep_backup`).
    """
    roots = [Path(snapshot)] if snapshot else runs_to_finalize(base_dir)
    if not roots:
        raise TestbedError(
            f"nothing under {base_dir} looks like a collect run. Pass --snapshot, or collect first."
        )
    runs: list[Any] = []
    try:
        for root in roots:
            runs.append(_load_run(root))
        named = testbed_path or (runs[-1].manifest or {}).get("testbed")
        if not named:
            raise TestbedError(f"{roots[-1]} does not name the testbed it was collected from. Pass --testbed.")
        path = Path(named)
        if not path.is_file():
            raise TestbedError(
                f"{path}, the testbed {'given' if testbed_path else 'the run names'}, is not there. "
                f"Pass --testbed."
            )
        report = finalize(
            path, runs, apply_suggestions=apply_suggestions, backup=backup, write_file=write_file,
            disable_unreached=disable_unreached,
        )
    finally:
        for run in runs:
            run.close()
    return FinalizedRun(testbed=path, snapshots=roots, report=report)


def report_lines(report: FinalizeReport) -> list[str]:
    """What finalize changed, one line each, for whoever prints it."""
    lines: list[str] = []
    for old, new in sorted(report.renamed.items()):
        lines.append(f"renamed    {old} -> {new}")
    for name, os_name in sorted(report.os_corrected.items()):
        how = " (the run already collected it as that)" if name in report.collected_as_corrected else \
            "; collect it again"
        lines.append(f"os         {name}: corrected to {os_name}{how}")
    for name in sorted(report.os_confirmed):
        lines.append(f"os         {name}: the guess was right; its marker is removed")
    for name, platform in sorted(report.platform_set.items()):
        lines.append(f"platform   {name}: {platform}")
    for name in sorted(report.telnet_noted):
        lines.append(
            f"telnet     {name}: reached over telnet, in clear, after SSH failed; the block still "
            f"says ssh. Write `protocol: telnet` by hand only if that is how it must be reached"
        )
    for name in sorted(report.ssh_options_set):
        lines.append(f"ssh        {name}: the ssh_options the login needed")
    for name in sorted(report.ssh_options_added):
        lines.append(f"ssh        {name}: legacy algorithms added to its disabled block")
    for name in sorted(report.double_enable_added):
        lines.append(f"enable     {name}: double_enable added")
    for name, form in sorted(report.double_enable_withheld.items()):
        lines.append(
            f"enable     {name}: needs double_enable, not written: its custom: is {form}. Add it by hand"
        )
    for name in sorted(report.revived):
        lines.append(f"revived    {name}: brought back from its disabled block")
    for name, what in sorted(report.suggested.items()):
        lines.append(f"suggested  {name}: {SUGGESTION_NOTES.get(what, what)}; written as a comment, not applied")
    for name, reason in sorted(report.disabled.items()):
        lines.append(f"disabled   {name}: not reached ({' '.join(str(reason or 'unknown').split())[:160]})")
    for name, reason in sorted(report.kept_for_anchor.items()):
        lines.append(
            f"kept live  {name}: not reached ({' '.join(str(reason or 'unknown').split())[:160]}); "
            f"other devices use its anchor"
        )
    return lines
