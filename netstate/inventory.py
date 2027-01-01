"""Where the list of management addresses comes from.

Two ways in, because engineers arrive with one of two things:

* **A list.** A text file, a CSV, or the spreadsheet somebody in operations
  maintains. :func:`read_hosts` takes any of them and returns addresses, with
  names and platforms where the file happens to carry them.
* **A subnet.** No list, but everyone knows the management range.
  :func:`sweep` walks it and reports which addresses answer on TCP/22.

The spreadsheet reader is written against ``zipfile`` and ``xml.etree`` rather
than openpyxl. An .xlsx file is a zip of XML, reading a column out of one is
forty lines, and the alternative is a dependency that would have to be carried
into a packaged Windows build for the sake of those forty lines.

The sweep is TCP/22, then TCP/23 for the addresses 22 left silent. ICMP needs a
raw socket — root on Linux, a different binary with different output on
Windows — and is filtered far more often than 22 is on a management network. A
device that answers 22 is a device the Collector can try to log in to, which is
the only question being asked here; one that answers only 23 is an older device
still reached by telnet, and it is written into the testbed as one rather than
left out of the estate.

:func:`survey` is what `disconet-collector init` runs: the same two ports
asked of every address, the ones a file listed as much as the ones a subnet
holds, with what did not answer told apart as refused or timed out. No size is
refused. A large range takes as long as it takes, and the caller says how
many addresses will be asked before the first one is.

Moved here from DiscoNet (`disconet/inventory.py`), where the sweep was held
to a /22, four subnets and two thousand addresses, and a listed address was
written as ssh without being asked.
"""

from __future__ import annotations

import csv
import ipaddress
import logging
import re
import xml.etree.ElementTree as ElementTree
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from types import MappingProxyType
from typing import Any

from netstate.collector import RedactingFilter
from netstate.platforms import hint_from_banner, platform_for
from netstate.probe import (
    DEFAULT_SWEEP_TIMEOUT,
    ERROR,
    OPEN,
    REFUSED,
    SSH_PORT,
    TELNET,
    TELNET_PORT,
    TIMED_OUT,
    UNREACHABLE,
    probe_outcome,
)

log = logging.getLogger(__name__)
# A warning here can quote a row of the operator's own file. Held to the
# redaction the engine's loggers are held to (collector.LOGGERS), attached
# here so the engine's own file is not edited for a module it does not use.
log.addFilter(RedactingFilter())


DEFAULT_SWEEP_WORKERS = 64

# A hostname as it appears in an operator's list: `site-a_pe_1`, `EDGE1`,
# `core-pe-1`. Letters, digits, dot, dash, underscore — and it must contain a
# letter, so an address is never mistaken for a name.
HOSTNAME = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9._-]{1,63}$")


class InventoryError(RuntimeError):
    """The file or subnet could not be turned into a list of addresses."""


@dataclass
class Host:
    """One management address, and whatever else is known about it.

    ``os`` is a guess until a device has said `show version`. It is carried
    here, written into the testbed, and corrected by `disconet-collector
    finalize` once a collection has the real answer — which is the only thing
    that does know.
    """

    address: str
    name: str = ""
    os: str = ""
    platform: str = ""
    source: str = ""
    banner: str = ""
    reachable: bool | None = None
    note: str = ""
    # How the device is logged in to: "" is SSH, the default and the norm;
    # TELNET is a device that answered on TCP/23 and not on 22.
    protocol: str = ""
    # The port that answered when the address was asked, 22 or 23; 0 where
    # nothing asked it, and the testbed then leaves the port to the protocol.
    port: int = 0
    # What the list itself said the protocol is ("ssh", "telnet"), kept apart
    # from what answered so the two can be compared and the difference said.
    listed_protocol: str = ""

    @property
    def telnet(self) -> bool:
        return self.protocol == TELNET

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "address": self.address,
            "name": self.name,
            "os": self.os,
            "platform": self.platform,
            "source": self.source,
            "banner": self.banner,
            "reachable": self.reachable,
            "note": self.note,
        }
        # Written only where it says something, so every plan saved before
        # telnet was swept for reads back, and writes out, exactly as it did.
        if self.protocol:
            payload["protocol"] = self.protocol
        if self.port:
            payload["port"] = self.port
        if self.listed_protocol:
            payload["listed_protocol"] = self.listed_protocol
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Host:
        return cls(
            address=str(payload.get("address", "")),
            name=str(payload.get("name") or ""),
            os=str(payload.get("os") or ""),
            platform=str(payload.get("platform") or ""),
            source=str(payload.get("source") or ""),
            banner=str(payload.get("banner") or ""),
            reachable=payload.get("reachable"),
            note=str(payload.get("note") or ""),
            protocol=str(payload.get("protocol") or ""),
            port=int(payload.get("port") or 0),
            listed_protocol=str(payload.get("listed_protocol") or ""),
        )


def _valid_address(text: str) -> str:
    """The IPv4 address if it is one, else "". Never raises — files are messy.

    A `/32` is one address written the long way, and is read as the address.
    So is an address written with its mask, `192.0.2.5/24`, which is how an
    IPAM export gives a device: the host bits set say it is one device in
    that subnet, not the subnet. A CIDR with none set is a range, not this.
    IPv4 only, as the sweep and everything setup says are: an IPv6 address
    beside it on a dual-stack row is not a second device address.
    """
    text = text.strip()
    if text.endswith("/32"):
        text = text[:-3]
    if "/" in text:
        try:
            interface = ipaddress.IPv4Interface(text)
        except ValueError:
            return ""
        return "" if interface.ip == interface.network.network_address else str(interface.ip)
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return ""


def _is_ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Interface(text.strip())
    except ValueError:
        return False
    return True


def _valid_network(text: str) -> ipaddress.IPv4Network | None:
    """The subnet if the token is one written as CIDR, else None.

    Only the slash form, and only a network address: `192.0.2.0/28`. A
    dotted mask on its own is two cells, a bare address is a host, and a
    `/32` is a host as well. So is `192.0.2.5/28`: read leniently it became
    a /28 to sweep and the device's name was dropped with it.
    """
    text = text.strip()
    if "/" not in text or text.endswith("/32"):
        return None
    try:
        network = ipaddress.ip_network(text)
    except ValueError:
        return None
    return network if isinstance(network, ipaddress.IPv4Network) else None


def dedupe(hosts: Iterable[Host]) -> list[Host]:
    """One entry per address, first mention winning, order preserved.

    A spreadsheet that lists a device twice is not an error worth stopping for,
    and a testbed with the same address under two device names fails later and
    less clearly.
    """
    seen: dict[str, Host] = {}
    for host in hosts:
        if host.address not in seen:
            seen[host.address] = host
            continue
        kept = seen[host.address]
        if not kept.name and host.name:
            kept.name = host.name
        elif host.name and host.name != kept.name:
            # Two names on one address is either one device listed twice or
            # a column read as the address that is not the device's. Either
            # way the second name is dropped, and that is said.
            # Neither name is quoted: the second may be a cell that is no
            # name at all (a password in a text list's second word).
            log.warning(
                "%s is listed twice with different names; the first is kept", host.address,
            )
        # A list says nothing about how a device is reached; a sweep that
        # found it only on telnet does, and that evidence is kept.
        if not kept.protocol and host.protocol:
            kept.protocol = host.protocol
    return list(seen.values())


# --------------------------------------------------------------------------
# Reading a list somebody already has
# --------------------------------------------------------------------------


# Header words that say a column of addresses is not the device's own: the
# subnet it sits in, its mask, its gateway. Matched as words, in the
# languages operations sheets arrive in. A "Network Element" is what a
# telecom sheet calls the device itself, so that phrase is not a network.
_NOT_THE_DEVICE = re.compile(
    r"\b(?:network(?!\s*element)|subnet|mask|netmask|gateway|gw|mre[zž]a|maska|netz|netzmaske)\b",
    re.IGNORECASE,
)

# The headers that name the column of device names in a sheet with a header
# row (.csv, .tsv, .xlsx), compared whole after casefolding and trimming: a
# "Site name" column is not one, nor is "Host-name". Ranked: a hostname (0)
# over a name (1). The same list and ranks as DiscoNet 1.6.3. Public, and
# part of the contract DiscoNet reads sheets by (README, "For DiscoNet").
NAME_HEADERS: Mapping[str, int] = MappingProxyType({
    "hostname": 0, "host name": 0, "sysname": 0,
    "name": 1, "device name": 1, "naziv": 1, "ime": 1, "naziv uređaja": 1, "ime uređaja": 1,
    "naziv uredjaja": 1, "ime uredjaja": 1, "gerätename": 1, "geraetename": 1,
})

# Headers that say what kind of equipment a row is. In 0.5.1 a sheet's column
# under one of these named the devices, and such a column held passwords often
# enough that in a sheet with a header row it never names them (0.5.2).
EQUIPMENT_HEADERS = frozenset({
    "router", "switch", "device", "node", "host", "uređaj", "uredjaj", "gerät", "geraet", "ruter", "svič",
})

# The headers a hand-kept text list (.txt, or no extension) still reads as the
# name, as 0.5.1 did: its reader is unchanged in 0.5.2. Not part of the
# contract with DiscoNet.
_TEXT_LIST_NAME_HEADERS = frozenset({
    "hostname", "host name", "host", "name", "device", "device name", "node",
    "sysname", "naziv", "ime", "uređaj", "uredjaj", "gerät", "geraet", "gerätename", "geraetename",
    "router", "switch",
})

# 0.5.1's private name, kept for one minor release (removed in 0.6.0): every
# header this reader may take as a name anywhere, a sheet's or a text list's.
_NAME_HEADERS = frozenset(NAME_HEADERS) | _TEXT_LIST_NAME_HEADERS


# A header that names a credential: its column is never a device's name.
# By word, so "Monkey" is not "key" and "Username" is "user". In 0.5.0 a
# password column, whose values differ on every row, won the count of
# distinct names, and the password became the device's key in the testbed,
# its snapshot directory, the log and the export.
# A header is read word by word: split on everything that is not a letter,
# so `ssh_password`, `Device_Password`, `pwd1` and `api_key` are read as
# their words (0.5.1's second cut missed them at the underscore).
def _header_words(title: str) -> list[str]:
    # Letters of any script: a Cyrillic word is a word (0.5.2; it vanished).
    return [word for word in re.split(r"[\W\d_]+", (title or "").lower()) if word]


# A word of a header that names a credential: its column is never a device's
# name. In the three languages the sheets come in.
_CREDENTIAL_WORD = re.compile(
    r"pass\w*|pwd?|secrets?|keys?|authkeys?|community|psk|enable|tokens?|otp|pin|credentials?|"
    r"users?|usernames?|logins?|korisni\w*|kennwort|lozinka|šifra|sifra|лозинка|шифра|tacacs\w*|radius|"
    r"authentication|"
    r"geslo|hasło|haslo|parola|lösenord|losenord|wachtwoord|contraseña|contrasena|senha|mot"
)
def _names_a_credential(title: str) -> bool:
    return any(_CREDENTIAL_WORD.fullmatch(word) for word in _header_words(title))


class AmbiguousNameColumn(InventoryError):
    """Two columns could each be the devices' names, and no header says which."""


# Characters that print as nothing and that a copy from a web page or a
# word processor leaves in a cell: a zero-width space, non-joiner, joiner,
# word joiner and a byte order mark. `\u200b192.0.2.1` is no address, and
# `\u200bName` is no header, to a reader that keeps them.
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))


def _clean(text: Any) -> str:
    """One cell as the reader decides on it: the zero-width characters taken out, then trimmed."""
    return str(text or "").translate(_ZERO_WIDTH).strip()


def _cells(cells: Sequence[str]) -> list[str]:
    return [_clean(cell) for cell in cells]


# The words a column's title may be quoted with in a warning: what names an
# address column (or the network, mask or gateway beside it) or a name
# column. Any other title is named by its number: a header cell can hold
# anything, and a data row read as the header can hold a password.
_ADDRESS_TITLE_WORDS = frozenset({
    "ip", "ipv4", "address", "addresses", "addr", "adresa", "adresse", "mgmt", "management", "loopback",
    "oob", "upravljanje", "network", "element", "subnet", "mask", "netmask", "gateway", "gw", "mreža",
    "mreza", "maska", "netz", "netzmaske",
})


def _title_words(title: str) -> list[str]:
    # Split in any script: every word of a title, Cyrillic or CJK too, must
    # be a recognized one for the title to be quoted.
    return [word for word in re.split(r"[\W_]+", (title or "").casefold()) if word]


_RECOGNIZED_TITLE_WORDS = _ADDRESS_TITLE_WORDS | frozenset(
    word for header in (*NAME_HEADERS, *EQUIPMENT_HEADERS, *_TEXT_LIST_NAME_HEADERS) for word in _title_words(header)
)


def _said_title(title: str) -> bool:
    """May a warning quote this column title? Only where each of its words is a recognized header word."""
    words = _title_words(title)
    # Printable only: a control or bidi character between two header words
    # would reach the terminal (`ip\x1bIP`).
    return bool(words) and title.isprintable() and not _names_a_credential(title) \
        and all(word in _RECOGNIZED_TITLE_WORDS for word in words)


def _column_said(index: int, title: str, quoted: bool = True) -> str:
    """A column as a warning names it: its title where that may be quoted, else its number."""
    if title and _said_title(title):
        return f"'{title}'" if quoted else title
    return f"column {index + 1}"


def _os_of(text: str) -> str:
    lowered = text.lower().replace("-", "").replace(" ", "")
    return lowered if platform_for(lowered) else ""


def _addresses_in(cells: Sequence[str]) -> dict[int, str]:
    """The cells that hold an address, by column."""
    return {index: found for index, text in enumerate(cells) if text and (found := _valid_address(text))}


def _is_mask(address: str) -> bool:
    """Whether a dotted quad is a netmask: ones, then only zeros, as 255.255.255.0 is.

    No device is addressed with one, and a sheet that gives the mask its own
    column puts one on every row, beside the device's address or in place of
    it where that cell was left empty.
    """
    inverse = ~int(ipaddress.IPv4Address(address)) & 0xFFFFFFFF
    return inverse & (inverse + 1) == 0


def _bounds_subnet(address: str, prefix: str) -> bool:
    """Whether the address is the network or the broadcast address under that mask or prefix length."""
    try:
        network = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
    except ValueError:
        return False
    # A /31 is two hosts and a /32 is one; neither has an address to spare.
    if network.prefixlen >= 31:
        return False
    return ipaddress.IPv4Address(address) in (network.network_address, network.broadcast_address)


def _hosts_in(cells: Sequence[str], titles: Sequence[str] = ()) -> dict[int, str]:
    """The cells that could be the device's own address, by column.

    An address is not the device's if it is a mask, if it is the network or
    the broadcast address of the subnet the row gives (a mask in another
    cell, or the prefix written on the address itself), or if its column's
    header says it is the network, mask or gateway. Each of those was read
    as the device on a row whose device cell was empty, and collect would
    then have tried to log in to it.
    """
    found = _addresses_in(cells)
    masks = [address for address in found.values() if _is_mask(address)]
    hosts: dict[int, str] = {}
    for index, address in found.items():
        title = titles[index] if index < len(titles) else ""
        if _is_mask(address) or _NOT_THE_DEVICE.search(title):
            continue
        written = cells[index].split("/", 1)[1:]
        if any(_bounds_subnet(address, prefix) for prefix in written + masks):
            continue
        hosts[index] = address
    return hosts


def _protocol_of(text: str) -> str:
    """"ssh" or "telnet" where the cell says exactly that, else ""."""
    lowered = text.strip().lower()
    return lowered if lowered in ("ssh", TELNET) else ""


def _names_in(cells: Sequence[str]) -> dict[int, str]:
    """The cells that could be a device's name, by column: not an address, an OS, a protocol or filler."""
    return {
        index: text for index, text in enumerate(cells)
        if text and not _valid_address(text) and not _os_of(text) and not _protocol_of(text)
        and not _filler(text) and HOSTNAME.match(text)
    }


@dataclass
class _Columns:
    """Where one table keeps the device's address and its name."""

    address: int | None = None
    name: int | None = None
    # A column the header calls the name is the name on every row, even a
    # row that leaves it empty and has a site or a status beside it.
    name_by_header: bool = False
    # A hand-kept list whose rows put their one name in any of these columns.
    ragged: tuple[int, ...] = ()
    address_title: str = ""
    # The header's cells, so each row can tell the gateway's column from the device's.
    titles: tuple[str, ...] = ()


def _header(rows: Sequence[Sequence[str]]) -> list[str]:
    """A table's header: the last row of words above the first row that holds an address.

    A device given only an IPv6 address is not words.
    """
    header: list[str] = []
    for row in rows:
        cells = _cells(row)
        if _addresses_in(cells):
            break
        if any(cells) and not any(_is_ipv6(text) for text in cells if text):
            header = cells
    return header


def _choose_columns(rows: Sequence[Sequence[str]], source: str = "") -> _Columns:
    """Which column is the device's address and which its name, once for the whole table.

    By the header where it says, and otherwise by what differs from row to
    row: each device has its own address and name, while the subnet, mask
    and gateway beside the address and the site or status beside the name
    repeat down the sheet. Leftmost wins a tie, as reading by position did.

    A header naming a network, mask or gateway chooses between columns; it
    does not refuse the only one. A sheet whose one column of addresses is
    headed "Mgmt network IP" had every row left out when it did, so there
    the header is set aside, and said to be. The masks and the network and
    broadcast addresses are still read for what they are, row by row.
    """
    header = _header(rows)
    addresses: dict[int, set[str]] = {}
    unheaded: dict[int, set[str]] = {}
    names: dict[int, set[str]] = {}
    # How many rows give each column a name-like cell at all, and any text.
    filled: dict[int, int] = {}
    texts: dict[int, int] = {}
    # And how many give it filler (`N/A`, `TBA`, ...), which is no name.
    fillers: dict[int, int] = {}
    for row in rows:
        cells = _cells(row)
        if not _addresses_in(cells):
            continue
        # Only a cell that could be the device's votes. A column of masks
        # repeats and so lost to the device's on a long sheet, but on a
        # one-row sheet it was leftmost and won.
        for index, address in _hosts_in(cells, header).items():
            addresses.setdefault(index, set()).add(address)
        for index, address in _hosts_in(cells).items():
            unheaded.setdefault(index, set()).add(address)
        for index, text in _names_in(cells).items():
            names.setdefault(index, set()).add(text.lower())
            filled[index] = filled.get(index, 0) + 1
        for index, text in enumerate(cells):
            # Any text but an address, a subnet, an OS or a protocol, which
            # are read for what they are.
            if text and not _valid_address(text) and _valid_network(text) is None \
                    and not _os_of(text) and not _protocol_of(text):
                if _filler(text):
                    fillers[index] = fillers.get(index, 0) + 1
                else:
                    texts[index] = texts.get(index, 0) + 1

    def title(index: int) -> str:
        return header[index] if index < len(header) else ""

    columns = _Columns(titles=tuple(header))
    if not addresses and unheaded:
        addresses = unheaded
        columns.titles = ()
        set_aside = [_column_said(index, title(index)) for index in sorted(unheaded) if title(index)]
        log.warning(
            "%s: the only addresses a device could have are under %s, a header that names a "
            "network, mask or gateway; they are read as the devices' own",
            source or "the inventory", ", ".join(dict.fromkeys(set_aside)),
        )
    if addresses:
        columns.address = max(addresses, key=lambda index: (len(addresses[index]), -index))
        columns.address_title = title(columns.address) if _said_title(title(columns.address)) else ""
    _choose_name_column(columns, rows, header, names, filled, texts, source, fillers)
    return columns


def _hand_kept_list(source: str) -> bool:
    """Is this table a hand-kept text list, not a CSV or a workbook's sheet?"""
    return not re.search(r"\.(?:csv|tsv|xlsx)(?::|$)", (source or "").lower())


# What a cell under a name header holds where nobody wrote the device's name:
# it is no name, and the device is named by its address until finalize
# renames it to the hostname it reports.
# Compared after casefolding and taking out blanks, brackets and punctuation:
# `N/A.`, `( blank )`, `<blank>`, `[blank]` and `-` are all one of these.
_NO_NAME = frozenset({
    "", "na", "nan", "none", "null", "nil", "tba", "tbc", "tbd", "x", "xxx", "empty", "blank", "unknown",
    "pending", "nk", "spare", "unassigned",
})


def _filler(text: str) -> bool:
    """Does this cell say that nobody wrote a name (`N/A`, `TBA`, `#N/A`, `-`, `n/a (old)`, ...)?

    The same test under a name header, in a sheet with no header and in a
    hand-kept list: a filler cell is an empty one. Read with what stands in
    brackets taken out, and by its first word as well as whole, so a note
    after the filler (`N/A (old)`, `TBA - new site`) leaves it filler.
    """
    stripped = text.strip()
    if stripped.startswith(("-", "#")):
        return True
    bare = re.sub(r"\([^)]*\)|\[[^\]]*\]|<[^>]*>|\{[^}]*\}", " ", stripped.casefold()).strip()
    words = bare.split()
    return any(
        re.sub(r"[\W_]+", "", candidate) in _NO_NAME
        for candidate in (bare, *(words[:1] if words else ()), stripped.casefold())
    )


def _named_cell(text: str) -> str:
    """The name a cell under a name header gives, or "" where it gives none."""
    if (
        _filler(text)
        or not any(character.isalpha() for character in text) or _valid_address(text)
        or _valid_network(text) is not None or _is_ipv6(text) or _os_of(text) or _protocol_of(text)
    ):
        return ""
    return text


def _refuse_names(source: str, header: Sequence[str], why: str, advice: bool = True) -> AmbiguousNameColumn:
    titles = ", ".join(_column_said(index, title) for index, title in enumerate(header) if title) or "no header row"
    return AmbiguousNameColumn(
        f"{source or 'the inventory'}: {why}, so no name is guessed and nothing is written "
        f"(columns: {titles})" + (". Add a header named `name` above the device-name column" if advice else "")
    )


_NAMED_BY_ADDRESS = "devices are named by their address (finalize renames them to the hostname each reports)"


def _choose_by_header(
    columns: _Columns, header: Sequence[str], names: dict[int, set[str]], texts: dict[int, int], source: str,
) -> None:
    """The name column of a sheet with a header row (.csv, .tsv, .xlsx): by its header alone.

    Only a header in :data:`NAME_HEADERS`, compared whole after casefolding
    and trimming, names the devices; a hostname header outranks a name
    header. An equipment word (`Router`, `Switch`, `Device` ...) never does.
    No such header, or two of the same rank: no column names the devices,
    each is named by its address, and one warning says so, naming columns
    by their number. Nothing is guessed from the cells, and nothing is
    refused: a placeholder is never a password.
    """
    where = source or "the inventory"
    ranked = {
        index: NAME_HEADERS[_clean(text).casefold()] for index, text in enumerate(header)
        if _clean(text).casefold() in NAME_HEADERS and not _names_a_credential(text)
    }
    if not ranked:
        equipment = [index for index, text in enumerate(header) if _clean(text).casefold() in EQUIPMENT_HEADERS]
        if equipment:
            log.warning(
                "%s: no column is headed as the device name; %s %s headed with a kind of equipment, "
                "which names no device since 0.5.2 (add a header named `name`, or `hostname`, above the "
                "device-name column to use it); %s", where, " and ".join(f"column {index + 1}" for index in equipment),
                "is" if len(equipment) == 1 else "are", _NAMED_BY_ADDRESS,
            )
        elif names or any(texts.values()):
            log.warning(
                "%s: no column is headed as the device name (add a header named `name`, or `hostname`, "
                "above the device-name column to use the names in this sheet); %s", where, _NAMED_BY_ADDRESS,
            )
        return
    best = min(ranked.values())
    top = sorted(index for index, rank in ranked.items() if rank == best)
    if len(top) > 1:
        log.warning(
            "%s: %s are each headed as the device name; rename or remove all but one. Until then %s",
            where, " and ".join(f"column {index + 1}" for index in top), _NAMED_BY_ADDRESS,
        )
        return
    columns.name = top[0]
    columns.name_by_header = True
    log.info("%s: the devices' names are read from column %d", where, columns.name + 1)


def _choose_name_column(
    columns: _Columns, rows: Sequence[Sequence[str]], header: Sequence[str],
    names: dict[int, set[str]], filled: dict[int, int], texts: dict[int, int], source: str,
    fillers: dict[int, int] | None = None,
) -> None:
    """The column the devices' names are read from, or none; refused where it is not certain.

    A sheet with a header row (.csv, .tsv, .xlsx) is read by
    :func:`_choose_by_header` alone (0.5.2). What follows is 0.5.1's reader,
    kept for a hand-kept text list and for a sheet with no header row.

    (a) A column whose whole header is a text list's name header
    (:data:`_TEXT_LIST_NAME_HEADERS`: `name`, `hostname`, `router`, `naziv`,
    `gerät` ...) and no credential word. Two of them are refused.
    (b) A sheet with no header row (.csv, .tsv, .xlsx) gives no names, and
    says so once. A hand-kept text list: each row's one name-like word
    wherever it stands, filler aside (:func:`_filler`), from columns whose
    words are all hostname-like and different (with filler, at least two of
    them, in at least half of the cells). Two or more are refused,
    unless no row holds a name in more than one of them (a hand-kept list
    whose rows put their one name anywhere). None: no names; every device is
    named by its address.

    0.5.0 chose by counting, then fell back to another cell of the row, and
    a password column became the devices' names; each heuristic added since
    opened another way. When unsure, this refuses.
    """
    def title(index: int) -> str:
        return header[index] if index < len(header) else ""

    if any(header) and not _hand_kept_list(source):
        _choose_by_header(columns, header, names, texts, source)
        return
    exact = [
        index for index, text in enumerate(header)
        if text.strip().casefold() in _TEXT_LIST_NAME_HEADERS and not _names_a_credential(text)
    ]
    if len(exact) > 1:
        raise _refuse_names(source, header, "more than one column is headed as the devices' name")
    if exact:
        columns.name = exact[0]
        columns.name_by_header = True
    else:
        # (b) only for a column with no header: a sheet with no header row,
        # or a hand-kept list. A headed column that is not headed as the name
        # never names the devices, whatever it holds: under an unlisted word
        # (`Geslo`, `Access code`) it may be a password.
        # A sheet with a header row has no unheaded column that names
        # devices either: a blank title over a password column wrote the
        # passwords as device names.
        headed = any(header)
        if headed:
            if names:
                log.warning(
                    "%s: no column is headed as the device name; add a header named `name` to use the "
                    "names in this sheet", source or "the inventory",
                )
        elif not _hand_kept_list(source):
            # A sheet with no header row (.csv, .tsv, .xlsx) gives no names:
            # every rule that guessed a column, in seven rounds of review,
            # named devices by passwords or lost every name some other way.
            # Each device is named by its address; finalize renames it to the
            # hostname it reports.
            if any(texts.values()) or any(fillers.values() if fillers else ()):
                log.warning(
                    "%s: this sheet has no header row, so no names are read from it; add a header "
                    "named `name` above the device-name column to use them", source or "the inventory",
                )
        else:
            # A hand-kept text list, read as 0.5.1's ninth cut read it: each
            # row's one name-like word wherever it stands. A column that also
            # holds filler qualifies only with at least two different names,
            # in at least half of the cells it fills (`N/A`, `N/A`, a password
            # was one "name"; so was a status column's `active`). A column
            # with no filler is read as before: a one-device list keeps its name.
            fillers = fillers or {}

            def enough(index: int, found: set[str]) -> bool:
                if not fillers.get(index):
                    return True
                return len(found) >= 2 and filled.get(index, 0) >= fillers[index]

            qualified = [
                index for index, found in names.items()
                if filled.get(index, 0) == texts.get(index, 0) and len(found) == filled.get(index, 0)
                and enough(index, found)
            ]
            if len(qualified) > 1:
                several = any(
                    sum(1 for index in qualified if index in _names_in(_cells(row))) > 1
                    for row in rows if _addresses_in(_cells(row))
                )
                if several:
                    raise _refuse_names(
                        source, header,
                        "columns " + " and ".join(str(index + 1) for index in sorted(qualified))
                        + " could each be the devices' names (put each device's name in the same "
                        "column, or add a header named `name` above it)",
                        advice=False,
                    )
                columns.ragged = tuple(qualified)
            elif qualified:
                columns.name = qualified[0]
    if columns.name is not None:
        log.info(
            "%s: the devices' names are read from column %d%s",
            source or "the inventory", columns.name + 1,
            f" ({title(columns.name)})" if title(columns.name) else "",
        )


def _row_to_host(cells: Sequence[str], source: str, columns: _Columns | None = None) -> Host | None:
    """One row of a table, read with the columns chosen for the whole table.

    Headers in a real operations spreadsheet are in three languages and two of
    them are merged cells, so a row with one address and one name is read
    wherever they sit. A row with several of either takes the table's column:
    read by position, the first address was the device's even where it was
    the subnet's, and the first name was the site's. A row whose cell in that
    column is empty, and which holds no other single address a device could
    have, is None: falling back to its first address took the network
    address, or the mask. A cell that spells an OS the Collector knows is
    taken as one, and a cell that says `ssh` or `telnet` as the protocol the
    list declares.
    """
    columns = columns or _Columns()
    cells = _cells(cells)
    addresses = _hosts_in(cells, columns.titles)
    if columns.address in addresses:
        address = addresses[columns.address]
    elif len(addresses) == 1:
        address = next(iter(addresses.values()))
    else:
        return None
    if columns.name_by_header and columns.name is not None:
        # The column headed as the name: its cell, whatever it holds but an
        # address; testbedgen.safe_name makes a key of it.
        text = cells[columns.name] if columns.name < len(cells) else ""
        name = _named_cell(text)
    elif columns.name is not None:
        name = _names_in(cells).get(columns.name, "")
    elif columns.ragged:
        candidates = [text for index, text in _names_in(cells).items() if index in columns.ragged]
        name = candidates[0] if len(candidates) == 1 else ""
    else:
        # No name column: every device is named by its address. A row's other
        # cells are never taken for its name (0.5.0 took the password).
        name = ""
    os_name = next((found for text in cells if text and (found := _os_of(text))), "")
    listed = next((found for text in cells if text and (found := _protocol_of(text))), "")
    return Host(
        address=address, name=name, os=os_name, source=source,
        protocol=TELNET if listed == TELNET else "", listed_protocol=listed,
    )


def rows_to_hosts(rows: Iterable[tuple[list[str], str, int]]) -> list[Host]:
    """Every row that names a device, each table read with its own columns.

    Public, and part of the contract DiscoNet reads sheets by (README, "For
    DiscoNet"): ``rows`` are (cells, source, line), where ``source`` names
    the table (a path, or `path:sheet`) and says by its suffix whether it is
    a sheet (.csv, .tsv, .xlsx) or a hand-kept text list.

    A table is one file, or one sheet of a workbook. Rows holding several
    addresses are the ones whose reading is a choice, so that choice is said.
    A row that holds addresses but none a device could have is left out, and
    each is said with its line: it is a device the sheet meant to give, and
    the engineer has to fill in its cell to have it.
    """
    tables: dict[str, list[tuple[list[str], int]]] = {}
    for cells, source, line in rows:
        tables.setdefault(source, []).append((cells, line))
    hosts: list[Host] = []
    for source, table in tables.items():
        columns = _choose_columns([cells for cells, _ in table], source)
        several = 0
        ipv6_only = 0
        for cells, line in table:
            host = _row_to_host(cells, source, columns)
            if host is None:
                if _addresses_in(_cells(cells)):
                    _say_left_out(source, line, cells, columns)
                else:
                    ipv6_only += any(_is_ipv6(text) for text in _cells(cells) if text)
                continue
            several += len(_addresses_in(_cells(cells))) > 1
            hosts.append(host)
        if ipv6_only:
            # Left out, as a row with no address is, but a device all the
            # same: the engineer has to give its IPv4 address to have it.
            log.warning(
                "%s: %d row(s) give only an IPv6 address and are left out; "
                "management addresses are read as IPv4 only",
                source, ipv6_only,
            )
        if several and columns.address is not None:
            named = f" ({columns.address_title})" if columns.address_title else ""
            log.warning(
                "%s: %d row(s) hold more than one address; each device's is read from "
                "column %d%s, and the others are left out",
                source, several, columns.address + 1, named,
            )
    return hosts


# 0.5.1's private name, kept for one minor release (removed in 0.6.0).
_rows_to_hosts = rows_to_hosts


def _say_left_out(source: str, line: int, cells: Sequence[str], columns: _Columns) -> None:
    """The warning for one row left out for holding no address a device could have."""
    if columns.address is None:
        where = "no cell holds an address a device could have"
    else:
        named = f" ({columns.address_title})" if columns.address_title else ""
        where = (
            f"column {columns.address + 1}{named} holds no device address, "
            f"and no other cell holds the one address a device could have"
        )
    # Only the cells that explain the decision: the addresses, and the name
    # where the table has a column for it. The rest of the row may be a
    # password, a community or a key, and `init` has no secret registered to
    # take out of its log (0.5.0 printed the row whole).
    row = _cells(cells)
    shown = [text for text in row if text and (_valid_address(text) or _valid_network(text) is not None)]
    # Only a title that is a recognized address or name header word; any
    # other column by its number (0.5.1 printed the titles as given, and a
    # data row read as the header gave a password as one).
    titles = [_column_said(index, title, quoted=False) for index, title in enumerate(columns.titles) if title]
    log.warning(
        "%s, line %d: %s (a mask, a network or broadcast address, or a gateway is not one), "
        "so the row is left out. Its addresses: %s%s",
        source, line, where, ", ".join(shown) or "none",
        f"; the columns: {', '.join(titles)}" if titles else "",
    )


def _row_to_network(cells: Sequence[str]) -> ipaddress.IPv4Network | None:
    """The first cell of a row that is a subnet written as CIDR, or None."""
    for cell in _cells(cells):
        network = _valid_network(cell)
        if network is not None:
            return network
    return None


def _text_rows(path: Path) -> list[tuple[list[str], str, int]]:
    """The rows of a plain text file, each with its line number: one per line,
    split on space, comma or semicolon. Lines starting with ``#`` are comments."""
    rows: list[tuple[list[str], str, int]] = []
    for number, line in enumerate(_read_text(path).splitlines(), 1):
        line = _clean(line.split("#", 1)[0])
        if line:
            rows.append((_cells(re.split(r"[\s,;]+", line)), str(path), number))
    return rows


def _read_text(path: Path) -> str:
    """A text list's or a CSV's contents, as UTF-8 with or without a byte order mark.

    A file saved as UTF-16 (Excel's "Unicode Text", Notepad's "Unicode") is
    refused with what to do: read as UTF-8 it held no address, and `init`
    said only that. A NUL byte is taken as the same, since no text list or
    CSV holds one.
    """
    data = path.read_bytes()
    if _utf16(data):
        raise InventoryError(
            f"{path} is saved as UTF-16, which this does not read; save the file as UTF-8 (in Excel: "
            f"Save As, CSV UTF-8) and try again"
        )
    # A stray NUL in a UTF-8 file is one unreadable character, as a byte
    # that is no UTF-8 is; the rest is read as 0.5.1 read it.
    return data.decode("utf-8-sig", errors="replace").replace("\x00", "\ufffd")


def _holds_nul(path: Path) -> bool:
    """Does a text list or CSV hold a NUL byte (a UTF-16 file without a mark, in a script that has no Latin)?"""
    if path.suffix.lower() == ".xlsx":
        return False
    try:
        return b"\x00" in path.read_bytes()
    except OSError:
        return False


def _utf16(data: bytes) -> bool:
    """Is this file UTF-16: a UTF-16 byte order mark, or NULs at mostly even or mostly odd offsets?

    Text in UTF-16 without a mark has a NUL in every other byte where it is
    Latin; a UTF-8 file with a NUL or two has them anywhere. Read from the
    first 4 KiB.
    """
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    def parity(sample: bytes) -> bool:
        nuls = [index for index, byte in enumerate(sample) if byte == 0]
        if len(nuls) < max(2, len(sample) // 4):
            return False
        even = sum(1 for index in nuls if index % 2 == 0)
        return max(even, len(nuls) - even) >= 0.9 * len(nuls)

    sample = data[:4096]
    # The first line too: a file that is UTF-8 at its head and holds a
    # UTF-16 tail is read as UTF-8, as 0.5.1 read its rows.
    end = sample.find(b"\n")
    first = sample[:end + 2] if end >= 0 else sample
    return parity(sample) and parity(first)


def _csv_rows(path: Path) -> list[tuple[list[str], str, int]]:
    """The rows of a CSV or semicolon-separated file, each with its line number.

    The delimiter is sniffed, because an operations export from a Serbian or
    German Excel is semicolon-separated and looks like a broken CSV otherwise.
    A hand-kept list of ragged rows, the name before the address on one line
    and after it on the next, gives the sniffer no column count to agree on;
    read as commas, each line was one cell and the list was refused. The
    separator the lines use most is still the separator. Its names are then
    refused (0.5.1): in a CSV a name read from a different column on each row
    could be a password; the same list saved as .txt is read row by row.
    """
    text = _read_text(path)
    try:
        return _csv_read(path, text)
    except csv.Error as exc:
        raise InventoryError(f"{path} is not a CSV this can read ({exc})") from None


def _csv_read(path: Path, text: str) -> list[tuple[list[str], str, int]]:
    try:
        dialect: Any = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
        used = max(",;\t|", key=text.count)
        if text.count(used):
            dialect = type("_Ragged", (csv.excel,), {"delimiter": used})
    reader = csv.reader(text.splitlines(), dialect)
    return [(_cells(row), str(path), reader.line_num) for row in reader]


def read_text_list(path: Path | str) -> list[Host]:
    """Addresses out of a plain text file, one per line or scattered in it.

    Anything else on the line after the address is taken as a name, which
    makes ``192.0.2.11 core-pe-1`` work without that being a documented format
    anyone has to remember.
    """
    return rows_to_hosts(_text_rows(Path(path)))


def read_csv_list(path: Path | str) -> list[Host]:
    """Addresses out of a CSV or semicolon-separated file."""
    return rows_to_hosts(_csv_rows(Path(path)))


# The two namespaces an .xlsx uses. Written out rather than derived, because a
# file produced by LibreOffice and one produced by Excel differ in plenty of
# ways but not in these.
_XLSX_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _shared_strings(archive: zipfile.ZipFile) -> list[str]:
    """The workbook's string table. Absent is normal — numbers need no table."""
    try:
        data = archive.read("xl/sharedStrings.xml")
    except KeyError:
        return []
    root = ElementTree.fromstring(data)
    strings: list[str] = []
    for item in root.findall(f"{_XLSX_MAIN}si"):
        # A string can be one <t>, or several when Excel has kept per-run
        # formatting inside the cell. Both mean one value.
        strings.append("".join(node.text or "" for node in item.iter(f"{_XLSX_MAIN}t")))
    return strings


# A cell's reference, `C4`: the column's letters, then the row's number.
_CELL_REFERENCE = re.compile(r"^(?P<column>[A-Z]{1,3})\d+$")
# The widest sheet Excel writes, `XFD`; a reference past it is not trusted
# to say where its cell stands.
_XLSX_COLUMNS = 16384


def _column_of(reference: str) -> int | None:
    """The 0-based column a cell reference such as `C4` names, or None if it names none."""
    found = _CELL_REFERENCE.match(reference or "")
    if not found:
        return None
    column = 0
    for letter in found.group("column"):
        column = column * 26 + ord(letter) - ord("A") + 1
    return column - 1 if column <= _XLSX_COLUMNS else None


def _cell_text(cell: ElementTree.Element, strings: list[str]) -> str:
    kind = cell.get("t", "n")
    if kind == "s":
        index = cell.find(f"{_XLSX_MAIN}v")
        entry = int(index.text) if index is not None and index.text else -1
        return strings[entry] if 0 <= entry < len(strings) else ""
    if kind == "inlineStr":
        node = cell.find(f"{_XLSX_MAIN}is")
        return "".join(part.text or "" for part in node.iter(f"{_XLSX_MAIN}t")) if node is not None else ""
    value = cell.find(f"{_XLSX_MAIN}v")
    return value.text or "" if value is not None else ""


def _sheet_rows(data: bytes, strings: list[str]) -> Iterator[tuple[int, list[str]]]:
    """Each row of a worksheet with its cells in the columns they name.

    Excel and LibreOffice write no element for an empty cell, so a cell is
    placed by its reference (`r="C4"`), not by how many came before it: read
    by position, every cell after an empty one slid left, and a row whose
    device address was not filled in gave the gateway beside it as the
    device. A cell with no reference follows the one before it.
    """
    root = ElementTree.fromstring(data)
    for position, row in enumerate(root.iter(f"{_XLSX_MAIN}row"), 1):
        cells: list[str] = []
        for cell in row.findall(f"{_XLSX_MAIN}c"):
            column = _column_of(cell.get("r", ""))
            if column is not None and column > len(cells):
                cells.extend([""] * (column - len(cells)))
            cells.append(_cell_text(cell, strings))
        if cells:
            # The row number Excel shows, so a warning points at the row to fix.
            number = row.get("r", "")
            yield (int(number) if number.isdigit() else position), cells


def _xlsx_rows(path: Path) -> list[tuple[list[str], str, int]]:
    """The rows of a spreadsheet, every sheet, no openpyxl.

    An .xlsx is a zip of XML. This reads the shared string table and every
    worksheet in it, and hands each row to the same reader the CSV path uses,
    so a spreadsheet and a CSV of the same data give the same answer.
    """
    rows: list[tuple[list[str], str, int]] = []
    try:
        with zipfile.ZipFile(path) as archive:
            strings = _shared_strings(archive)
            sheets = sorted(
                name for name in archive.namelist()
                if name.startswith("xl/worksheets/") and name.endswith(".xml")
            )
            if not sheets:
                raise InventoryError(f"{path} has no worksheets in it")
            for sheet in sheets:
                for number, row in _sheet_rows(archive.read(sheet), strings):
                    rows.append((_cells(row), f"{path}:{Path(sheet).stem}", number))
    except zipfile.BadZipFile as exc:
        raise InventoryError(
            f"{path} is not a readable .xlsx file. An old .xls is a different "
            f"format entirely — re-save it as .xlsx or CSV."
        ) from exc
    except ElementTree.ParseError as exc:
        raise InventoryError(f"{path} contains XML this cannot read: {exc}") from exc
    return rows


def read_xlsx_list(path: Path | str) -> list[Host]:
    """Addresses out of a spreadsheet, every sheet, no openpyxl."""
    return rows_to_hosts(_xlsx_rows(Path(path)))


def _file_rows(path: Path | str) -> list[tuple[list[str], str, int]]:
    """Every row of whatever file was offered, with where it came from and its line."""
    path = Path(path)
    if not path.is_file():
        raise InventoryError(f"{path} does not exist")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return _xlsx_rows(path)
    if suffix in (".csv", ".tsv"):
        return _csv_rows(path)
    if suffix == ".xls":
        raise InventoryError(
            f"{path} is the old binary .xls format, which needs a library "
            f"the Collector does not carry. Open it and Save As .xlsx or CSV."
        )
    return _text_rows(path)


@dataclass
class AddressFile:
    """What one file said: the devices it names, and the subnets it asks to be swept.

    A management network that is one small range per city — seventy /28s
    with the third octet changing — is a file of subnets, not a file of
    addresses. The two kinds of line sit in the same file: a bare address
    is a device, a `192.0.2.0/28` is a range to sweep.
    """

    path: str
    hosts: list[Host] = field(default_factory=list)
    networks: list[ipaddress.IPv4Network] = field(default_factory=list)
    # The lines that name no device this can use, as (where, line, text, why):
    # a hostname, an address no host can have, a prefix no subnet can have,
    # an IPv6 address. Each is something the file meant to give, so each is
    # kept to be said; none is dropped quietly.
    unread: list[tuple[str, int, str, str]] = field(default_factory=list)

    @property
    def sweep_total(self) -> int:
        return sum(sweep_count(network) for network in self.networks)

    def describe(self) -> str:
        parts = []
        if self.hosts:
            parts.append(f"{len(self.hosts)} address(es)")
        if self.networks:
            parts.append(f"{len(self.networks)} subnet(s) holding {self.sweep_total} host addresses")
        return " and ".join(parts)


def read_address_file(path: Path | str) -> AddressFile:
    """A file of addresses, of subnets, or of both.

    A row is a range to sweep only where it holds a subnet and no address a
    device could have. An inventory that gives each device's subnet in a
    column of its own beside the address had every row read as a sweep of
    that subnet, and the names it gave were lost. A gateway beside a subnet
    is no device, where the header says it is the gateway (see
    :func:`_hosts_in`), so a sheet of ranges with their gateways is still one.
    """
    rows = _file_rows(path)
    # A sheet has a header and may have a title above it; a plain list has
    # neither, and its first line is as much a device as its last.
    headed = Path(path).suffix.lower() in (".csv", ".tsv", ".xlsx")
    tables: dict[str, list[list[str]]] = {}
    for row, source, _ in rows:
        tables.setdefault(source, []).append(row)
    headers = {source: _header(table) for source, table in tables.items()}
    devices: list[tuple[list[str], str, int]] = []
    networks: list[str] = []
    unread: list[tuple[str, int, str, str]] = []
    begun: set[str] = set()
    for row, source, line in rows:
        cells = _cells(row)
        network = _row_to_network(row)
        if network is not None and not _hosts_in(cells, headers[source]):
            networks.append(str(network))
            begun.add(source)
            continue
        if not _addresses_in(cells):
            written = _unread_text(cells)
            if any(_is_ipv6(cell) for cell in cells if cell):
                unread.append((source, line, written, f"an IPv6 address; {IPV4_ONLY}"))
                begun.add(source)
            elif written and (source in begun or not headed):
                unread.append((source, line, written, _why_unread(cells)))
        else:
            begun.add(source)
        devices.append((row, source, line))
    found = AddressFile(path=str(path), hosts=dedupe(rows_to_hosts(devices)), unread=unread)
    if networks:
        found.networks = parse_subnets(networks)
    if not found.hosts and not found.networks:
        raise InventoryError(
            f"no IPv4 addresses or subnets found in {path}. Expected one address "
            f"or one subnet (192.0.2.0/28) per line, or a column of them in a sheet"
            + ("; it holds NUL bytes, so it may be saved as UTF-16: save the file as UTF-8"
               if _holds_nul(Path(path)) else "")
        )
    log.info("%s read from %s", found.describe(), path)
    return found


# A cell that looks like an address or a subnet, valid or not: what a line
# that names no device is quoted by, so the reader sees the octet to fix.
# Four dotted numbers, with a prefix or not; an IPv6 address is read as one.
_ADDRESS_SHAPED = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,3})?")


def _shown_cell(cell: str) -> bool:
    """May a cell of an unread line be quoted: printable, and whole an address, a subnet or one header word?"""
    if not cell.isprintable():
        return False
    if _ADDRESS_SHAPED.fullmatch(cell):
        return True
    if "%" not in cell and re.fullmatch(r"[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?", cell) and _is_ipv6(cell):
        return True
    return cell.casefold() in _RECOGNIZED_TITLE_WORDS and not _names_a_credential(cell)


def _unread_text(cells: Sequence[str]) -> str:
    """A line that names no device, as it is said: only its address-like cells and header words quoted.

    Any other cell is counted, not quoted: a hand-kept list's line without
    an address may be a hostname and a password (0.5.1 printed it whole).
    """
    present = [cell for cell in cells if cell]
    shown = [cell for cell in present if _shown_cell(cell)]
    hidden = len(present) - len(shown)
    parts = [f"'{' '.join(shown)}'"] if shown else []
    if hidden:
        parts.append(f"{hidden} other cell{'s' if hidden != 1 else ''} not shown" if shown
                     else f"{hidden} cell{'s' if hidden != 1 else ''} not shown")
    return " and ".join(parts)


def _why_unread(cells: Sequence[str]) -> str:
    """Why a line with something on it names no device: said in the line's own terms."""
    for cell in cells:
        if not cell:
            continue
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", cell):
            return "not an IPv4 address (an octet above 255)"
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}/\d+", cell):
            return "not an IPv4 address or subnet (the prefix length or an octet is out of range)"
    return "no IPv4 address on it; a hostname is not resolved, so give the device's address"


def read_hosts(path: Path | str) -> list[Host]:
    """Read a list of management addresses from whatever file was offered.

    Addresses only: a subnet line is not an address and is left to
    :func:`read_address_file`, which is what the setup reads with.
    """
    path = Path(path)
    hosts = dedupe(rows_to_hosts(_file_rows(path)))
    if not hosts:
        raise InventoryError(
            f"no IPv4 addresses found in {path}. Expected one address per line, "
            f"or a column of them in a sheet"
            + ("; it holds NUL bytes, so it may be saved as UTF-16: save the file as UTF-8"
               if _holds_nul(path) else "")
        )
    log.info("%d address(es) read from %s", len(hosts), path)
    return hosts


# --------------------------------------------------------------------------
# Sweeping a subnet nobody has a list for
# --------------------------------------------------------------------------


IPV4_ONLY = (
    "this version of the Collector builds a testbed from IPv4 management "
    "addresses only"
)


# The widest subnet typed with host bits set that is still read as the
# subnet they are in.
HOST_BITS_TOLERATED_FROM = 16


def parse_subnet(text: str) -> ipaddress.IPv4Network:
    """The subnet to sweep, of any size. An IPv6 one is refused, and said to be."""
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError as exc:
        raise InventoryError(
            f"'{text}' is not a subnet. Write it as 192.0.2.0/24."
        ) from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise InventoryError(f"{network} is an IPv6 subnet; {IPV4_ONLY}")
    if (
        network.prefixlen < HOST_BITS_TOLERATED_FROM
        and "/" in text and ipaddress.ip_interface(text.strip()).ip != network.network_address
    ):
        # `240.15.1.33/24` is typed for the subnet one's own address is in,
        # and is read so. `240.20.30.1/8` is an address with its mask, which a
        # file reads as that one address; 0.5.0 swept all of 240.0.0.0/8 for
        # it without a word. Wider than a /16 it is refused, both readings named.
        address = ipaddress.ip_interface(text.strip()).ip
        raise InventoryError(
            f"'{text.strip()}' is the address {address} with its mask, not a subnet. Write "
            f"{network} to sweep the subnet ({max(network.num_addresses - 2, 1):,} addresses), "
            f"or {address}/32 for the one address"
        )
    return network


def parse_subnets(
    text: str | ipaddress.IPv4Network | Iterable[str | ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    """Every subnet the engineer named, whatever their number and size.

    Accepts one string with commas or spaces between subnets, or several
    strings. A subnet inside another is folded into it rather than swept twice,
    and the result is in address order so the sweep reads the way a list does.
    Nothing is refused for its size: how many addresses will be asked is for
    the caller to say before it starts (:func:`sweep_count`).
    """
    networks: set[ipaddress.IPv4Network] = set()
    for item in ([text] if isinstance(text, (str, ipaddress.IPv4Network)) else text):
        if isinstance(item, ipaddress.IPv4Network):
            networks.add(item)
            continue
        networks.update(
            parse_subnet(piece) for piece in re.split(r"[,\s]+", str(item or "")) if piece
        )
    if not networks:
        raise InventoryError("no subnet given. Write it as 192.0.2.0/24.")
    # A subnet inside another is dropped, not merged: merging two adjacent
    # /22s into a /21 would sweep the network and broadcast addresses between
    # them, which are not hosts in either. In address order, with the wider
    # of two that start together first, a subnet is inside another exactly
    # when it ends no later than the last one kept: one pass, where comparing
    # every pair took a third of a minute for three thousand subnets.
    kept: list[ipaddress.IPv4Network] = []
    for network in sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen)):
        if kept and int(network.broadcast_address) <= int(kept[-1].broadcast_address):
            continue
        kept.append(network)
    return kept


def iter_sweep_addresses(network: ipaddress.IPv4Network) -> Iterator[str]:
    """The addresses a sweep will try, one at a time: hosts only, no network or broadcast.

    A generator, so a range of any size is walked without being held.
    """
    members = network if network.prefixlen >= 31 else network.hosts()
    return (str(address) for address in members)


def sweep_addresses(network: ipaddress.IPv4Network) -> list[str]:
    """The addresses a sweep will try: hosts only, no network or broadcast."""
    return list(iter_sweep_addresses(network))


def sweep_count(network: ipaddress.IPv4Network) -> int:
    """How many addresses :func:`sweep_addresses` holds, without listing them."""
    # A /31 or /32 has no network/broadcast split.
    return network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2


def _networks(
    network: ipaddress.IPv4Network | str | Iterable[ipaddress.IPv4Network | str],
) -> list[ipaddress.IPv4Network]:
    """One subnet or several, as the sweeps take them, parsed as one."""
    if isinstance(network, (str, ipaddress.IPv4Network)):
        items: list[Any] = [network]
    else:
        items = list(network)
    return parse_subnets(items)


# What an SSH banner is worth. Cisco's own SSH implementations version
# themselves differently per train, which is genuinely useful — and genuinely
# not reliable enough to act on unattended, because a modern XR7 box answers
# with an OpenSSH banner like any Linux host. So this produces a suggestion,
# and `disconet-collector finalize` replaces it afterwards with what the
# device itself said. The banner markers themselves are on each
# `Platform` in platforms.py.


def os_hint(banner: str) -> str:
    """An OS guess from the SSH banner, or "" when the banner does not say."""
    return hint_from_banner(banner)


def protocol_for(port: int) -> str:
    """How a device found listening on this port is logged in to: "" is SSH."""
    return TELNET if int(port) == TELNET_PORT else ""


# The address was never asked: the jump host's shell failed on its batch.
NOT_PROBED = "not probed"


def _probe_many(
    addresses: Iterable[str], port: int, timeout: float, workers: int
) -> Iterator[tuple[str, str, str]]:
    """(address, state, banner) for each address, in order, from this machine.

    Threads rather than async: the work is entirely waiting on sockets, and a
    thread pool is what the rest of this tool already uses to wait on
    sessions. The addresses are taken a window at a time, so a range of any
    size is neither listed nor queued whole.
    """
    workers = max(1, workers)

    def probe(address: str) -> tuple[str, str, str]:
        return (address, *probe_outcome(address, port, timeout))

    pending = iter(addresses)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while window := list(islice(pending, workers * 16)):
            yield from pool.map(probe, window)


def _swept(
    networks: Sequence[ipaddress.IPv4Network], skip: set[str]
) -> tuple[Iterator[tuple[str, str]], int]:
    """(subnet, address) for every address to ask, lazily, and how many there are."""
    total = sum(sweep_count(net) for net in networks) - sum(
        1 for address in skip if any(_is_swept(address, net) for net in networks)
    )
    members = (
        (str(net), address)
        for net in networks for address in iter_sweep_addresses(net)
        if address not in skip
    )
    return members, total


def sweep(
    network: ipaddress.IPv4Network | str | Iterable[ipaddress.IPv4Network | str],
    port: int = SSH_PORT,
    timeout: float = DEFAULT_SWEEP_TIMEOUT,
    workers: int = DEFAULT_SWEEP_WORKERS,
    progress: Callable[[int, int], None] | None = None,
    exclude: Iterable[str] = (),
) -> list[Host]:
    """Every address in the subnet(s) with a listener on ``port``, from this machine.

    ``exclude`` names addresses already found, so the telnet pass asks only
    the ones SSH left silent. :func:`survey` is the fuller question: both
    ports, listed addresses too, and what became of the ones that were silent.
    """
    networks = _networks(network)
    members, total = _swept(networks, set(exclude))
    sources: dict[str, str] = {}
    protocol = protocol_for(port)
    found: list[Host] = []
    done = 0

    def addresses() -> Iterator[str]:
        for source, address in members:
            sources[address] = source
            yield address

    log.info(
        "sweeping %s (%d addresses) on TCP/%d",
        ", ".join(str(net) for net in networks), total, port,
    )
    for address, state, banner in _probe_many(addresses(), port, timeout, workers):
        source = sources.pop(address)
        done += 1
        if progress:
            progress(done, total)
        if state == OPEN:
            # A telnet listener opens with option negotiation, not a
            # version string: there is no banner worth keeping or reading.
            found.append(
                Host(
                    address=address,
                    os="" if protocol else os_hint(banner),
                    source=f"sweep {source}" + (f" on TCP/{port}" if protocol else ""),
                    banner="" if protocol else banner,
                    reachable=True,
                    protocol=protocol,
                    port=int(port),
                )
            )
    log.info("%d of %d addresses answered on TCP/%d", len(found), total, port)
    return found


# --------------------------------------------------------------------------
# Sweeping from the jump host instead
# --------------------------------------------------------------------------

# The probe the jump host runs, one batch of addresses at a time. Bash's
# /dev/tcp is used rather than nc, which is absent or a different implementation
# on half of the Linux builds a jump host runs; `timeout` bounds each attempt so
# one filtered address cannot stall the batch. An address with a listener is
# echoed as OPEN, any other as SHUT with the exit status that says why: 124 is
# `timeout` ending the attempt, anything else is bash's own connect failing.
#
# The only part of it that varies is the address list, and every address in
# it has been through `ipaddress` first (:func:`_checked_addresses`), whether
# it came from a subnet or from a file. That is the same discipline the ping
# probe follows in collector.py, for the same reason: a template with a
# validated substitution cannot be talked into running something else.
JUMP_PROBE_TEMPLATE = (
    "for a in {addresses}; do "
    "(timeout {timeout} bash -c \"exec 3<>/dev/tcp/$a/{port}\" 2>/dev/null "
    "&& echo \"OPEN $a\" || echo \"SHUT $a $?\") & done; wait"
)

# Asked once before the first batch, and the only other string sent to the
# jump host's shell: whether it has the two things the probe is made of. A
# jump host without them answers every batch with silence, and silence read
# as "nothing is listening" is a wrong testbed nobody was told about.
JUMP_CHECK_COMMAND = "bash -c 'command -v timeout >/dev/null && echo SWEEP_READY'"
JUMP_CHECK_ANSWER = "SWEEP_READY"
JUMP_TIMEOUT_STATUS = 124

# How many addresses go into one shell command. Every one of them is a
# backgrounded subshell, so this is also the concurrency: enough to be quick,
# well short of what would make a jump host's process table interesting.
JUMP_BATCH = 64
JUMP_BATCH_TIMEOUT = 120

_OPEN_LINE = re.compile(r"^OPEN\s+(?P<address>\d{1,3}(?:\.\d{1,3}){3})\s*$", re.MULTILINE)
_SHUT_LINE = re.compile(
    r"^SHUT\s+(?P<address>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<status>\d+)\s*$", re.MULTILINE
)


def _checked_addresses(addresses: Iterable[str]) -> list[str]:
    """The addresses as `ipaddress` writes them, or an error: what goes into the shell command."""
    checked = []
    for address in addresses:
        try:
            checked.append(str(ipaddress.IPv4Address(str(address))))
        except ValueError as exc:
            raise InventoryError(
                f"{address!r} is not an IPv4 address and was not sent to the jump host"
            ) from exc
    return checked


def jump_cannot_sweep(jump: Any) -> str:
    """Why this jump host cannot run the sweep, or "" when it can.

    The probe is bash's /dev/tcp bounded by `timeout`: a Linux jump host with
    bash and coreutils. Anything else — a network device used as the jump, a
    restricted shell — is said here, before a sweep that would come back
    empty and be believed.
    """
    try:
        answer = str(jump.execute(JUMP_CHECK_COMMAND, timeout=JUMP_BATCH_TIMEOUT))
    except Exception as exc:  # noqa: BLE001 - whatever it raised is the reason
        return f"its shell did not run the check ({type(exc).__name__})"
    if JUMP_CHECK_ANSWER not in answer:
        return "its shell has no bash, or no `timeout` command, and the sweep is made of both"
    return ""


def _jump_states(
    jump: Any, addresses: Sequence[str], port: int, timeout: float, batch: int = JUMP_BATCH
) -> dict[str, str]:
    """What each address came to on ``port``, asked from the jump host, one batch at a time.

    An address the shell said nothing about — its batch failed, or its line
    was lost — is NOT_PROBED, never taken for one that did not answer. A
    refusal here is "bash could not connect": the jump host's shell does not
    tell a refused connection from one it had no route for.
    """
    states: dict[str, str] = {}
    members = _checked_addresses(addresses)
    for start in range(0, len(members), max(1, batch)):
        chunk = members[start:start + max(1, batch)]
        command = JUMP_PROBE_TEMPLATE.format(
            addresses=" ".join(chunk),
            # Whole seconds: not every `timeout` on a jump host takes a fraction.
            timeout=max(1, int(-(-float(timeout) // 1))),
            port=int(port),
        )
        try:
            output = str(jump.execute(command, timeout=JUMP_BATCH_TIMEOUT))
        except Exception as exc:  # noqa: BLE001 - one dead batch is not the sweep
            log.warning(
                "sweep batch from the jump host failed (%s); its %d address(es) were not probed",
                type(exc).__name__, len(chunk),
            )
            output = ""
        asked = set(chunk)
        for match in _SHUT_LINE.finditer(output):
            if match.group("address") in asked:
                states[match.group("address")] = (
                    TIMED_OUT if int(match.group("status")) == JUMP_TIMEOUT_STATUS else REFUSED
                )
        for match in _OPEN_LINE.finditer(output):
            if match.group("address") in asked:
                states[match.group("address")] = OPEN
        for address in chunk:
            states.setdefault(address, NOT_PROBED)
    return states


def sweep_via_jump(
    network: ipaddress.IPv4Network | str | Iterable[ipaddress.IPv4Network | str],
    jump: Any,
    port: int = SSH_PORT,
    timeout: float = DEFAULT_SWEEP_TIMEOUT,
    batch: int = JUMP_BATCH,
    progress: Callable[[int, int], None] | None = None,
    exclude: Iterable[str] = (),
) -> list[Host]:
    """The same sweep, run from the jump host, for a subnet this machine cannot see.

    Which is the normal case: a management range is reachable from the jump host
    and from nowhere else, so a sweep run locally would report the whole subnet
    dead and be believed. ``jump`` is a connected pyATS linux device — the same
    object the collection uses — so password authentication, banners and the
    jump host's own login quirks are already handled.

    No banner is collected here. Reading one would mean holding each session
    open through the shell, and the OS guess it feeds is a suggestion that
    finalize replaces anyway.
    """
    networks = _networks(network)
    members, total = _swept(networks, set(exclude))
    protocol = protocol_for(port)
    found: list[Host] = []
    done = 0
    jump_name = getattr(jump, "name", "jump host")
    log.info(
        "sweeping %s (%d addresses) on TCP/%d from %s",
        ", ".join(str(net) for net in networks), total, port, jump_name,
    )
    # Batches never straddle two subnets, so every answer is attributed to
    # the subnet it was found in.
    pending = iter(members)
    held: tuple[str, str] | None = next(pending, None)
    while held is not None:
        source = held[0]
        chunk = [held[1]]
        held = None
        for item in pending:
            if item[0] != source or len(chunk) >= max(1, batch):
                held = item
                break
            chunk.append(item[1])
        states = _jump_states(jump, chunk, port, timeout, batch)
        for address in chunk:
            if states[address] == OPEN:
                found.append(
                    Host(
                        address=address,
                        source=f"sweep {source} via {jump_name}" + (f" on TCP/{port}" if protocol else ""),
                        reachable=True,
                        protocol=protocol,
                        port=int(port),
                    )
                )
        done += len(chunk)
        if progress:
            progress(done, total)
    log.info("%d of %d addresses answered on TCP/%d", len(found), total, port)
    return dedupe(found)


# --------------------------------------------------------------------------
# The survey: both ports, every address, and what became of the silent ones
# --------------------------------------------------------------------------


THIS_MACHINE = "this machine"


class LocalProber:
    """Asks from this machine."""

    def __init__(
        self, timeout: float = DEFAULT_SWEEP_TIMEOUT, workers: int = DEFAULT_SWEEP_WORKERS
    ) -> None:
        self.timeout = timeout
        self.workers = workers
        self.where = THIS_MACHINE

    def states(self, addresses: Sequence[str], port: int) -> dict[str, tuple[str, str]]:
        return {
            address: (state, banner)
            for address, state, banner in _probe_many(addresses, port, self.timeout, self.workers)
        }


class JumpProber:
    """Asks from the jump host's shell. No banner: see :func:`sweep_via_jump`."""

    def __init__(
        self, jump: Any, timeout: float = DEFAULT_SWEEP_TIMEOUT, batch: int = JUMP_BATCH
    ) -> None:
        self.jump = jump
        self.timeout = timeout
        self.batch = batch
        self.where = str(getattr(jump, "name", "") or "the jump host")

    def states(self, addresses: Sequence[str], port: int) -> dict[str, tuple[str, str]]:
        found = _jump_states(self.jump, addresses, port, self.timeout, self.batch)
        return {address: (state, "") for address, state in found.items()}


# How many silent addresses are kept by name. Every one is counted; past this
# many the list stops growing, because a sweep of a large range is mostly
# addresses with nothing on them and their names are the range itself.
SILENT_KEPT = 10000

# What one address is reported as when its two ports disagree. A port that
# was never asked comes first: the address may have a listener on it, and
# calling it silent on the word of the other port would be a guess. After
# that a refusal on either port, which is a live host and the fact worth having.
_SILENT_ORDER = (NOT_PROBED, ERROR, REFUSED, UNREACHABLE, TIMED_OUT)


@dataclass
class Survey:
    """What asking every address on TCP/22 and TCP/23 found."""

    # Every device to write: each address that answered, and each one a list
    # named that did not — the operator said it exists, so it is kept, marked
    # (`reachable` False, or None where it was never asked) and reported.
    hosts: list[Host] = field(default_factory=list)
    where: str = ""
    probed: int = 0
    ssh: int = 0
    telnet: int = 0
    # Every silent address is counted by what its silence was; the names are
    # kept up to SILENT_KEPT of each.
    counts: dict[str, int] = field(default_factory=dict)
    silent: dict[str, list[str]] = field(default_factory=dict)
    # The listed addresses among them, with what each came to.
    listed_silent: dict[str, str] = field(default_factory=dict)
    # A list that says one protocol where the device answered on the other.
    disagreements: list[str] = field(default_factory=list)
    # What this machine said where the probe itself failed, by address.
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def answered(self) -> int:
        return self.ssh + self.telnet

    def count(self, state: str) -> int:
        return self.counts.get(state, 0)

    def addresses(self, state: str) -> list[str]:
        return self.silent.get(state, [])


def survey(
    networks: Iterable[ipaddress.IPv4Network | str] = (),
    listed: Iterable[Host] = (),
    prober: Any = None,
    progress: Callable[[int, int], None] | None = None,
    exclude: Iterable[str] = (),
    chunk: int = 1024,
) -> Survey:
    """Ask every address how it is logged in to: TCP/22, then TCP/23 where 22 is silent.

    The addresses are the ones a list named and every host address of every
    subnet; a listed address is asked exactly as a swept one is, because a
    list says a device exists and nothing about how it is reached. What
    answers is written from the evidence: `ssh` on 22, or `telnet` on 23 for
    an address 22 left silent. An address that answers both is an SSH device.
    A device its list declares as telnet is asked on 23 first, and on 22
    only if 23 is silent.

    ``exclude`` are addresses not to ask at all — the jump host's own.
    No size is refused; ``chunk`` only bounds how many are in hand at once.
    """
    prober = prober or LocalProber()
    parsed = _networks(list(networks)) if networks else []
    named = {host.address: host for host in dedupe(listed)}
    skip = set(exclude)
    result = Survey(where=prober.where)
    total = survey_total(parsed, named.values(), skip)

    def targets() -> Iterator[tuple[str, str]]:
        for address, host in named.items():
            if address not in skip:
                yield host.source, address
        for net in parsed:
            for address in iter_sweep_addresses(net):
                if address not in named and address not in skip:
                    yield f"sweep {net}", address

    def silent(address: str, states: Iterable[str]) -> str:
        seen = set(states)
        state = next((kind for kind in _SILENT_ORDER if kind in seen), TIMED_OUT)
        result.counts[state] = result.counts.get(state, 0) + 1
        kept = result.silent.setdefault(state, [])
        if len(kept) < SILENT_KEPT:
            kept.append(address)
        return state

    via = "" if prober.where == THIS_MACHINE else f" via {prober.where}"
    pending = targets()
    while window := list(islice(pending, max(1, chunk))):
        sources = {address: source for source, address in window}
        # SSH first for every address, one the list calls telnet included: a
        # device that answers SSH is written as ssh, and the list's word is
        # said to differ. 0.5.0 asked such an address TCP/23 first and wrote
        # it as telnet even where SSH answered.
        on_ssh = prober.states(list(sources), SSH_PORT)
        ask_telnet = [a for a in sources if on_ssh.get(a, (NOT_PROBED, ""))[0] != OPEN]
        on_telnet = prober.states(ask_telnet, TELNET_PORT) if ask_telnet else {}

        for address, source in sources.items():
            ssh_state, banner = on_ssh.get(address, ("", ""))
            telnet_state = on_telnet.get(address, ("", ""))[0]
            host = named.get(address)
            if telnet_state == OPEN and ssh_state != OPEN:
                protocol, port, banner = TELNET, TELNET_PORT, ""
            elif ssh_state == OPEN:
                protocol, port = "", SSH_PORT
            else:
                state = silent(address, [s for s in (ssh_state, telnet_state) if s])
                if state == ERROR and len(result.errors) < SILENT_KEPT:
                    result.errors[address] = banner if ssh_state == ERROR else on_telnet[address][1]
                if host is not None:
                    host.reachable = None if state == NOT_PROBED else False
                    host.port = 0
                    result.listed_silent[address] = state
                    result.hosts.append(host)
                continue
            if host is None:
                host = Host(address=address, source=f"{source}{via}")
            elif host.listed_protocol and host.listed_protocol != (protocol or "ssh"):
                result.disagreements.append(
                    f"{address} is listed as {host.listed_protocol} and answered on "
                    f"TCP/{port}; it is written as {protocol or 'ssh'}"
                )
            host.protocol, host.port, host.reachable = protocol, port, True
            host.banner = banner
            host.os = host.os or os_hint(banner)
            if protocol:
                result.telnet += 1
            else:
                result.ssh += 1
            result.hosts.append(host)
        result.probed += len(sources)
        if progress:
            progress(result.probed, max(total, result.probed))
    log.info(
        "%d of %d address(es) answered from %s: %d on TCP/%d, %d on TCP/%d only",
        result.answered, result.probed, result.where, result.ssh, SSH_PORT, result.telnet, TELNET_PORT,
    )
    return result


def survey_total(
    networks: Iterable[ipaddress.IPv4Network | str] = (),
    listed: Iterable[Host] = (),
    exclude: Iterable[str] = (),
) -> int:
    """How many addresses :func:`survey` will ask, without asking any."""
    parsed = _networks(list(networks)) if networks else []
    skip = set(exclude)
    named = {host.address for host in listed}
    inside = sum(
        1 for address in named | skip if any(_is_swept(address, net) for net in parsed)
    )
    return len(named - skip) + sum(sweep_count(net) for net in parsed) - inside


def _is_swept(address: str, network: ipaddress.IPv4Network) -> bool:
    """Whether the sweep of this subnet asks this address: in it, and not its network or broadcast."""
    try:
        member = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    if member not in network:
        return False
    return network.prefixlen >= 31 or member not in (network.network_address, network.broadcast_address)


def sort_hosts(hosts: Iterable[Host]) -> list[Host]:
    """Addresses in numeric order, which is the order an engineer expects.

    String order puts .10 before .9 and makes a reviewed list look shuffled.
    """
    return sorted(hosts, key=lambda host: int(ipaddress.ip_address(host.address)))
