"""netstate — read-only collection of network device state."""

__version__ = "0.4.2"

from netstate.collector import (  # noqa: E402,F401 — the public surface
    ALL_FEATURES,
    DEFAULT_DISCOVERY_MODE,
    DISCOVERY_MODES,
    FEATURE_LABELS,
    PROTOCOL_FEATURES,
    REDACTION_MARKER,
    SERVICE_FEATURES,
    CollectionError,
    CommandNotAllowed,
    CommandPolicy,
    CommandResult,
    DeviceResult,
    OsPlan,
    Snapshot,
    feature_label,
    redact,
    run_collect,
)
from netstate.naming import (  # noqa: E402,F401 — the public surface, after __version__
    interface_capacity,
    is_loopback,
    is_physical,
    location_codes,
    natural_key,
    normalise_hostname,
    normalise_interface,
    site_groups,
    site_of,
)
