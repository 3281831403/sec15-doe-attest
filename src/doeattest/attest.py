"""PCIe DOE attestation: object TLV folding, digest selection and measurement."""

from __future__ import annotations

import hashlib

__all__ = (
    "ALGOS",
    "OBJECT_TYPES",
    "POLICIES",
    "STAGES",
    "binding",
    "parse_chain",
    "parse_digests",
    "parse_object",
    "profile",
    "run_attest",
    "transcript",
)

ERROR = "invalid doe attestation"
STAGES = ("object", "digest", "certificate", "challenge", "measurement")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
OBJECT_TYPES = ("01", "02", "03", "04", "05")
ATTEST_TYPE = "02"
ALGOS = {"sha256": 32, "sha384": 48}
HEX = frozenset("0123456789abcdef")
HEADER_BYTES = 8
MAX_OBJECT = 256
MAX_PAYLOAD = 252
MAX_DIGESTS = 8
MAX_CHAIN = 4
CHAIN_LIMIT = 2048
MIN_DER = 128
MAX_DER = 2048
MIN_STRICT_BYTES = 256

OBJECT_FIELDS = frozenset({"vendor", "type", "instance", "payload"})
CHAIN_FIELDS = frozenset({"index", "der"})
CASE_FIELDS = frozenset({"object", "algo", "digests", "challenge", "slot"})
REQUEST_FIELDS = frozenset(
    {"object", "algo", "digests", "chain", "challenge", "slot", "binding"}
)


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _hex_any(value, limit=None):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    if not value.isascii():
        raise ValueError(ERROR)
    if len(value) % 2:
        raise ValueError(ERROR)
    if limit is not None and len(value) > limit:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _slot(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 7:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the object budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "object_types": list(OBJECT_TYPES),
        "algos": sorted(ALGOS),
        "max_object": MAX_OBJECT,
        "max_digests": MAX_DIGESTS,
        "max_chain": MAX_CHAIN,
        "chain_limit": CHAIN_LIMIT,
    }


def parse_object(obj):
    """Fold one DOE data object header and payload."""
    if not isinstance(obj, dict) or set(obj) != OBJECT_FIELDS:
        raise ValueError(ERROR)
    vendor = _hex(obj["vendor"], 4)
    kind = _hex(obj["type"], 2)
    if kind not in OBJECT_TYPES:
        raise ValueError(ERROR)
    instance = _hex(obj["instance"], 2)
    payload = _hex_any(obj["payload"], MAX_PAYLOAD * 2)
    total = HEADER_BYTES + len(payload) // 2
    if total > MAX_OBJECT or total % 4:
        raise ValueError(ERROR)
    return {
        "vendor": vendor,
        "type": kind,
        "instance": instance,
        "payload": payload,
        "size": total,
    }


def parse_digests(entries, algo="sha256"):
    """Fold one digest list for the named algorithm."""
    if not isinstance(algo, str) or algo not in ALGOS:
        raise ValueError(ERROR)
    width = ALGOS[algo] * 2
    if not isinstance(entries, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(entries) <= MAX_DIGESTS:
        raise ValueError(ERROR)
    seen = set()
    for entry in entries:
        _hex(entry, width)
        if entry in seen:
            raise ValueError(ERROR)
        seen.add(entry)
    return {"algo": algo, "digests": sorted(entries)}


def parse_chain(entries):
    """Fold one certificate chain keeping slot order and size budget."""
    if not isinstance(entries, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(entries) <= MAX_CHAIN:
        raise ValueError(ERROR)
    total = 0
    chain = []
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != CHAIN_FIELDS:
            raise ValueError(ERROR)
        index = entry["index"]
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError(ERROR)
        if index != position:
            raise ValueError(ERROR)
        der = _hex_any(entry["der"], MAX_DER)
        if not MIN_DER <= len(der) <= MAX_DER:
            raise ValueError(ERROR)
        total += len(der) // 2
        chain.append(der)
    if total > CHAIN_LIMIT:
        raise ValueError(ERROR)
    return {"chain": chain, "size": total}


def transcript(case):
    """Join the challenge case into its canonical transcript."""
    if not isinstance(case, dict) or set(case) != CASE_FIELDS:
        raise ValueError(ERROR)
    obj = parse_object(case["object"])
    if obj["type"] != ATTEST_TYPE:
        raise ValueError(ERROR)
    digests = parse_digests(case["digests"], case["algo"])
    slot = _slot(case["slot"])
    if slot >= len(digests["digests"]):
        raise ValueError(ERROR)
    challenge = _hex(case["challenge"], 32)
    return "|".join(
        (
            obj["vendor"],
            obj["type"],
            obj["instance"],
            case["algo"],
            digests["digests"][slot],
            challenge,
            "%02x" % slot,
        )
    )


def binding(case):
    """Fold the transcript into the attestation binding octets."""
    material = "doe-attest|" + transcript(case)
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "slot": -1,
        "digest": "",
        "binding": "",
        "confirmed": False,
    }


def run_attest(request, policy=DEFAULT_POLICY):
    """Walk object, digest, certificate, challenge and measurement."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        obj = parse_object(request["object"])
        if obj["type"] != ATTEST_TYPE:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("object", "object_invalid")
    try:
        digests = parse_digests(request["digests"], request["algo"])
        slot = _slot(request["slot"])
        if slot >= len(digests["digests"]):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("digest", "digest_invalid")
    try:
        chain = parse_chain(request["chain"])
    except (ValueError, TypeError):
        return _reject("certificate", "certificate_invalid")
    case = {
        "object": request["object"],
        "algo": request["algo"],
        "digests": digests["digests"],
        "challenge": request["challenge"],
        "slot": slot,
    }
    try:
        claimed = _hex(request["binding"], 64)
        if claimed != binding(case):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("challenge", "challenge_mismatch")
    try:
        if policy == "strict":
            if request["algo"] != "sha384":
                raise ValueError(ERROR)
            if chain["size"] < MIN_STRICT_BYTES:
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("measurement", "measurement_invalid")
    return {
        "state": "attested",
        "stage": "measurement",
        "reason": "",
        "stages": list(STAGES),
        "slot": slot,
        "digest": digests["digests"][slot],
        "binding": binding(case),
        "confirmed": True,
    }