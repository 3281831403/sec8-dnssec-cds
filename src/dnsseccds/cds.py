"""Child CDS records validated into a parent DS set.

A child zone publishes CDS records that name a key tag, an algorithm, a digest
type and a digest.  The parent accepts a record only when a DNSKEY of the same
owner and algorithm hashes to that digest; the digest covers the canonical owner
name followed by the DNSKEY RDATA.  A record of all zeroes asks the parent to
drop the DS set.  The plan walks parse, shape, canonical, digest, policy and
settle; a plan may only be applied once, and the zone serial moves by one.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct

ERROR = "invalid cds object"

STAGES = ["parse", "shape", "canonical", "digest", "policy", "settle"]

MODES = {
    "default": {"max_records": 8, "hold_down": 3600, "max_ttl": 86400},
    "rapid": {"max_records": 4, "hold_down": 300, "max_ttl": 3600},
}
DEFAULT_MODE = "default"

ALGORITHMS = (8, 13, 14)
DIGEST_SIZES = {2: 64, 4: 96}
LABEL = re.compile(r"[a-z0-9-]+")
HEX = frozenset("0123456789abcdef")


def limits(mode=DEFAULT_MODE):
    """Return the caps that a plan in this mode must obey."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = MODES[mode]
    return {
        "mode": mode,
        "max_records": entry["max_records"],
        "hold_down": entry["hold_down"],
        "max_ttl": entry["max_ttl"],
    }


def _lines(text):
    for raw in str(text).splitlines():
        body = raw.split(";", 1)[0].strip()
        if body:
            yield body


def _owner(value):
    text = str(value).strip().lower()
    if not text.endswith(".") or len(text) > 253 or ".." in text:
        raise ValueError(ERROR)
    for label in text[:-1].split("."):
        if not 1 <= len(label) <= 63 or not LABEL.fullmatch(label):
            raise ValueError(ERROR)
    return text


def _int(value, low, high):
    try:
        number = int(str(value))
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _hex(value):
    text = str(value).strip().lower()
    if not text or any(item not in HEX for item in text):
        raise ValueError(ERROR)
    return text


def parse_cds(text):
    """Read CDS records in presentation format."""
    records = []
    for line in _lines(text):
        parts = line.split()
        if len(parts) != 8:
            raise ValueError(ERROR)
        owner, ttl, klass, rtype, keytag, algorithm, digest_type, digest = parts
        if klass != "IN" or rtype != "CDS":
            raise ValueError(ERROR)
        records.append(
            {
                "owner": _owner(owner),
                "ttl": _int(ttl, 0, 604800),
                "keytag": _int(keytag, 0, 65535),
                "algorithm": _int(algorithm, 0, 255),
                "digest_type": _int(digest_type, 0, 255),
                "digest": _hex(digest),
            }
        )
    return records


def parse_dnskey(text):
    """Read DNSKEY records in presentation format."""
    records = []
    for line in _lines(text):
        parts = line.split()
        if len(parts) != 8:
            raise ValueError(ERROR)
        owner, ttl, klass, rtype, flags, protocol, algorithm, material = parts
        if klass != "IN" or rtype != "DNSKEY":
            raise ValueError(ERROR)
        try:
            key = base64.b64decode(material, validate=True)
        except Exception as exc:
            raise ValueError(ERROR) from exc
        number_flags = _int(flags, 0, 65535)
        number_protocol = _int(protocol, 0, 255)
        number_algorithm = _int(algorithm, 0, 255)
        rdata = struct.pack("!HBB", number_flags, number_protocol, number_algorithm) + key
        records.append(
            {
                "owner": _owner(owner),
                "ttl": _int(ttl, 0, 604800),
                "flags": number_flags,
                "protocol": number_protocol,
                "algorithm": number_algorithm,
                "rdata": rdata,
            }
        )
    return records


def key_tag(rdata):
    """The RFC 4034 key tag of DNSKEY RDATA."""
    payload = bytes(rdata)
    total = 0
    for index, item in enumerate(payload):
        if index % 2 == 0:
            total += item << 8
        else:
            total += item
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def _wire(owner):
    labels = str(owner).rstrip(".").lower().split(".")
    packed = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    return packed + b"\x00"


def ds_digest(owner, rdata, digest_type):
    """The DS digest of one DNSKEY under a canonical owner name."""
    payload = _wire(owner) + bytes(rdata)
    if int(digest_type) == 2:
        return hashlib.sha256(payload).hexdigest()
    if int(digest_type) == 4:
        return hashlib.sha384(payload).hexdigest()
    raise ValueError(ERROR)


def is_delete(record):
    """True for the all zero record that asks for the DS set to be dropped."""
    if int(record["keytag"]) != 0 or int(record["algorithm"]) != 0:
        return False
    if int(record["digest_type"]) != 0:
        return False
    return record["digest"] in ("00", "0")


def match_cds(cds_records, dnskey_records):
    """Pair every CDS record with a DNSKEY that hashes to it."""
    matches = []
    stale = []
    delete = False
    for record in cds_records:
        if is_delete(record):
            delete = True
            continue
        found = None
        for key in dnskey_records:
            if key["owner"] != record["owner"]:
                continue
            if key["algorithm"] != record["algorithm"]:
                continue
            if key_tag(key["rdata"]) != record["keytag"]:
                continue
            if ds_digest(record["owner"], key["rdata"], record["digest_type"]) != record["digest"]:
                continue
            found = [record["keytag"], record["algorithm"], record["digest_type"], record["digest"]]
            break
        if found is None:
            stale.append(record)
        else:
            matches.append(found)
    return {"matches": matches, "stale": stale, "delete": delete}


def _refuse(result, attempted, reason):
    result["reason"] = reason
    result["stages"] = list(attempted)
    result["records"] = None
    return result


def plan_update(cds_text, dnskey_text, now, state, mode=DEFAULT_MODE):
    """Build a DS update plan and report the first stage that refuses."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "records": None,
        "serial": state["serial"],
        "now": int(now),
        "mode": mode,
    }
    attempted = ["parse"]
    try:
        cds_records = parse_cds(cds_text)
        dnskey_records = parse_dnskey(dnskey_text)
    except ValueError:
        return _refuse(result, attempted, "malformed_record")
    result["stage"] = "shape"
    attempted.append("shape")
    if not cds_records or len(cds_records) > caps["max_records"]:
        return _refuse(result, attempted, "record_count")
    for record in cds_records:
        if record["ttl"] > caps["max_ttl"]:
            return _refuse(result, attempted, "ttl_too_large")
        if is_delete(record):
            if record["digest"] not in ("00", "0"):
                return _refuse(result, attempted, "malformed_delete")
            continue
        if record["algorithm"] not in ALGORITHMS:
            return _refuse(result, attempted, "unknown_algorithm")
        if record["digest_type"] not in DIGEST_SIZES:
            return _refuse(result, attempted, "unknown_digest_type")
        if len(record["digest"]) != DIGEST_SIZES[record["digest_type"]]:
            return _refuse(result, attempted, "bad_digest_length")
    for key in dnskey_records:
        if key["flags"] not in (256, 257) or key["protocol"] != 3:
            return _refuse(result, attempted, "malformed_dnskey")
        if key["algorithm"] not in ALGORITHMS:
            return _refuse(result, attempted, "unknown_algorithm")
        if len(key["rdata"]) <= 4:
            return _refuse(result, attempted, "malformed_dnskey")
    result["stage"] = "canonical"
    attempted.append("canonical")
    seen = {}
    collected = []
    try:
        for record in cds_records:
            if record["owner"] != state["zone"]:
                raise ValueError(ERROR)
            key = (record["keytag"], record["algorithm"], record["digest_type"])
            if key in seen:
                if seen[key] != record["digest"]:
                    raise ValueError(ERROR)
                continue
            seen[key] = record["digest"]
            collected.append(record)
    except ValueError:
        return _refuse(result, attempted, "noncanonical_records")
    ordered = sorted(
        collected,
        key=lambda item: (item["keytag"], item["algorithm"], item["digest_type"]),
    )
    result["stage"] = "digest"
    attempted.append("digest")
    try:
        outcome = match_cds(ordered, dnskey_records)
    except ValueError:
        return _refuse(result, attempted, "malformed_record")
    if outcome["stale"]:
        return _refuse(result, attempted, "stale_record")
    result["stage"] = "policy"
    attempted.append("policy")
    if outcome["delete"]:
        if outcome["matches"]:
            return _refuse(result, attempted, "delete_conflict")
        result["stage"] = "settle"
        attempted.append("settle")
        result.update(
            state="delete",
            stage="settle",
            reason="",
            stages=list(attempted),
            records=[],
        )
        return result
    if not outcome["matches"]:
        return _refuse(result, attempted, "empty_records")
    if int(now) - int(state["published_at"]) < caps["hold_down"]:
        result.update(
            state="waiting",
            stage="policy",
            reason="hold_down",
            stages=list(attempted),
            records=outcome["matches"],
        )
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="ready",
        stage="settle",
        reason="",
        stages=list(attempted),
        records=outcome["matches"],
    )
    return result


def apply_update(state, plan):
    """Apply a ready plan once; the zone serial moves by exactly one."""
    if plan["state"] not in ("ready", "delete"):
        raise ValueError(ERROR)
    if int(plan["serial"]) != state["serial"]:
        raise ValueError(ERROR)
    state["ds"] = sorted(
        [list(item) for item in plan["records"]],
        key=lambda item: (item[0], item[1], item[2]),
    )
    state["serial"] += 1
    state["published_at"] = int(plan["now"])
    return {
        "state": "applied" if plan["state"] == "ready" else "deleted",
        "serial": state["serial"],
        "ds": [list(item) for item in state["ds"]],
    }


def cds_status(state):
    """Summarise the parent side DS set and its serial."""
    return {
        "zone": state["zone"],
        "serial": state["serial"],
        "published_at": state["published_at"],
        "count": len(state["ds"]),
        "ds": sorted([list(item) for item in state["ds"]], key=lambda item: (item[0], item[1], item[2])),
    }
