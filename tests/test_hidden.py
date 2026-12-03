"""Hidden acceptance tests for sec8-dnssec-cds.

Every case is a fixed local vector: no randomness, no clock, no network.
"""

from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path
import struct

_HERE = Path(__file__).resolve()
for _candidate in (
    _HERE.parents[2] / "sec8-dnssec-cds" / "src",
    _HERE.parents[1] / "src",
    _HERE.parent / "src",
):
    if (_candidate / "dnsseccds" / "__init__.py").is_file():
        sys.path.insert(0, str(_candidate))
        break

import pytest  # noqa: E402

from dnsseccds import (  # noqa: E402
    apply_update,
    cds_status,
    ds_digest,
    key_tag,
    limits,
    match_cds,
    parse_cds,
    parse_dnskey,
    plan_update,
)

OWNER = "example.com."
NOW = 10000
KEY = b"\x11\x22\x33\x44\x55\x66"
KEY_TWO = b"\x21\x22\x23\x24\x25\x26"
ZONE = {"zone": OWNER, "serial": 7, "published_at": NOW - 3600, "ds": []}


def rdata(flags=257, protocol=3, algorithm=13, key=KEY):
    return struct.pack("!HBB", flags, protocol, algorithm) + key


def reference_tag(payload):
    total = 0
    for index, item in enumerate(payload):
        total += item << (8 if index % 2 == 0 else 0)
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def wire(owner):
    labels = owner.rstrip(".").split(".")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


def reference_digest(owner, payload, kind=2):
    data = wire(owner) + payload
    if kind == 2:
        return hashlib.sha256(data).hexdigest()
    return hashlib.sha384(data).hexdigest()


def dnskey_text(owner=OWNER, flags=257, algorithm=13, key=KEY):
    material = base64.b64encode(key).decode("ascii")
    return "%s 3600 IN DNSKEY %d 3 %d %s" % (owner, flags, algorithm, material)


def cds_line(owner=OWNER, keytag=None, algorithm=13, kind=2, value=None, ttl=3600, klass="IN", key=KEY):
    payload = rdata(algorithm=algorithm, key=key)
    number = reference_tag(payload) if keytag is None else keytag
    text = reference_digest(owner, payload, kind) if value is None else value
    return "%s %d %s CDS %d %d %d %s" % (owner, ttl, klass, number, algorithm, kind, text)


def zone(published_at=NOW - 3600, serial=7):
    return {"zone": OWNER, "serial": serial, "published_at": published_at, "ds": []}


def test_hidden_plan_orders_and_folds_records() -> None:
    first = cds_line(key=KEY)
    second = cds_line(key=KEY_TWO, algorithm=8)
    first_tag = parse_cds(first)[0]["keytag"]
    second_tag = parse_cds(second)[0]["keytag"]
    assert first_tag != second_tag
    pairs = sorted(((first_tag, first), (second_tag, second)), reverse=True)
    document = "\n".join(item[1] for item in pairs)
    keys = dnskey_text() + "\n" + dnskey_text(algorithm=8, key=KEY_TWO)
    ordered = plan_update(document, keys, NOW, zone())
    assert ordered["state"] == "ready"
    tags = [item[0] for item in ordered["records"]]
    assert tags == sorted(tags)
    duplicate = plan_update(first + "\n" + first, dnskey_text(), NOW, zone())
    assert duplicate["state"] == "ready"
    assert len(duplicate["records"]) == 1
    conflict = plan_update(first + "\n" + cds_line(value="ab" * 32), dnskey_text(), NOW, zone())
    assert conflict["state"] == "rejected"
    assert conflict["stage"] == "canonical"
    assert conflict["reason"] == "noncanonical_records"
    assert conflict["records"] is None


def test_hidden_presentation_parsing_is_strict() -> None:
    assert parse_cds(cds_line(owner="EXAMPLE.COM."))[0]["owner"] == OWNER
    assert parse_cds(cds_line() + " ; trailing note") == parse_cds(cds_line())
    for broken in (
        cds_line(klass="CH"),
        cds_line(klass="in"),
        cds_line(ttl=604801),
        cds_line() + " extra",
        "example.com. 3600 IN CDS 1 13 2 " + "zz" * 32,
        "example.com. 3600 IN CDS 1 13 2 " + "0x" * 32,
    ):
        with pytest.raises(ValueError):
            parse_cds(broken)
    with pytest.raises(ValueError):
        parse_dnskey(dnskey_text().replace("IN DNSKEY", "CH DNSKEY"))
    with pytest.raises(ValueError):
        parse_dnskey(dnskey_text(flags=256).replace("256", "256 3", 1))
    refused = plan_update(cds_line(klass="CH"), dnskey_text(), NOW, zone())
    assert refused["stage"] == "parse"
    assert refused["stages"] == ["parse"]


def test_hidden_digest_covers_owner_and_key_tag() -> None:
    payload = rdata()
    assert key_tag(payload) == reference_tag(payload)
    assert ds_digest(OWNER, payload, 2) == reference_digest(OWNER, payload, 2)
    assert ds_digest(OWNER, payload, 4) == reference_digest(OWNER, payload, 4)
    assert ds_digest("sub.example.com.", payload, 2) != ds_digest(OWNER, payload, 2)
    foreign = cds_line(value=hashlib.sha256(payload).hexdigest())
    refused = plan_update(foreign, dnskey_text(), NOW, zone())
    assert refused["stage"] == "digest"
    assert refused["reason"] == "stale_record"
    wrong_tag = cds_line(keytag=(reference_tag(payload) + 1) % 65536)
    assert plan_update(wrong_tag, dnskey_text(), NOW, zone())["reason"] == "stale_record"
    both = plan_update(cds_line(), dnskey_text(), NOW, zone())
    assert both["state"] == "ready"


def test_hidden_delete_signal_is_separate_from_records() -> None:
    removal = cds_line(keytag=0, algorithm=0, kind=0, value="00")
    plan = plan_update(removal, dnskey_text(), NOW, zone())
    assert plan["state"] == "delete"
    assert plan["stages"] == ["parse", "shape", "canonical", "digest", "policy", "settle"]
    assert plan["records"] == []
    near = plan_update(cds_line(keytag=0, algorithm=0, kind=0, value="01"), dnskey_text(), NOW, zone())
    assert near["state"] == "rejected"
    assert near["stage"] == "shape"
    assert near["reason"] == "unknown_algorithm"
    mixed = plan_update(removal + "\n" + cds_line(), dnskey_text(), NOW, zone())
    assert mixed["state"] == "rejected"
    assert mixed["stage"] == "policy"
    assert mixed["reason"] == "delete_conflict"
    outcome = match_cds(parse_cds(removal), parse_dnskey(dnskey_text()))
    assert outcome == {"matches": [], "stale": [], "delete": True}


def test_hidden_digest_sizes_and_ttl_are_bounded() -> None:
    zone_state = zone()
    assert plan_update(cds_line(kind=4, value=None), dnskey_text(), NOW, zone_state)["state"] == "ready"
    short = plan_update(cds_line(kind=2, value="ab" * 48), dnskey_text(), NOW, zone_state)
    assert short["stage"] == "shape"
    assert short["reason"] == "bad_digest_length"
    long_sha384 = plan_update(cds_line(kind=4, value="ab" * 64), dnskey_text(), NOW, zone_state)
    assert long_sha384["reason"] == "bad_digest_length"
    odd = plan_update(cds_line(kind=5, value="ab" * 32), dnskey_text(), NOW, zone_state)
    assert odd["reason"] == "unknown_digest_type"
    slow = plan_update(cds_line(ttl=90000), dnskey_text(), NOW, zone_state)
    assert slow["stage"] == "shape"
    assert slow["reason"] == "ttl_too_large"
    rapid = plan_update(cds_line(ttl=7200), dnskey_text(), NOW, zone_state, mode="rapid")
    assert rapid["reason"] == "ttl_too_large"


def test_hidden_hold_down_boundary_and_modes() -> None:
    assert limits("rapid")["hold_down"] == 300
    assert limits()["hold_down"] == 3600
    ready = plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 3600))
    assert ready["state"] == "ready"
    waiting = plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 3599))
    assert waiting["state"] == "waiting"
    assert waiting["reason"] == "hold_down"
    assert waiting["stages"] == ["parse", "shape", "canonical", "digest", "policy"]
    rapid_ready = plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 300), mode="rapid")
    assert rapid_ready["state"] == "ready"
    rapid_wait = plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 299), mode="rapid")
    assert rapid_wait["state"] == "waiting"
    assert plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 300))["state"] == "waiting"


def test_hidden_apply_is_single_use_and_sorted() -> None:
    plan = plan_update(cds_line(), dnskey_text(), NOW, zone())
    store = zone()
    done = apply_update(store, plan)
    assert done["serial"] == 8
    assert store["serial"] == 8
    assert store["published_at"] == NOW
    assert done["ds"] == plan["records"]
    with pytest.raises(ValueError):
        apply_update(store, plan)
    assert store["serial"] == 8
    stale = dict(plan)
    stale["serial"] = 6
    with pytest.raises(ValueError):
        apply_update(zone(serial=7), stale)
    status = cds_status(store)
    assert status["count"] == 1
    assert status["zone"] == OWNER


def test_hidden_stage_trace_stops_on_refusal() -> None:
    empty = plan_update("", dnskey_text(), NOW, zone())
    assert empty["stage"] == "shape"
    assert empty["reason"] == "record_count"
    assert empty["records"] is None
    broken = plan_update("example.com. 3600 IN CDS 1 13", dnskey_text(), NOW, zone())
    assert broken["stages"] == ["parse"]
    wrong_class = plan_update(cds_line(klass="CH"), dnskey_text(), NOW, zone())
    assert wrong_class["stage"] == "parse"
    assert wrong_class["stages"] == ["parse"]
    count = plan_update("\n".join([cds_line()] * 9), dnskey_text(), NOW, zone())
    assert count["stage"] == "shape"
    assert count["reason"] == "record_count"
    assert count["stages"] == ["parse", "shape"]
    assert count["records"] is None
    wrong_zone = plan_update(cds_line(owner="other.example.com."), dnskey_text(owner="other.example.com."), NOW, zone())
    assert wrong_zone["stage"] == "canonical"
    assert wrong_zone["stages"] == ["parse", "shape", "canonical"]
    assert wrong_zone["records"] is None


def test_hidden_composite_conflict_and_window() -> None:
    payload = rdata()
    wrong = cds_line(value="ab" * 32)
    conflict = plan_update(wrong + "\n" + cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 5000))
    assert conflict["stage"] == "canonical"
    assert conflict["reason"] == "noncanonical_records"
    stale = plan_update(cds_line(value=reference_digest("other.example.com.", payload, 2)), dnskey_text(), NOW, zone())
    assert stale["stage"] == "digest"
    waiting = plan_update(cds_line(), dnskey_text(), NOW - 100, zone(published_at=NOW - 3600))
    assert waiting["state"] == "waiting"
    assert waiting["records"] is not None
    ready = plan_update(cds_line(), dnskey_text(), NOW, zone(published_at=NOW - 3600))
    assert apply_update(zone(), ready)["state"] == "applied"
    assert limits("rapid")["max_records"] == 4
    assert limits()["max_records"] == 8


def test_hidden_delete_apply_clears_the_set() -> None:
    store = {"zone": OWNER, "serial": 4, "published_at": NOW - 5000, "ds": [[123, 13, 2, "cd" * 32]]}
    plan = plan_update(cds_line(keytag=0, algorithm=0, kind=0, value="00"), dnskey_text(), NOW, store)
    assert plan["state"] == "delete"
    done = apply_update(store, plan)
    assert done["state"] == "deleted"
    assert done["serial"] == 5
    assert done["ds"] == []
    assert cds_status(store)["count"] == 0
    with pytest.raises(ValueError):
        apply_update(store, plan)
    assert store["serial"] == 5