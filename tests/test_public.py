"""Public smoke tests for CDS validation."""

from __future__ import annotations

import base64
import hashlib
import struct

import pytest

from dnsseccds import (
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


def cds_line(owner=OWNER, keytag=None, algorithm=13, kind=2, value=None, ttl=3600, klass="IN"):
    payload = rdata(algorithm=algorithm)
    number = reference_tag(payload) if keytag is None else keytag
    text = reference_digest(owner, payload, kind) if value is None else value
    return "%s %d %s CDS %d %d %d %s" % (owner, ttl, klass, number, algorithm, kind, text)


def state(published_at=NOW - 3600):
    return {"zone": OWNER, "serial": 7, "published_at": published_at, "ds": []}


def test_limits_follow_the_mode() -> None:
    default = limits()
    assert default["mode"] == "default"
    assert (default["max_records"], default["hold_down"], default["max_ttl"]) == (8, 3600, 86400)
    rapid = limits("rapid")
    assert (rapid["max_records"], rapid["hold_down"], rapid["max_ttl"]) == (4, 300, 3600)
    with pytest.raises(ValueError):
        limits("slow")


def test_records_parse_strictly() -> None:
    text = cds_line() + " ; signature follows"
    parsed = parse_cds(text)
    assert len(parsed) == 1
    assert parsed[0]["owner"] == OWNER
    assert parsed[0]["ttl"] == 3600
    assert parsed[0]["digest_type"] == 2
    assert parse_cds(cds_line(owner="EXAMPLE.COM."))[0]["owner"] == OWNER
    assert len(parse_dnskey(dnskey_text())) == 1
    assert parse_dnskey(dnskey_text())[0]["algorithm"] == 13
    for broken in (
        cds_line(klass="CH"),
        cds_line(ttl=700000),
        "example.com. 3600 IN CDS 1 2 3",
        "example.com. 3600 IN CDS 1 2 3 " + "zz" * 32,
        "example.com 3600 IN CDS 1 13 2 " + "ab" * 32,
    ):
        with pytest.raises(ValueError):
            parse_cds(broken)
    with pytest.raises(ValueError):
        parse_dnskey(dnskey_text().replace("IN DNSKEY", "CH DNSKEY"))
    with pytest.raises(ValueError):
        parse_dnskey(dnskey_text().rsplit(" ", 1)[0] + " !!!!")


def test_key_tag_and_digest_match_their_references() -> None:
    payload = rdata()
    assert key_tag(payload) == reference_tag(payload)
    assert ds_digest(OWNER, payload, 2) == reference_digest(OWNER, payload, 2)
    assert ds_digest(OWNER, payload, 4) == reference_digest(OWNER, payload, 4)
    assert len(ds_digest(OWNER, payload, 4)) == 96
    assert ds_digest("a.example.com.", payload, 2) != ds_digest("b.example.com.", payload, 2)
    with pytest.raises(ValueError):
        ds_digest(OWNER, payload, 5)
    assert key_tag(rdata(algorithm=8)) != key_tag(rdata(algorithm=13))


def test_plan_matches_keys_and_handles_delete() -> None:
    line = cds_line()
    plan = plan_update(line, dnskey_text(), NOW, state())
    assert plan["state"] == "ready"
    assert plan["stages"] == ["parse", "shape", "canonical", "digest", "policy", "settle"]
    parsed = parse_cds(line)[0]
    assert plan["records"] == [[parsed["keytag"], 13, 2, parsed["digest"]]]
    stale = plan_update(cds_line(value="ab" * 32), dnskey_text(), NOW, state())
    assert stale["state"] == "rejected"
    assert stale["stage"] == "digest"
    assert stale["reason"] == "stale_record"
    assert stale["records"] is None
    removal = plan_update(cds_line(keytag=0, algorithm=0, kind=0, value="00"), dnskey_text(), NOW, state())
    assert removal["state"] == "delete"
    assert removal["records"] == []
    mixed = plan_update(cds_line() + "\n" + cds_line(keytag=0, algorithm=0, kind=0, value="00"), dnskey_text(), NOW, state())
    assert mixed["reason"] == "delete_conflict"


def test_apply_moves_the_serial_once() -> None:
    plan = plan_update(cds_line(), dnskey_text(), NOW, state())
    zone = state()
    done = apply_update(zone, plan)
    assert done["state"] == "applied"
    assert done["serial"] == 8
    assert zone["serial"] == 8
    assert zone["ds"] == plan["records"]
    assert cds_status(zone)["count"] == 1
    assert cds_status(zone)["ds"] == plan["records"]
    with pytest.raises(ValueError):
        apply_update(zone, plan)
    waiting = plan_update(cds_line(), dnskey_text(), NOW, state(published_at=NOW - 3599))
    assert waiting["state"] == "waiting"
    assert waiting["stage"] == "policy"
    with pytest.raises(ValueError):
        apply_update(state(), waiting)