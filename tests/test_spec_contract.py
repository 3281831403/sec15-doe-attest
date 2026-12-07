"""Spec-level checks for the DOE attestation five-stage pipeline."""

from __future__ import annotations

import copy
import hashlib

import pytest

from doeattest import binding, parse_chain, parse_digests, parse_object, run_attest, transcript

D1 = hashlib.sha256(b"digest-one").hexdigest()
D2 = hashlib.sha256(b"digest-two").hexdigest()
D3 = hashlib.sha256(b"digest-three").hexdigest()
D384_1 = hashlib.sha384(b"digest-one").hexdigest()
D384_2 = hashlib.sha384(b"digest-two").hexdigest()
CH = hashlib.sha256(b"challenge").hexdigest()[:32]


def obj(kind="02", payload="", vendor="8086", instance="00"):
    return {"vendor": vendor, "type": kind, "instance": instance, "payload": payload}


def der_segment(length):
    return "ab" * length


def chain(lengths=(128, 128)):
    return [{"index": i, "der": der_segment(n)} for i, n in enumerate(lengths)]


# --- object stage -----------------------------------------------------------

def test_vendor_must_be_lowercase_hex():
    with pytest.raises(ValueError):
        parse_object(obj(vendor="80A6"))
    assert parse_object(obj(vendor="80a6"))["vendor"] == "80a6"


def test_total_length_must_be_multiple_of_four():
    # 8-byte header + 2 payload bytes = 10 bytes: not a multiple of four.
    with pytest.raises(ValueError):
        parse_object(obj(payload="aabb"))
    # 12 bytes total is fine.
    assert parse_object(obj(payload="aabbccdd"))["size"] == 12


def test_payload_budget_and_object_cap():
    # 252 payload bytes -> 260 total, over the 256-byte cap.
    with pytest.raises(ValueError):
        parse_object(obj(payload="ab" * 252))
    # 248 payload bytes -> 256 total, divisible by four, legal.
    folded = parse_object(obj(payload="ab" * 248))
    assert folded["size"] == 256


def test_odd_length_and_non_hex_payload_rejected():
    with pytest.raises(ValueError):
        parse_object(obj(payload="abc"))
    with pytest.raises(ValueError):
        parse_object(obj(payload="AB"))


def test_non_string_hex_fields_raise_value_error_not_attribute_error():
    with pytest.raises(ValueError):
        parse_object(obj(payload=1234))
    with pytest.raises(ValueError):
        parse_chain([{"index": 0, "der": 1234}])


# --- digest stage -----------------------------------------------------------

def test_digests_sorted_and_deduped():
    assert parse_digests([D3, D1, D2], "sha256")["digests"] == sorted([D1, D2, D3])
    with pytest.raises(ValueError):
        parse_digests([D1, D1], "sha256")


def test_digest_width_matches_algorithm():
    with pytest.raises(ValueError):
        parse_digests([D1], "sha384")
    folded = parse_digests([D384_1, D384_2], "sha384")
    assert folded["digests"] == sorted([D384_1, D384_2])
    assert all(len(d) == 96 for d in folded["digests"])


def test_digest_count_bounds():
    with pytest.raises(ValueError):
        parse_digests([], "sha256")
    with pytest.raises(ValueError):
        parse_digests([D1] * 9, "sha256")


# --- certificate stage ------------------------------------------------------

def test_chain_index_must_equal_position():
    good = chain((128, 128))
    folded = parse_chain(good)
    assert folded["size"] == 256
    # Missing a segment: index 2 at position 1.
    with pytest.raises(ValueError):
        parse_chain([{"index": 0, "der": der_segment(128)},
                     {"index": 2, "der": der_segment(128)}])
    # First segment claiming index 1.
    with pytest.raises(ValueError):
        parse_chain([{"index": 1, "der": der_segment(128)}])


def test_chain_segment_size_bounds():
    with pytest.raises(ValueError):
        parse_chain([{"index": 0, "der": der_segment(63)}])  # 126 hex chars < 128
    with pytest.raises(ValueError):
        parse_chain([{"index": 0, "der": der_segment(1025)}])  # 2050 hex chars > 2048


def test_chain_total_limit_boundary_is_legal():
    # Four segments of 512 bytes each -> exactly 2048 bytes: legal.
    folded = parse_chain(chain((512, 512, 512, 512)))
    assert folded["size"] == 2048
    # 2049 bytes total is illegal.
    with pytest.raises(ValueError):
        parse_chain(chain((512, 512, 512, 513)))


def test_chain_count_bounds():
    with pytest.raises(ValueError):
        parse_chain([])
    with pytest.raises(ValueError):
        parse_chain(chain((128, 128, 128, 128, 128)))


# --- challenge stage --------------------------------------------------------

def test_transcript_field_order_and_slot_format():
    case = {
        "object": obj(),
        "algo": "sha256",
        "digests": [D2, D1],
        "challenge": CH,
        "slot": 1,
    }
    ordered = sorted([D1, D2])
    assert transcript(case) == "|".join(
        ("8086", "02", "00", "sha256", ordered[1], CH, "01")
    )


def test_last_slot_is_in_bounds():
    case = {
        "object": obj(),
        "algo": "sha256",
        "digests": [D1, D2],
        "challenge": CH,
        "slot": 1,
    }
    assert transcript(case).endswith("|" + sorted([D1, D2])[1] + "|" + CH + "|01")
    case["slot"] = 2
    with pytest.raises(ValueError):
        transcript(case)


def test_binding_is_prefixed_sha256_lowercase():
    case = {
        "object": obj(),
        "algo": "sha256",
        "digests": [D1],
        "challenge": CH,
        "slot": 0,
    }
    expected = hashlib.sha256(("doe-attest|" + transcript(case)).encode("ascii")).hexdigest()
    assert binding(case) == expected
    assert len(binding(case)) == 64 and binding(case) == binding(case).lower()


# --- run_attest: five stages, policies, determinism, immutability -----------

def make_request(algo="sha384", digests=None, slot=0, lengths=(128, 128)):
    if digests is None:
        digests = [D384_1, D384_2] if algo == "sha384" else [D1, D2]
    request = {
        "object": obj(),
        "algo": algo,
        "digests": list(digests),
        "chain": chain(lengths),
        "challenge": CH,
        "slot": slot,
        "binding": "",
    }
    case = {
        "object": request["object"],
        "algo": algo,
        "digests": parse_digests(digests, algo)["digests"],
        "challenge": CH,
        "slot": slot,
    }
    request["binding"] = binding(case)
    return request


def test_happy_path_strict_attested():
    request = make_request(slot=1)
    result = run_attest(request)
    assert result["state"] == "attested"
    assert result["stage"] == "measurement"
    assert result["stages"] == ["object", "digest", "certificate", "challenge", "measurement"]
    assert result["slot"] == 1
    assert result["digest"] == sorted([D384_1, D384_2])[1]
    assert result["confirmed"] is True


def test_strict_rejects_sha256_and_short_chain_but_relaxed_accepts():
    request = make_request(algo="sha256", digests=[D1, D2], lengths=(128,))
    strict = run_attest(request, "strict")
    assert strict["state"] == "rejected"
    assert strict["stage"] == "measurement"
    assert strict["slot"] == -1 and strict["digest"] == "" and strict["binding"] == ""
    assert strict["confirmed"] is False
    relaxed = run_attest(request, "relaxed")
    assert relaxed["state"] == "attested" and relaxed["confirmed"] is True


def test_strict_accepts_chain_of_exactly_256_bytes():
    request = make_request(lengths=(128, 128))
    assert run_attest(request, "strict")["state"] == "attested"
    short = make_request(lengths=(128,))
    result = run_attest(short, "strict")
    assert result["stage"] == "measurement" and result["state"] == "rejected"


def test_failure_stops_at_first_bad_stage_and_clears_outputs():
    request = make_request()
    request["object"] = obj(kind="03")  # not the attest/digest type
    result = run_attest(request)
    assert result["stage"] == "object"
    assert result["stages"] == ["object"]
    assert result["slot"] == -1 and result["digest"] == "" and result["binding"] == ""

    request = make_request()
    request["digests"] = [D384_1, D384_1]  # duplicate
    result = run_attest(request)
    assert result["stage"] == "digest" and result["stages"] == ["object", "digest"]
    assert result["slot"] == -1

    request = make_request()
    request["chain"][1]["index"] = 2  # gap in the chain
    result = run_attest(request)
    assert result["stage"] == "certificate"

    request = make_request()
    request["binding"] = "00" * 32  # wrong binding
    result = run_attest(request)
    assert result["stage"] == "challenge"


def test_deterministic_and_input_not_mutated():
    request = make_request(slot=1)
    snapshot = copy.deepcopy(request)
    first = run_attest(request)
    second = run_attest(request)
    assert first == second
    assert request == snapshot
    # Reordering the incoming digest list must not change the outcome.
    shuffled = make_request(slot=1)
    shuffled["digests"] = list(reversed(shuffled["digests"]))
    shuffled_case = {
        "object": shuffled["object"],
        "algo": shuffled["algo"],
        "digests": parse_digests(shuffled["digests"], shuffled["algo"])["digests"],
        "challenge": CH,
        "slot": 1,
    }
    shuffled["binding"] = binding(shuffled_case)
    assert run_attest(shuffled) == first
