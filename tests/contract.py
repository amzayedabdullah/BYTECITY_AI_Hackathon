"""HTTP contract checks for ordering, validation, hold capacity, and verdicts."""

import argparse
import json
from copy import deepcopy
from time import monotonic
from urllib.error import HTTPError
from uuid import uuid4

from night_0 import FIXTURE, request

RECORDS = json.loads(FIXTURE.read_text(encoding="utf-8"))["deliveries"]


def event(template, session, seq=None, minute=None, **changes):
    item = deepcopy(RECORDS[template - 1]["event"])
    item.update(session_id=session, **changes)
    if seq is not None:
        item["seq"] = seq
    if minute is not None:
        item["ts"] = item["received_at"] = f"2026-12-10T23:{minute:02}:00+06:00"
    return item


def post(base, data):
    try:
        return request(base, "/decide", data)
    except HTTPError as result:
        return result.code, json.load(result)


def check_ordering(base):
    session = uuid4().hex
    assert post(base, event(2, session)) == (400, {"error": "UNKNOWN_SESSION"})
    assert post(base, event(1, session))[0] == 200
    third = event(3, session)
    started = monotonic()
    ack = post(base, third)
    assert ack[0] == 200 and 1.35 <= monotonic() - started < 8
    assert post(base, third) == ack
    assert post(base, {**third, "geo": "Different"}) == (409, {"error": "PAYLOAD_MISMATCH"})
    assert post(base, event(2, session)) == (409, {"error": "STALE_SEQ"})
    fourth = event(4, session)
    bad = deepcopy(fourth)
    del bad["customer"]
    assert post(base, bad) == (400, {"error": "MISSING_FIELD"})
    assert post(base, fourth)[0] == 200


def check_ledger(base):
    session = uuid4().hex
    first = event(1, session)
    first["config"]["hold_capacity_per_hour"] = 1
    first["config"]["accounts"].append(
        {"account_id": "A-999", "customer_id": "C-999", "balance": 1000},
    )
    first["config"]["rules"]["rules"] = []
    first["config"]["rules"]["default"] = {"decision": "HOLD", "reason": "NONE"}
    assert post(base, first)[0] == 200
    second = event(6, session, 2, 1, amount=10000, rail="INTERNAL")
    second["counterparty"]["account_id"] = "A-999"
    status, body = post(base, second)
    assert (status, body["decision"], body["balance_after"]) == (200, "HOLD", 70000)
    third = event(6, session, 3, 2, type="ANALYST_VERDICT", ref_seq=2, verdict="LEGIT")
    assert post(base, third)[0] == 200
    fourth = event(6, session, 4, 3, amount=1000)
    status, body = post(base, fourth)
    assert (status, body["decision"], body["balance_after"], body["reason_codes"]) == (
        200, "APPROVE", 69000, ["HOLD_CAPACITY_EXCEEDED"],
    )
    fifth = event(6, session, 5, 4, type="SALARY_CREDIT", source="Employer", account_id="A-999", amount=1000)
    fifth["customer"]["id"] = "C-999"
    status, body = post(base, fifth)
    assert (status, body["decision"], body["balance_after"]) == (200, "APPROVE", 12000)
    assert post(base, second)[1]["balance_after"] == 70000


def check_compilation_failure(base):
    session = uuid4().hex
    start = event(1, session)
    start["config"]["rules"]["rules"][0]["text"] = "Untranslatable rule"
    failed = (422, {"error": "COMPILATION_FAILED"})
    assert post(base, start) == failed
    assert post(base, start) == failed
    status, body = post(base, event(6, session, 2, 20))
    assert (status, body["decision"], body["balance_after"]) == (200, "APPROVE", 65000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    base = parser.parse_args().base_url.rstrip("/")
    check_ordering(base)
    check_ledger(base)
    check_compilation_failure(base)
    print("HTTP contract checks passed.")


if __name__ == "__main__":
    main()
