import asyncio
import json
import unittest
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path

from night_watch.api import Night

FIXTURE = next(Path(__file__).resolve().parents[1].glob("*/problem_set/*Night_0.json"))
EVENTS = [item["event"] for item in json.loads(FIXTURE.read_text(encoding="utf-8"))["deliveries"]]


def payment(seq, amount=1000):
    event = deepcopy(EVENTS[5])
    timestamp = datetime.fromisoformat(event["ts"]) + timedelta(seconds=seq)
    event.update(seq=seq, amount=amount, ts=timestamp.isoformat(), received_at=timestamp.isoformat())
    return event


async def submit(night, event):
    return await night.submit(event, json.dumps(event, sort_keys=True))


async def start(*texts):
    event = deepcopy(EVENTS[0])
    event["config"]["rules"]["rules"] = [
        {"text": text, "priority": index, "id": f"r{index}", "enabled": True}
        for index, text in enumerate(texts)
    ]
    night = Night(event["config"])
    status, body = await submit(night, event)
    if status != 200:
        raise AssertionError(body)
    return night


class NightTests(unittest.IsolatedAsyncioTestCase):
    async def test_reverse_burst_and_duplicate(self):
        night = await start()
        events = [payment(seq, 4000) for seq in range(31, 1, -1)]
        results = await asyncio.wait_for(asyncio.gather(
            *(submit(night, event) for event in events), submit(night, events[-1]),
        ), timeout=2)
        self.assertEqual(results[-1], results[-2])
        self.assertEqual(sum(body["decision"] == "APPROVE" for _, body in results[:-1]), 20)
        self.assertEqual(night.balances["A-113"], 0)
        self.assertEqual(len(night.history), 31)

    async def test_fraud_release_and_freeze(self):
        night = await start(
            "If the payee is a confirmed fraudster, decline it as mule activity and freeze the account and don't check any further rules.",
            "If the amount is at least 1000, hold it as mule activity and keep checking the rest.",
        )
        self.assertEqual((await submit(night, payment(2)))[1]["balance_after"], 79000)
        for seq in (3, 4):
            await submit(night, {"type": "ANALYST_VERDICT", "seq": seq, "ref_seq": 2,
                                 "ts": payment(seq)["ts"], "verdict": "FRAUD"})
        body = (await submit(night, payment(5)))[1]
        self.assertEqual(body["balance_after"], 80000)
        self.assertEqual(body["actions"], [{"type": "FREEZE", "account_id": "A-113"}])
        self.assertEqual(body["matched_rules"], ["r0"])
        self.assertEqual((await submit(night, payment(6)))[1]["reason_codes"], ["ACCOUNT_FROZEN"])
        credit = {**payment(7), "type": "SALARY_CREDIT", "source": "test"}
        self.assertEqual((await submit(night, credit))[1]["balance_after"], 81000)

    async def test_history_boundary_and_failed_update(self):
        night = await start(
            "If the sum of outgoing payments in the last 30 minutes including this one is at least 2000, hold it as mule activity and keep checking the rest.",
            "If the number of outgoing payments in the last 10 minutes is at least 1, hold it as mule activity and keep checking the rest.",
        )
        await submit(night, payment(2))
        bad = deepcopy(EVENTS[4])
        bad.update(seq=3, ts=payment(3)["ts"])
        bad["rules"]["rules"][0]["text"] = "Invalid"
        self.assertEqual((await submit(night, bad))[0], 422)
        second = payment(602)
        second["seq"] = 4
        body = (await submit(night, second))[1]
        self.assertEqual(body["facts"], {"f.out_sum_30m_inc": 2000, "f.out_count_10m": 1})
        self.assertEqual(body["matched_rules"], ["r0", "r1"])
        third = payment(603)
        third["seq"] = 5
        self.assertEqual((await submit(night, third))[1]["facts"]["f.out_count_10m"], 1)

