"""Replay the public fixture against a running Night Watch service."""

import argparse
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FIXTURE = next(Path(__file__).resolve().parents[1].glob("*/problem_set/Night_Watch_Night_0.json"))


def request(base, path, data=None):
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(base + path, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as result:
        return result.status, json.load(result)


def check(base, delivery):
    event = delivery["event"]
    status, body = request(base, "/decide", event)
    expected = delivery["body"]
    assert status == delivery["status"], (event["seq"], status)
    if "explanation" in expected:
        assert isinstance(body.get("explanation"), str) and body["explanation"].strip()
        body.pop("explanation")
        expected = {key: value for key, value in expected.items() if key != "explanation"}
    assert body == expected, (event["seq"], expected, body)
    return event["seq"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    base = parser.parse_args().base_url.rstrip("/")
    assert request(base, "/health") == (200, {"status": "ok"})
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    deliveries = {item["event"]["seq"]: item for item in fixture["deliveries"]}
    waves = {seq: wave["order"] for wave in fixture["waves"] for seq in wave["order"]}
    checked = set()
    with ThreadPoolExecutor() as executor:
        for seq, delivery in deliveries.items():
            if seq in checked:
                continue
            if seq not in waves:
                checked.add(check(base, delivery))
                continue
            results = []
            for wave_seq in waves[seq]:
                results.append(executor.submit(check, base, deliveries[wave_seq]))
                time.sleep(0.05)
            checked.update(result.result() for result in results)
    print(f"/health passed; {len(checked)}/{len(deliveries)} Night 0 deliveries passed.")


if __name__ == "__main__":
    main()

