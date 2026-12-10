import asyncio
import json
from collections import Counter
from dataclasses import dataclass

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .facts import GRADED_FACTS, IN, OUT, fact, stamp
from .rules import RANK, Ruleset, compile_rules, matches
from .schema import Invalid, event_fields, validate, validate_accounts

app = FastAPI()
sessions = {}


def error(status, code):
    return status, {"error": code}


def response(decision="ACK", reasons=None, matched=None, actions=None):
    return {
        "decision": decision, "reason_codes": reasons or ["NONE"],
        "matched_rules": matched or [], "actions": actions or [],
    }


@dataclass
class Delivery:
    event: dict
    payload: str
    result: asyncio.Future


class Night:
    def __init__(self, config):
        self.balances = {item["account_id"]: item["balance"] for item in config["accounts"]}
        self.capacity = config["hold_capacity_per_hour"]
        self.gap_timeout = config["gap_timeout_ms"] / 1000
        self.ruleset = Ruleset(config["rules"]["default"], (), frozenset())
        self.holds = {}
        self.hold_counts = Counter()
        self.frozen = set()
        self.fraud_payees = set()
        self.history = []
        self.deliveries = {}
        self.pending = set()
        self.next_seq = 1
        self.changed = asyncio.Event()
        self.worker = None

    async def submit(self, event, payload):
        seq = event["seq"]
        if seq in self.deliveries:
            existing = self.deliveries[seq]
            if existing.payload != payload:
                return error(409, "PAYLOAD_MISMATCH")
            return await asyncio.shield(existing.result)
        if seq < self.next_seq:
            return error(409, "STALE_SEQ")
        delivery = Delivery(event, payload, asyncio.get_running_loop().create_future())
        self.deliveries[seq] = delivery
        self.pending.add(seq)
        self.changed.set()
        if self.worker is None or self.worker.done():
            self.worker = asyncio.create_task(self.drain())
        return await asyncio.shield(delivery.result)

    async def drain(self):
        loop = asyncio.get_running_loop()
        while self.pending:
            deadline = loop.time() + self.gap_timeout
            while self.next_seq not in self.pending:
                self.changed.clear()
                try:
                    await asyncio.wait_for(self.changed.wait(), timeout=max(0, deadline - loop.time()))
                except TimeoutError:
                    if self.next_seq not in self.pending:
                        self.next_seq = min(self.pending)
            seq = self.next_seq
            delivery = self.deliveries[seq]
            result = await self.apply(delivery.event)
            self.pending.remove(seq)
            self.next_seq += 1
            delivery.result.set_result(result)

    async def apply(self, event):
        kind = event["type"]
        if kind in ("SESSION_START", "RULES_UPDATE"):
            rules = event["config"]["rules"] if kind == "SESSION_START" else event["rules"]
            try:
                self.ruleset = await compile_rules(rules)
            except (ValueError, TypeError, KeyError, AttributeError, IndexError):
                self.history.append(event)
                return error(422, "COMPILATION_FAILED")
        if kind == "ANALYST_VERDICT":
            self.verdict(event)
        body = self.money(event) if kind in IN + OUT else response()
        self.history.append(event)
        return 200, body

    def verdict(self, event):
        ref = event["ref_seq"]
        if ref >= event["seq"] or ref not in self.deliveries:
            return
        original = self.deliveries[ref].event
        fraud = event["verdict"] == "FRAUD"
        if fraud and original["type"] == "TRANSFER":
            self.fraud_payees.add(original["counterparty"]["account_id"])
        held = self.holds.pop(ref, None)
        if held is None:
            return
        source, target, amount = held
        if fraud:
            self.balances[source] += amount
        elif target is not None:
            self.balances[target] += amount

    def money(self, event):
        kind, source, amount = event["type"], event["account_id"], event["amount"]
        if kind in IN:
            self.balances[source] += amount
            body = response("APPROVE")
            explanation = f"Credited {amount} Taka from {kind}."
        elif source in self.frozen:
            body = response("DECLINE", ["ACCOUNT_FROZEN"])
            explanation = f"Account {source} is frozen."
        elif self.balances[source] < amount:
            body = response("DECLINE", ["INSUFFICIENT_FUNDS"])
            explanation = f"Available balance is {self.balances[source]} Taka for a {amount} Taka payment."
        else:
            body, explanation = self.outgoing(event)
        return {**body, "balance_after": self.balances[source], "explanation": explanation}

    def outgoing(self, event):
        values = {name: fact(name, event, self) for name in sorted(self.ruleset.reads)}
        matched = []
        for rule in self.ruleset.rules:
            if matches(rule["when"], values):
                matched.append(rule)
                if rule["stop"]:
                    break
        decision = self.ruleset.default["decision"]
        reasons = [self.ruleset.default["reason"]]
        if matched:
            decision = max((item["then"]["decision"] for item in matched), key=RANK.__getitem__)
            reasons = [item["then"]["reason"] for item in matched]
        hour = stamp(event).replace(minute=0, second=0)
        if decision == "HOLD" and self.hold_counts[hour] >= self.capacity:
            decision, reasons = "APPROVE", ["HOLD_CAPACITY_EXCEEDED"]
        source, amount = event["account_id"], event["amount"]
        target = None
        if event["type"] == "TRANSFER" and event["rail"] == "INTERNAL":
            target = event["counterparty"]["account_id"]
        actions = []
        if decision == "DECLINE":
            if any(item["then"]["decision"] == "DECLINE" and item["then"].get("freeze") for item in matched):
                self.frozen.add(source)
                actions.append({"type": "FREEZE", "account_id": source})
        else:
            self.balances[source] -= amount
            if decision == "HOLD":
                self.hold_counts[hour] += 1
                self.holds[event["seq"]] = (source, target, amount)
            elif target is not None:
                self.balances[target] += amount
        ids = [item["id"] for item in matched]
        facts = {name: value for name, value in values.items() if name in GRADED_FACTS}
        basis = f"matched {', '.join(ids)}" if ids else "ruleset default"
        explanation = f"{decision} ({', '.join(reasons)}) based on {basis}."
        if facts:
            explanation += " Facts used by enabled rules: " + json.dumps(facts, ensure_ascii=False) + "."
        return {**response(decision, reasons, ids, actions), "facts": facts}, explanation


def invalid_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    try:
        event = json.loads(await request.body(), parse_constant=invalid_constant)
        if not isinstance(event, dict):
            raise ValueError("Expected an object")
    except (ValueError, UnicodeError, RecursionError):
        status, body = error(400, "MALFORMED_JSON")
        return JSONResponse(body, status)

    try:
        validate(event)
        event = event_fields(event)
        night = sessions.get(event["session_id"])
        if event["type"] in ("SESSION_START", "RULES_UPDATE"):
            rules = event.get("config", event)["rules"]
            if "default" not in rules or "rules" not in rules or "version" not in rules:
                raise Invalid("MISSING_FIELD")
            if not isinstance(rules["rules"], list) or not isinstance(rules["default"], dict):
                raise Invalid("INVALID_FIELD")
            if not {"decision", "reason"} <= rules["default"].keys():
                raise Invalid("MISSING_FIELD")
        if night is None:
            if event["type"] != "SESSION_START":
                raise Invalid("UNKNOWN_SESSION")
            night = Night(event["config"])
            sessions[event["session_id"]] = night
        validate_accounts(event, night.balances)
    except Invalid as exc:
        status, body = error(400, str(exc))
        return JSONResponse(body, status)

    payload = json.dumps(event, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    status, body = await night.submit(event, payload)
    return JSONResponse(body, status)
