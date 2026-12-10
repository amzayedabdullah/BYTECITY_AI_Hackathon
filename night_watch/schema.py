import re
from datetime import date, datetime

from .facts import IN, OUT

CUSTOMER = {
    "id": str, "segment": "STUDENT SALARIED BUSINESS ELDERLY EXPAT_FAMILY GENERAL",
    "age_band": "18-25 26-35 36-45 46-59 60+", "account_age_days": "nonnegative",
    "last_active_days": "nonnegative", "avg_monthly_out": "nonnegative", "home_geo": str,
}
PAYEE = {"account_id": str, "bank": str, "name": str}
ENVELOPE = {"session_id": str, "seq": "positive", "type": str, "ts": "timestamp", "received_at": "timestamp"}
MONEY = {"customer": CUSTOMER, "account_id": str, "amount": "positive"}
EVENTS = {
    "SESSION_START": {"config": {"night_start": "timestamp", "night_end": "timestamp",
                                "hold_capacity_per_hour": "nonnegative", "gap_timeout_ms": "positive",
                                "accounts": "accounts", "rules": dict}},
    "SESSION_END": {},
    "RULES_UPDATE": {"rules": dict},
    "LOGIN": {"customer": CUSTOMER, "device_id": str, "geo": str, "success": bool},
    "DEVICE_CHANGE": {"customer": CUSTOMER, "old_device_id": str, "new_device_id": str},
    "SIM_SWAP": {"customer": CUSTOMER},
    "PASSWORD_RESET": {"customer": CUSTOMER, "device_id": str, "method": str},
    "BENEFICIARY_ADD": {"customer": CUSTOMER, "beneficiary": PAYEE},
    "ANALYST_VERDICT": {"ref_seq": "positive", "verdict": "FRAUD LEGIT"},
    "TRANSFER": {**MONEY, "rail": "NPSB BEFTN RTGS INTERNAL", "device_id": str, "geo": str,
                 "counterparty": {**PAYEE, "first_seen": "date"}, "memo": "memo"},
    "MFS_CASHOUT": {**MONEY, "agent_id": str, "geo": str, "memo": "memo"},
    "CARD_TXN": {**MONEY, "card_id": str, "entry_mode": "ONLINE POS",
                 "merchant": {"id": str, "category": str, "country": str}},
    "BILL_PAY": {**MONEY, "biller_category": str},
    "SALARY_CREDIT": {**MONEY, "source": str},
    "REMITTANCE_IN": {**MONEY, "source_country": str},
}


def leaves(schema, prefix=""):
    for key, spec in schema.items():
        if isinstance(spec, dict):
            yield from leaves(spec, f"{prefix}{key}.")
        else:
            yield prefix + key


EVENT_FACTS = {"type"} | {
    name for kind, schema in EVENTS.items()
    if kind not in {"SESSION_START", "SESSION_END", "RULES_UPDATE"}
    for name in leaves(schema)
}


class Invalid(ValueError):
    pass


def check(value, spec):
    if isinstance(spec, dict):
        if not isinstance(value, dict):
            raise Invalid("INVALID_FIELD")
        for key, rule in spec.items():
            if key not in value and rule != "memo":
                raise Invalid("MISSING_FIELD")
            check(value.get(key), rule)
        return
    if value is None:
        if spec in ("date", "memo"):
            return
        raise Invalid("MISSING_FIELD")
    if isinstance(spec, type):
        valid = type(value) is spec
    elif spec in ("positive", "nonnegative"):
        valid = type(value) is int and value >= (1 if spec == "positive" else 0)
    elif spec == "memo":
        valid = isinstance(value, str)
    elif spec in ("date", "timestamp"):
        pattern = r"\d{4}-\d{2}-\d{2}"
        if spec == "timestamp":
            pattern += r"T\d{2}:\d{2}:\d{2}\+06:00"
        valid = isinstance(value, str) and re.fullmatch(pattern, value) is not None
        if valid:
            try:
                (date if spec == "date" else datetime).fromisoformat(value)
            except ValueError:
                valid = False
    elif spec == "accounts":
        valid = isinstance(value, list)
        if valid:
            for account in value:
                check(account, {"account_id": str, "customer_id": str, "balance": "nonnegative"})
    else:
        valid = isinstance(value, str) and value in spec.split()
    if not valid:
        raise Invalid("INVALID_FIELD")


def validate(event):
    check(event, ENVELOPE)
    kind = event["type"]
    if kind not in EVENTS:
        raise Invalid("UNKNOWN_TYPE")
    check(event, EVENTS[kind])
    if (kind == "SESSION_START") != (event["seq"] == 1):
        raise Invalid("INVALID_FIELD")
    if event["received_at"] < event["ts"]:
        raise Invalid("INVALID_FIELD")


def validate_accounts(event, balances):
    kind = event["type"]
    if kind in OUT + IN and event["account_id"] not in balances:
        raise Invalid("UNKNOWN_ACCOUNT")
    if kind == "TRANSFER" and event["rail"] == "INTERNAL":
        if event["counterparty"]["account_id"] not in balances:
            raise Invalid("UNKNOWN_ACCOUNT")

def event_fields(event):
    """Keep extra payload keys out of feature computation, even on earlier events."""
    return {key: event[key] for key in ENVELOPE.keys() | EVENTS[event["type"]].keys() if key in event}
