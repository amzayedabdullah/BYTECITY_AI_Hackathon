from datetime import date, datetime
from itertools import chain

OUT = ("TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY")
IN = ("SALARY_CREDIT", "REMITTANCE_IN")
ACCOUNT = "account_id"
CUSTOMER = "customer.id"
PAYEE = "counterparty.account_id"
CARD = "card_id"
DEVICE = "device_id"


def field(obj, path):
    for key in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def stamp(event):
    return datetime.fromisoformat(event["ts"])


def failed(event):
    return event.get("success") is False


# (event types, matching key, minutes, aggregation, value path, include current, filter)
FEATURES = {
    "agents_90m": (("MFS_CASHOUT",), ACCOUNT, 90, "distinct", "agent_id", True, None),
    "bills_20m": (("BILL_PAY",), ACCOUNT, 20, "count", None, False, None),
    "cash_count_60m": (("MFS_CASHOUT",), CUSTOMER, 60, "count", None, False, None),
    "cash_max_45m": (("MFS_CASHOUT",), ACCOUNT, 45, "max", "amount", False, None),
    "cashouts_10m": (("MFS_CASHOUT",), ACCOUNT, 10, "count", None, False, None),
    "cust_amt_60m": (("TRANSFER", "LOGIN"), CUSTOMER, 60, "sum", "amount", False, None),
    "dev_big_60m": (("TRANSFER", "MFS_CASHOUT"), DEVICE, 60, "count", None, False,
                    lambda e: e.get("amount", 0) >= 10000),
    "dev_fail_30m": (("LOGIN",), DEVICE, 30, "count", None, False, failed),
    "dev_people_60m": (("LOGIN", "TRANSFER"), DEVICE, 60, "distinct", CUSTOMER, False, None),
    "devices_60m": (("LOGIN",), CUSTOMER, 60, "distinct", DEVICE, False, None),
    "last_memo": (("TRANSFER",), ACCOUNT, None, "latest", "memo", False, None),
    "last_out_memo": (("TRANSFER", "MFS_CASHOUT"), ACCOUNT, None, "latest", "memo", False, None),
    "last_reset_method": (("PASSWORD_RESET",), CUSTOMER, None, "latest", "method", False, None),
    "new_device": (("DEVICE_CHANGE",), CUSTOMER, None, "latest", "new_device_id", False, None),
    "out_cnt_60m": (OUT, ACCOUNT, 60, "count", None, False, None),
    "out_new_sum_90m": (("TRANSFER",), ACCOUNT, 90, "sum", "amount", False,
                        lambda e: field(e, "counterparty.first_seen") is None),
    "out_sum_30m_inc": (OUT, ACCOUNT, 30, "sum", "amount", True, None),
    "small_card_10m": (("CARD_TXN",), CARD, 10, "count", None, False, lambda e: e["amount"] <= 100),
    "tr_max_60m": (("TRANSFER",), ACCOUNT, 60, "max", "amount", False, None),
}

for name, minutes in (("card_cnt_5m", 5), ("card_count_10m", 10), ("card_txn_15m", 15), ("card_30m", 30)):
    FEATURES[name] = (("CARD_TXN",), CARD, minutes, "count", None, False, None)
for minutes in (30, 120):
    FEATURES[f"card_max_{minutes}m"] = (("CARD_TXN",), CARD, minutes, "max", "amount", minutes == 120, None)
for minutes, name in ((20, "failed_logins_20m"), (25, "failed_25m"), (30, "failed_logins_30m"),
                      (45, "failed_logins_45m"), (60, "failed_logins_60m")):
    FEATURES[name] = (("LOGIN",), CUSTOMER, minutes, "count", None, False, failed)
for name, types, key, predicate in (
    ("device_change", ("DEVICE_CHANGE",), CUSTOMER, None),
    ("fail", ("LOGIN",), CUSTOMER, failed),
    ("login", ("LOGIN",), CUSTOMER, lambda e: e.get("success") is True),
    ("out", OUT, ACCOUNT, None),
    ("reset", ("PASSWORD_RESET",), CUSTOMER, None),
    ("sim_swap", ("SIM_SWAP",), CUSTOMER, None),
):
    FEATURES[f"mins_since_{name}"] = (types, key, None, "elapsed", None, False, predicate)
for minutes in (10, 15, 20, 25, 30):
    FEATURES[f"out_count_{minutes}m"] = (OUT, ACCOUNT, minutes, "count", None, False, None)
for minutes in (15, 30, 60, 90):
    FEATURES[f"out_sum_{minutes}m"] = (OUT, ACCOUNT, minutes, "sum", "amount", False, None)
for name, minutes, inclusive in (
    ("cp_senders_30m", 30, True), ("payers_60m", 60, False),
    ("senders_15m", 15, True), ("senders_to_cp_60m", 60, True),
):
    FEATURES[name] = (("TRANSFER",), PAYEE, minutes, "distinct", ACCOUNT, inclusive, None)

BUILTINS = {
    "account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new", "counterparty.first_seen_days", "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}
GRADED_FACTS = BUILTINS | {f"f.{name}" for name in FEATURES}


def feature(spec, event, history):
    types, key, window, operation, value_path, include_current, predicate = spec
    key_value = field(event, key)
    if key_value is None:
        return None
    now = stamp(event)
    matches = []
    candidates = reversed(history)
    if include_current:
        candidates = chain((event,), candidates)
    for past in candidates:
        elapsed = (now - stamp(past)).total_seconds()
        if window is not None and elapsed > window * 60:
            break
        if past["type"] in types and field(past, key) == key_value and (predicate is None or predicate(past)):
            if operation == "latest":
                return field(past, value_path)
            if operation == "elapsed":
                return int(elapsed // 60)
            matches.append(field(past, value_path) if value_path else past)
    if operation == "count":
        return len(matches)
    values = [value for value in matches if value is not None]
    if operation == "sum":
        return sum(values)
    if operation == "max":
        return max(values, default=None)
    if operation == "distinct":
        return len({(type(value), str(value)) for value in values})
    return None


def fact(name, event, night):
    if name.startswith("event."):
        from .schema import EVENT_FACTS
        return field(event, name[6:]) if name[6:] in EVENT_FACTS else None
    if name.startswith("f."):
        spec = FEATURES.get(name[2:])
        return feature(spec, event, night.history) if spec else None
    if name == "account.balance":
        return night.balances[event[ACCOUNT]]
    if name == "txn.hour":
        return stamp(event).hour
    if name == "txn.geo_is_home":
        return event["geo"] == event["customer"]["home_geo"] if "geo" in event else None
    if name == "txn.amount_pct_of_monthly_avg":
        return event["amount"] * 100 // max(1, event["customer"]["avg_monthly_out"])
    if event["type"] != "TRANSFER":
        return None
    payee = event["counterparty"]
    if name == "counterparty.is_new":
        return payee["first_seen"] is None
    if name == "counterparty.first_seen_days" and payee["first_seen"] is not None:
        return (stamp(event).date() - date.fromisoformat(payee["first_seen"])).days
    if name == "counterparty.confirmed_fraud":
        return payee["account_id"] in night.fraud_payees
    if name == "counterparty.mins_since_beneficiary_add":
        for past in reversed(night.history):
            if (past["type"] == "BENEFICIARY_ADD" and field(past, CUSTOMER) == field(event, CUSTOMER)
                    and past["beneficiary"]["account_id"] == payee["account_id"]):
                return int((stamp(event) - stamp(past)).total_seconds() // 60)
    return None
