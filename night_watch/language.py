"""Resolve spoken field names and history descriptions from Rule Language §2."""

import re

from .facts import GRADED_FACTS

EVENTS = {
    "transfer": "TRANSFER", "mfs cash-out": "MFS_CASHOUT", "card payment": "CARD_TXN",
    "bill payment": "BILL_PAY", "login": "LOGIN", "device change": "DEVICE_CHANGE",
    "sim swap": "SIM_SWAP", "password reset": "PASSWORD_RESET", "beneficiary add": "BENEFICIARY_ADD",
    "salary credit": "SALARY_CREDIT", "incoming remittance": "REMITTANCE_IN", "analyst verdict": "ANALYST_VERDICT",
}
SEGMENTS = {
    "student": "STUDENT", "salaried": "SALARIED", "business": "BUSINESS", "elderly": "ELDERLY",
    "expat family": "EXPAT_FAMILY", "expat-family": "EXPAT_FAMILY", "general": "GENERAL",
}
RAILS = {"npsb": "NPSB", "beftn": "BEFTN", "rtgs": "RTGS", "internal": "INTERNAL"}
MODES = {"online": "ONLINE", "point of sale": "POS", "point-of-sale": "POS", "pos": "POS"}
ENUMS = {
    "event.type": EVENTS, "event.customer.segment": SEGMENTS, "event.rail": RAILS,
    "event.entry_mode": MODES, "event.verdict": {"fraud": "FRAUD", "legit": "LEGIT"},
}
WINDOW = re.compile(r"(?<!-)\b(\d+)\s+minutes?\b")
FIELDS = (
    (r"risk score|credit score|trust score", "undefined.score"),
    (r"beneficiar.*(?:minutes?|ago)|minutes?.*beneficiar", "counterparty.mins_since_beneficiary_add"),
    (r"first paid|days since.*payee|payee.*days ago", "counterparty.first_seen_days"),
    (r"confirmed.*fraud|fraudster|known.*fraud", "counterparty.confirmed_fraud"),
    (r"new payee|payee.*(?:new|never paid)|never paid.*(?:before|payee)", "counterparty.is_new"),
    (r"sim.*swap|sim.*replac", "f.mins_since_sim_swap"),
    (r"reset.*method|method.*reset", "f.last_reset_method"),
    (r"password.*reset|reset.*password", "f.mins_since_reset"),
    (r"new device.*(?:latest|last|change)|device.*(?:moved|changed) to", "f.new_device"),
    (r"device change|changed.*device|switched.*device", "f.mins_since_device_change"),
    (r"(?:failed|unsuccessful).*log|fail.*sign in", "f.mins_since_fail"),
    (r"successful.*log|logged in successfully", "f.mins_since_login"),
    (r"outgoing payment", "f.mins_since_out"),
    (r"(?:percent|%|percentage).*monthly|monthly.*(?:percent|%)", "txn.amount_pct_of_monthly_avg"),
    (r"average monthly|monthly average", "event.customer.avg_monthly_out"),
    (r"last active|inactive|inactivity|last activity|dormant", "event.customer.last_active_days"),
    (r"account.*(?:age|opened|days old)|days since.*open", "event.customer.account_age_days"),
    (r"age band|aged|age group", "event.customer.age_band"),
    (r"segment|customer type", "event.customer.segment"),
    (r"balance|can still spend|could still spend", "account.balance"),
    (r"hour|dhaka clock", "txn.hour"),
    (r"(?:at|matches|from|in|is|same as) (?:the |their |this )?(?:customer's )?(?:usual|home)|whether.*home", "txn.geo_is_home"),
    (r"home (?:city|district|location)|usual city", "event.customer.home_geo"),
    (r"merchant.*country|country.*merchant", "event.merchant.country"),
    (r"merchant.*category|category.*merchant|merchant sells", "event.merchant.category"),
    (r"merchant", "event.merchant.id"),
    (r"biller|bill category|kind of bill", "event.biller_category"),
    (r"payee.*bank|bank.*payee", "event.counterparty.bank"),
    (r"payee.*name|name.*payee", "event.counterparty.name"),
    (r"payee.*account", "event.counterparty.account_id"),
    (r"first seen|first payment date", "event.counterparty.first_seen"),
    (r"beneficiary.*name", "event.beneficiary.name"),
    (r"beneficiary.*bank", "event.beneficiary.bank"),
    (r"beneficiary.*account", "event.beneficiary.account_id"),
    (r"memo", "event.memo"),
    (r"entry mode|card.*(?:online|point of sale|pos\b)", "event.entry_mode"),
    (r"rail|\b(?:npsb|beftn|rtgs|internal)\b", "event.rail"),
    (r"amount|taka", "event.amount"),
    (r"event type|type of (?:this |the )?(?:payment|transaction|event)|transaction type", "event.type"),
    (r"device", "event.device_id"),
    (r"city|district|location|place", "event.geo"),
    (r"agent", "event.agent_id"),
    (r"card (?:identifier|id|number)", "event.card_id"),
    (r"customer (?:identifier|id)", "event.customer.id"),
    (r"account (?:identifier|id|number)", "event.account_id"),
    (r"source country", "event.source_country"),
    (r"salary source", "event.source"),
    (r"verdict", "event.verdict"),
)


def history_name(text, minutes):
    outgoing = "outgoing payment" in text
    card = "card" in text
    cash = "cash" in text
    login = re.search(r"log[ -]?(?:in|on)|logged in|sign in", text)
    inclusive = bool(re.search(r"includ(?:es?|ing) (?:this|the current)|current .*also counts|counts this|this one included", text))
    maximum = re.search(r"largest|maximum|biggest|highest", text)
    total = re.search(r"sum|total|combined|altogether", text)
    if outgoing:
        if total:
            return f"out_sum_{minutes}m" + ("_inc" if inclusive else "")
        return "out_cnt_60m" if minutes == 60 else f"out_count_{minutes}m"
    if "device" in text:
        if "fail" in text or "unsuccessful" in text:
            return f"dev_fail_{minutes}m"
        if "10000" in text:
            return f"dev_big_{minutes}m"
        if "transfer" in text or "same device" in text or "customers" in text:
            return f"dev_people_{minutes}m"
        return f"devices_{minutes}m"
    if card:
        if maximum:
            return f"card_max_{minutes}m"
        if re.search(r"\b100\b|small card", text):
            return f"small_card_{minutes}m"
        return {5: "card_cnt_5m", 10: "card_count_10m", 15: "card_txn_15m", 30: "card_30m"}.get(minutes)
    if cash:
        if "agent" in text:
            return f"agents_{minutes}m"
        if maximum:
            return f"cash_max_{minutes}m"
        return "cashouts_10m" if minutes == 10 else f"cash_count_{minutes}m"
    if "bill" in text:
        return f"bills_{minutes}m"
    if login:
        if total:
            return f"cust_amt_{minutes}m"
        if "fail" in text or "unsuccessful" in text:
            return "failed_25m" if minutes == 25 else f"failed_logins_{minutes}m"
    if maximum and "transfer" in text:
        return f"tr_max_{minutes}m"
    if total and ("new" in text or "never paid" in text or "first" in text):
        return f"out_new_sum_{minutes}m"
    if "payee" in text or "sender" in text or "payer" in text:
        if minutes == 60:
            return "senders_to_cp_60m" if inclusive else "payers_60m"
        return f"cp_senders_{minutes}m" if minutes == 30 else f"senders_{minutes}m"
    return None


def resolve(text):
    if "memo" in text and re.search(r"\b(?:last|latest|previous|most recent|earlier)\b", text):
        return "f.last_out_memo" if "cash" in text else "f.last_memo"
    if re.search(r"\b(?:since|ago|latest|most recent)\b", text) and "beneficiar" in text:
        return "counterparty.mins_since_beneficiary_add"
    window = WINDOW.search(text)
    if window and re.search(r"\b(?:before|past|last \d+|preceding|during|previous \d+|window|in the \d+)\b", text):
        name = history_name(text, int(window[1]))
        if name or re.search(r"number of|count of|sum of|largest|times|different|distinct", text):
            keyword = f"f.{name}"
            return keyword if keyword in GRADED_FACTS else "undefined.window"
    for pattern, name in FIELDS:
        if re.search(pattern, text):
            return name
    return "undefined.fact"

