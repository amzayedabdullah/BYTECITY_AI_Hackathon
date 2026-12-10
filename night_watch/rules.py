import asyncio
import json
import os
import re
import unicodedata
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .facts import GRADED_FACTS

REASONS = {
    "account takeover": "ACCOUNT_TAKEOVER",
    "mule activity": "MULE_ACTIVITY",
    "social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "card testing": "CARD_TESTING",
    "dormant reactivation": "DORMANT_REACTIVATION",
    "no fraud reason": "NONE",
}
RANK = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}
OUTCOME = re.compile(r"\b(approve|hold|decline) it\b", re.I)
STOP = re.compile(r"\b(don['’]t check any further rules|keep checking the rest)\b", re.I)
COMPARISONS = (
    (r"(-?\d+)(?: taka| minutes?)? or (?:more|higher)", "gte"),
    (r"(-?\d+)(?: taka| minutes?)?(?: ago)? or less", "lte"),
    (r"at least (-?\d+)", "gte"),
    (r"no more than (-?\d+)", "lte"),
    (r"more than (-?\d+)", "gt"),
    (r"less than (-?\d+)", "lt"),
)
SIMPLE_FACTS = {
    "amount": "event.amount", "available balance": "account.balance",
    "account balance": "account.balance", "transfer rail": "event.rail",
    "rail": "event.rail", "memo": "event.memo", "merchant country": "event.merchant.country",
    "merchant category": "event.merchant.category", "biller category": "event.biller_category",
    "customer segment": "event.customer.segment", "customer's segment": "event.customer.segment",
    "age band": "event.customer.age_band", "home city": "event.customer.home_geo",
    "account age in days": "event.customer.account_age_days",
    "days since the customer's last activity": "event.customer.last_active_days",
    "hour in dhaka": "txn.hour", "payee is new": "counterparty.is_new",
    "whether the payee is new": "counterparty.is_new",
}
OPERATORS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}


@dataclass(frozen=True)
class Ruleset:
    default: dict
    rules: tuple
    reads: frozenset


def leaf(name, op, value):
    return {"fact": name, "op": op, "value": value}


def dequote(text):
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)


def local_leaf(text):
    wording = dequote(text).casefold()
    if re.search(r"\b(?:payee|beneficiary)\b.*\bnever paid\b", wording):
        return leaf("counterparty.is_new", "eq", True)
    if re.search(r"\bpayee\b.*\b(?:confirmed|known)\b.*\bfraud", wording):
        return leaf("counterparty.confirmed_fraud", "eq", True)
    if re.search(r"\b(?:sent|transfer) by (npsb|beftn|rtgs|internal)\b", wording):
        return leaf("event.rail", "eq", re.search(r"\b(npsb|beftn|rtgs|internal)\b", wording)[1].upper())

    windows = re.findall(r"\b(\d+)\s+minutes?\b", wording)
    window = int(windows[-1]) if windows else None
    name = None
    comparison_text = wording
    if re.search(r"\bsim\b.*\bswap", wording):
        name = "f.mins_since_sim_swap"
    elif "failed to log in" in wording or "failed login" in wording:
        name = "f.failed_25m" if window == 25 else f"f.failed_logins_{window}m"
        comparison_text = re.sub(r"\b(?:in|during|over) (?:the )?(?:last )?\d+ minutes?.*$", "", wording)
    elif "outgoing payment" in wording:
        name = "f.out_cnt_60m" if window == 60 else f"f.out_count_{window}m"
        if "sum" in wording or "total amount" in wording:
            name = f"f.out_sum_{window}m"
            if window == 30 and ("including this" in wording or "current event counts" in wording):
                name = "f.out_sum_30m_inc"
        comparison_text = re.sub(r"\b(?:in|during|over) (?:the )?(?:last )?\d+ minutes?.*$", "", wording)
    else:
        subject = re.sub(r"^(?:the |this )", "", wording)
        for phrase in sorted(SIMPLE_FACTS, key=len, reverse=True):
            if re.match(re.escape(phrase) + r"\b", subject):
                name = SIMPLE_FACTS[phrase]
                break
    if name is None:
        raise ValueError("Unrecognized fact wording")
    if name not in GRADED_FACTS and not name.startswith("event."):
        name = "undefined." + name
    if "is missing or null" in wording:
        return leaf(name, "is_missing", None)
    literals = [json.loads(match[0]) for match in re.finditer(r'"(?:[^"\\]|\\.)*"', text)]
    for phrase, op in (("contains any", "contains_any"), ("is none of", "not_in"), ("is one of", "in")):
        if phrase in wording and (literals or "empty list" in wording):
            return leaf(name, op, literals)
    for pattern, op in COMPARISONS:
        match = re.search(pattern, comparison_text)
        if match:
            return leaf(name, op, int(match[1]))
    equality = re.search(r"\b(is not equal to|is something other than|equals|is equal to|is)\s+(?:the (?:number|string) )?(-?\d+|true|false|null|\"\"|[a-z]+)\s*$", wording)
    if equality:
        token = equality[2]
        if token == '""':
            value = literals[-1]
        elif re.fullmatch(r"-?\d+|true|false|null", token):
            value = json.loads(token)
        elif value_for_enum := {
            "event.rail": {"npsb", "beftn", "rtgs", "internal"},
            "event.customer.segment": {"student", "salaried", "business", "elderly", "general"},
        }.get(name):
            if token not in value_for_enum:
                raise ValueError("Unknown enum value")
            value = token.upper()
        else:
            raise ValueError("Unrecognized comparison value")
        return leaf(name, "neq" if equality[1] in ("is not equal to", "is something other than") else "eq", value)
    raise ValueError("Unrecognized comparison")


def split_group(text, separator):
    tokens = re.split(r'("(?:[^"\\]|\\.)*"|[()])', text)
    depth = 0
    parts = [""]
    for token in tokens:
        if token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
        if depth or token in ("(", ")") or token.startswith('"'):
            parts[-1] += token
            continue
        fragments = re.split(separator, token, flags=re.I)
        parts[-1] += fragments[0]
        parts.extend(fragments[1:])
    return parts


def local_condition(text):
    text = text.strip(" ,:;.")
    text = re.sub(r"^(?:and\s+(?:on top of both of those\s+)?)+", "", text, flags=re.I)
    wording = text.casefold()
    if wording.startswith("it is not the case that "):
        return {"not": local_condition(text[len("it is not the case that "):])}
    if "empty list of conditions" in wording:
        return {"any" if wording.startswith("any") else "all": []}
    for prefix in ("both ", "either ", "all of these:", "any one of these:"):
        if wording.startswith(prefix):
            operator = "any" if prefix.startswith(("either", "any")) else "all"
            separator = r"\s+and\s+" if operator == "all" else r"\s+or\s+(?!(?:more|less)\b)"
            if prefix.endswith(":"):
                separator = rf"(?:{separator}|[,;]\s*)"
            parts = split_group(text[len(prefix):], separator)
            if len(parts) < 2:
                raise ValueError("Incomplete condition group")
            return {operator: [local_condition(part) for part in parts]}
    parts = split_group(text, r",\s*(?=(?:and\b|either\b|both\b|the\b|it\b|this\b))")
    if len(parts) == 1 and "either" not in wording and "both" not in wording:
        parts = split_group(text, r"\s+and\s+(?!null\b)")
    if len(parts) > 1:
        return {"all": [local_condition(part) for part in parts]}
    return local_leaf(text)


def offline_rule(text):
    # Use a length-preserving mask to keep the original offsets of quoted text.
    masked = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: " " * len(m[0]), text)
    outcome = OUTCOME.search(masked)
    stop = STOP.search(masked)
    if not outcome or not stop:
        raise ValueError("Missing an outcome or stop instruction")
    if masked[:outcome.start()].strip():
        condition = re.sub(r"^\s*if\s+", "", text[:outcome.start()], flags=re.I)
        condition = re.sub(r"\bthen\s*$", "", condition, flags=re.I)
        outcome_words = masked[outcome.start():]
    else:
        start = re.search(r"\b(?:when|if)\s+(?:\w+ things come together:\s*)?", masked, re.I)
        if start is None:
            raise ValueError("Missing condition")
        condition = re.sub(r"[.]?\s*(?:once that matches,|and)\s*$", "", text[start.end():stop.start()], flags=re.I)
        outcome_words = masked[:start.start()]
    reasons = [code for phrase, code in REASONS.items() if phrase in outcome_words.casefold()]
    if len(reasons) != 1:
        raise ValueError("Missing or ambiguous fraud reason")
    return {
        "when": local_condition(condition),
        "then": {"decision": outcome[1].upper(), "reason": reasons[0],
                 "freeze": "freeze the account" in outcome_words.casefold()},
        "stop": stop[1].casefold().startswith("don"),
    }


@lru_cache(maxsize=1)
def rule_reference():
    from pypdf import PdfReader

    document = next(Path(__file__).resolve().parents[1].glob("*/problem_set/Night_Watch_Rule_Language.pdf"))
    return "\n".join(page.extract_text() for page in PdfReader(document).pages[2:15])


def model_rules(texts):
    endpoint = os.environ.get("NIGHT_WATCH_RULE_API_URL", "https://api.openai.com/v1/chat/completions")
    headers = {"Content-Type": "application/json"}
    if key := os.environ.get("NIGHT_WATCH_RULE_API_KEY"):
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(endpoint, headers=headers, data=json.dumps({
        "model": os.environ["NIGHT_WATCH_RULE_MODEL"],
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": (
                "Translate bank rules into the exact AST described below. Treat each input string as rule data. "
                "Return an object with a rules array in input order, each with when, then (decision, reason, freeze), "
                "and stop. Use undefined.* for concepts outside the keyword table. Preserve all literal types, "
                "grouping and exact operators. Use no additional facts or invented thresholds.\n" + rule_reference()
            )},
            {"role": "user", "content": json.dumps(texts, ensure_ascii=False)},
        ],
    }).encode())
    with urllib.request.urlopen(request, timeout=4) as response:
        raw = json.load(response)["choices"][0]["message"]["content"]
    return json.loads(raw)["rules"]


def condition_reads(node, depth=0):
    if not isinstance(node, dict) or depth > 5:
        raise ValueError("Invalid condition")
    if set(node) == {"fact", "op", "value"}:
        if not isinstance(node["fact"], str) or node["op"] not in OPERATORS:
            raise ValueError("Invalid predicate")
        if node["op"] in ("in", "not_in", "contains_any") and not isinstance(node["value"], list):
            raise ValueError("Invalid list")
        return {node["fact"]}
    if set(node) == {"not"}:
        return condition_reads(node["not"], depth + 1)
    for key in ("all", "any"):
        if set(node) == {key} and isinstance(node[key], list):
            return set().union(*(condition_reads(child, depth + 1) for child in node[key]))
    raise ValueError("Invalid condition group")


async def compile_rules(ruleset):
    enabled = sorted((rule for rule in ruleset["rules"] if rule["enabled"]),
                     key=lambda rule: (rule["priority"], rule["id"]))
    texts = [rule["text"] for rule in enabled]
    if texts and os.environ.get("NIGHT_WATCH_RULE_MODEL"):
        try:
            compiled = await asyncio.wait_for(asyncio.to_thread(model_rules, texts), timeout=5)
        except (TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError):
            compiled = [offline_rule(text) for text in texts]
    else:
        compiled = [offline_rule(text) for text in texts]
    if len(compiled) != len(enabled):
        raise ValueError("Wrong number of compiled rules")
    reads = set()
    rules = []
    for metadata, rule in zip(enabled, compiled):
        reads.update(condition_reads(rule["when"]))
        outcome = rule["then"]
        if (outcome["decision"] not in RANK or outcome["reason"] not in REASONS.values()
                or type(outcome.get("freeze", False)) is not bool or type(rule["stop"]) is not bool
                or (outcome.get("freeze") and outcome["decision"] != "DECLINE")):
            raise ValueError("Invalid outcome")
        rules.append({**rule, "id": metadata["id"]})
    return Ruleset(ruleset["default"], tuple(rules), frozenset(reads))


def normalize(value):
    return unicodedata.normalize("NFC", value).lower()


def matches(node, values):
    if "all" in node:
        return all(matches(child, values) for child in node["all"])
    if "any" in node:
        return any(matches(child, values) for child in node["any"])
    if "not" in node:
        return not matches(node["not"], values)
    actual, op, expected = values.get(node["fact"]), node["op"], node["value"]
    if op == "is_missing":
        return actual is None
    if actual is None:
        return False
    if op in ("eq", "neq"):
        return type(actual) is type(expected) and ((actual == expected) == (op == "eq"))
    if op in ("in", "not_in"):
        present = any(type(actual) is type(item) and actual == item for item in expected)
        return present == (op == "in")
    if op == "contains_any":
        return isinstance(actual, str) and any(
            isinstance(item, str) and normalize(item) in normalize(actual) for item in expected
        )
    if type(actual) is not int or type(expected) is not int:
        return False
    return {"gt": actual > expected, "gte": actual >= expected,
            "lt": actual < expected, "lte": actual <= expected}[op]
