import asyncio
import json
import os
import re
import unicodedata
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .language import ENUMS, resolve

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
    wording = dequote(text).casefold().replace("’", "'")
    name = resolve(wording)
    literals = [json.loads(m[0]) for m in re.finditer(r'"(?:[^"\\]|\\.)*"', text)]
    if "is missing or null" in wording:
        return leaf(name, "is_missing", None)
    if name == "undefined.fact":
        for candidate, names in ENUMS.items():
            if any(re.search(rf"\b{re.escape(word)}\b", wording) for word in names):
                name = candidate
                break
    enums = ENUMS.get(name, {})
    for phrase, op in (("contains any", "contains_any"), ("is none of", "not_in"), ("is one of", "in")):
        if phrase in wording:
            values = []
            if "empty list" not in wording:
                tail = text[re.search(phrase, text, re.I).end():]
                choices = "|".join(map(re.escape, sorted(enums, key=len, reverse=True)))
                pattern = r'"(?:[^"\\]|\\.)*"|(?<!\w)-?\d+(?!\w)|\b(?:true|false|null)\b'
                if choices:
                    pattern += rf"|\b(?:{choices})\b"
                for match in re.finditer(pattern, tail, re.I):
                    token = match[0]
                    if token.casefold() in enums:
                        values.append(enums[token.casefold()])
                    else:
                        values.append(json.loads(token if token.startswith('"') else token.lower()))
            return leaf(name, op, values)

    comparisons = []
    for pattern, op in COMPARISONS:
        for match in re.finditer(pattern, wording):
            if op == "gt" and wording[:match.start()].endswith("no "):
                continue
            comparisons.append((match.start(), op, int(match[1])))
    # Feature definitions can contain their own amount threshold.
    if len(comparisons) > 1 and name in ("f.dev_big_60m", "f.small_card_10m"):
        threshold = 10000 if name == "f.dev_big_60m" else 100
        comparisons = [item for item in comparisons if item[2] != threshold] or comparisons
    if comparisons and name != "event.customer.age_band":
        _, op, value = max(comparisons)
        return leaf(name, op, value)

    op = "neq" if re.search(r"is not equal to|is something other than", wording) else "eq"
    if literals:
        return leaf(name, op, literals[-1])
    if name == "event.customer.age_band":
        band = re.search(r"\b(18-25|26-35|36-45|46-59|60(?:\+| or more))", wording)
        if band:
            return leaf(name, op, "60+" if band[1].startswith("60") else band[1])
    equality = re.search(r"\b(?:equal to|other than|equals|is|was|of|exactly)\s+(?:the (?:number|string|boolean) )?(-?\d+|true|false|null)(?: taka| times?| minutes?)?$", wording)
    if equality:
        return leaf(name, op, json.loads(equality[1]))
    if name in ("counterparty.is_new", "counterparty.confirmed_fraud", "txn.geo_is_home"):
        return leaf(name, op, not bool(re.search(r"\b(?:not|away from|outside)\b", wording) and op == "eq"))
    for phrase, value in enums.items():
        if re.search(rf"\b{re.escape(phrase)}\b", wording):
            return leaf(name, op, value)
    raise ValueError("Unrecognized comparison")


# Only split connectors between predicates. Mask literal contents, parenthetical
# event lists, and punctuation that belongs to a single feature or value list.
def split_group(text, separator):
    masked = re.sub(r'"(?:[^"\\]|\\.)*"', lambda m: "@" * len(m[0]), text)
    masked = re.sub(r"\([^()]*\)", lambda m: "@" * len(m[0]), masked)
    protected = (
        r",\s*ignoring case\b",
        r",\s*the current event (?:also counts|does not count)[^,;]*,",
        r"(?:,|\band\b|\bor\b)\s*(?=@|-?\d+\b|true\b|false\b|null\b)",
        r",\s*which is (?:never|always) true",
    )
    for pattern in protected:
        masked = re.sub(pattern, lambda m: " " + "_" * (len(m[0]) - 1), masked, flags=re.I)
    parts = []
    start = 0
    for match in re.finditer(separator, masked, re.I):
        parts.append(text[start:match.start()])
        start = match.end()
    parts.append(text[start:])
    return parts


def local_condition(text):
    text = text.strip(" ,:;.")
    text = re.sub(r"^(?:two|three|four|five|all) (?:of these )?things(?: come together| are true)?:\s*", "", text, flags=re.I)
    text = re.sub(r"^(?:and\s+(?:on top of both of those\s+)?)+", "", text, flags=re.I)
    wording = text.casefold()
    if wording.startswith("it is not the case that "):
        return {"not": local_condition(text[len("it is not the case that "):])}
    if text.startswith("(") and text.endswith(")") and ") and (" not in wording and ") or (" not in wording:
        return local_condition(text[1:-1])
    if re.match(r"(?:all|any).*?empty list of conditions", wording):
        return {"any" if wording.startswith("any") else "all": []}
    for prefix in ("both ", "either ", "all of these:", "any one of these:"):
        if wording.startswith(prefix):
            operator = "any" if prefix.startswith(("either", "any")) else "all"
            separator = r"\s+and\s+(?!null\b)" if operator == "all" else r"\s+or\s+(?!(?:more|less|null)\b)"
            if prefix.endswith(":"):
                separator = rf"(?:{separator}|[,;]\s*)"
            parts = split_group(text[len(prefix):].strip(), separator)
            parts = [re.sub(r"^(?:and|or)\s+", "", part.strip(), flags=re.I) for part in parts if part.strip()]
            if len(parts) < 2:
                raise ValueError("Incomplete condition group")
            return {operator: [local_condition(part) for part in parts]}
    parts = split_group(text, r",\s*(?=(?:and\b|either\b|both\b|the\b|it\b|this\b))")
    if len(parts) == 1:
        parts = split_group(text, r"\s+and\s+(?!null\b)")
    if len(parts) == 1:
        alternatives = split_group(text, r"\s+or\s+(?!(?:more|less|null)\b)")
        if len(alternatives) > 1 and not re.search(r"one of|none of|contains any|city or district|transfers? or (?:mfs|logins?)|logins? or transfers?|card payments? or bill payments?", wording):
            return {"any": [local_condition(part) for part in alternatives]}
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
        condition = re.sub(r"^\s*(?:if|when|whenever)\s+", "", text[:outcome.start()], flags=re.I)
        condition = re.sub(r"\b(?:then|then please)\s*$", "", condition, flags=re.I)
        outcome_words = masked[outcome.start():]
    else:
        start = re.search(r"\b(?:when|if)\s+(?:\w+ things come together:\s*)?", masked, re.I)
        if start is None:
            raise ValueError("Missing condition")
        condition = re.sub(r"[.]?\s*(?:once that matches,|and)\s*$", "", text[start.end():stop.start()], flags=re.I)
        if stop.start() < start.start():
            condition = text[start.end():]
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
