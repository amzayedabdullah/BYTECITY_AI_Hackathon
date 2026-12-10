import unittest

from night_watch.facts import FEATURES
from night_watch.rules import local_condition, matches, offline_rule


class LanguageTests(unittest.TestCase):
    def test_feature_vocabulary(self):
        descriptions = {
            "agents_90m": "different agents for MFS cash-outs in the last 90 minutes including this one",
            "bills_20m": "bill payments in the last 20 minutes",
            "cash_count_60m": "MFS cash-outs by this customer in the last 60 minutes",
            "cash_max_45m": "largest MFS cash-out in the last 45 minutes",
            "cashouts_10m": "cash-outs in the last 10 minutes",
            "cust_amt_60m": "sum of transfers or logins in the last 60 minutes",
            "dev_big_60m": "transfers or MFS cash-outs of at least 10000 on this device in the last 60 minutes",
            "dev_fail_30m": "failed logins from this device in the last 30 minutes",
            "dev_people_60m": "distinct customers on this device in the last 60 minutes",
            "devices_60m": "distinct devices used to log in by this customer in the last 60 minutes",
            "last_memo": "memo of the last transfer",
            "last_out_memo": "memo of the most recent transfer or MFS cash-out",
            "last_reset_method": "method of the last password reset",
            "new_device": "new device from the latest device change",
            "out_new_sum_90m": "total transferred to new payees in the last 90 minutes",
            "out_sum_30m_inc": "total outgoing payments in the last 30 minutes including this one",
            "small_card_10m": "card payments of 100 Taka or less in the last 10 minutes",
            "tr_max_60m": "largest transfer in the last 60 minutes",
            "cp_senders_30m": "distinct senders to this payee in the last 30 minutes including this one",
            "payers_60m": "distinct senders to this payee in the last 60 minutes",
            "senders_15m": "distinct senders to this payee in the last 15 minutes including this one",
            "senders_to_cp_60m": "distinct senders to this payee in the last 60 minutes including this one",
        }
        for name, activity in {
            "device_change": "device change", "fail": "failed login", "login": "successful login",
            "out": "outgoing payment", "reset": "password reset", "sim_swap": "SIM swap",
        }.items():
            descriptions[f"mins_since_{name}"] = f"minutes since the last {activity}"
        for minutes in (20, 25, 30, 45, 60):
            name = "failed_25m" if minutes == 25 else f"failed_logins_{minutes}m"
            descriptions[name] = f"failed logins in the last {minutes} minutes"
        for minutes in (10, 15, 20, 25, 30, 60):
            name = "out_cnt_60m" if minutes == 60 else f"out_count_{minutes}m"
            descriptions[name] = f"outgoing payments in the last {minutes} minutes"
        for minutes in (15, 30, 60, 90):
            descriptions[f"out_sum_{minutes}m"] = f"sum of outgoing payments in the last {minutes} minutes"
        for minutes in (30, 120):
            descriptions[f"card_max_{minutes}m"] = f"largest card payment in the last {minutes} minutes"
        for minutes, name in [(5, "card_cnt_5m"), (10, "card_count_10m"), (15, "card_txn_15m"), (30, "card_30m")]:
            descriptions[name] = f"card payments in the last {minutes} minutes"
        self.assertEqual(set(descriptions), set(FEATURES))
        for name, description in descriptions.items():
            with self.subTest(name=name):
                node = local_condition(f"the {description} is missing or null")
                self.assertEqual(node, {"fact": "f." + name, "op": "is_missing", "value": None})

    def test_spoken_rules(self):
        cases = [
            ("the account balance is no more than 20", "account.balance", "lte", 20),
            ("the customer is elderly", "event.customer.segment", "eq", "ELDERLY"),
            ("the rail is one of NPSB, RTGS", "event.rail", "in", ["NPSB", "RTGS"]),
            ("the amount is one of 1, 2, 3", "event.amount", "in", [1, 2, 3]),
            ("the amount is more than 4294967296", "event.amount", "gt", 4294967296),
            ("the number of failed logins in the last 45 minutes is at least 2", "f.failed_logins_45m", "gte", 2),
            ("the amount is the string \"7000\"", "event.amount", "eq", "7000"),
            ("the customer is aged 60 or more", "event.customer.age_band", "eq", "60+"),
            ("the amount as a percentage of monthly average is 95 or more", "txn.amount_pct_of_monthly_avg", "gte", 95),
            ("the account has made 2 or more card payments of 100 Taka or less in the last 10 minutes", "f.small_card_10m", "gte", 2),
        ]
        for phrase, name, op, value in cases:
            with self.subTest(phrase=phrase):
                rule = offline_rule(f"If {phrase}, decline it as card testing and keep checking the rest.")
                self.assertEqual(rule["when"], {"fact": name, "op": op, "value": value})

    def test_missing_and_types(self):
        self.assertFalse(matches(local_condition("whether the payee is new equals the number 1"),
                                 {"counterparty.is_new": True}))
        self.assertTrue(matches(local_condition("the risk score is missing or null"), {}))
        self.assertTrue(matches(local_condition("it is not the case that the memo is not equal to \"abc\""), {}))
        self.assertTrue(matches(local_condition("failed logins in the last 17 minutes is missing or null"), {}))

    def test_nested_and_unicode(self):
        condition = local_condition('the amount is at least 50 and either the merchant country is "BD" or the memo contains any of these, ignoring case: "ফোন", "café and tea"')
        self.assertTrue(matches(condition, {"event.amount": 50, "event.memo": "CAFE\u0301 AND TEA"}))
        self.assertFalse(matches(condition, {"event.amount": 49, "event.memo": "ফোন"}))


    def test_lists_inside_groups(self):
        node = local_condition('all of these: the amount is at least 10, the memo contains any of these, ignoring case: "bonus", "cash"')
        self.assertEqual(len(node["all"]), 2)
        self.assertTrue(matches(node, {"event.amount": 15000, "event.memo": "invest bonus"}))
        self.assertFalse(matches(node, {"event.amount": 15000, "event.memo": "rent"}))
        self.assertEqual(local_condition("the amount is one of 10, 20 and 15000")["value"], [10, 20, 15000])

    def test_inclusive_window_clause(self):
        node = local_condition("the number of different accounts that sent transfers to the same payee in the 60 minutes before this event, the current event also counts if it qualifies, is at least 1")
        self.assertEqual(node, {"fact": "f.senders_to_cp_60m", "op": "gte", "value": 1})
