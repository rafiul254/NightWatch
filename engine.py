"""Night Watch event engine: ordered, isolated, idempotent and ledger-safe."""
from __future__ import annotations

import json
import re
import threading
import time
import unicodedata
from collections import defaultdict
from datetime import datetime, timedelta, date
from typing import Any

from compiler import (
    ALL_KNOWN_FACTS, BUILTIN_FACTS, EVENT_FACTS, KNOWN_FEATURES,
    compile_ruleset, referenced_rule_facts,
)

MONEY_OUT = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_IN = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_TYPES = MONEY_OUT | MONEY_IN
DECISION_STRENGTH = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}

REQUIRED_BY_TYPE: dict[str, list[str]] = {
    "ANALYST_VERDICT": ["ref_seq", "verdict"],
    "BENEFICIARY_ADD": ["customer", "beneficiary"],
    "BILL_PAY": ["customer", "account_id", "amount", "biller_category"],
    "CARD_TXN": ["customer", "account_id", "amount", "card_id", "merchant", "entry_mode"],
    "DEVICE_CHANGE": ["customer", "old_device_id", "new_device_id"],
    "LOGIN": ["customer", "device_id", "geo", "success"],
    "MFS_CASHOUT": ["customer", "account_id", "amount", "agent_id", "geo"],
    "PASSWORD_RESET": ["customer", "device_id", "method"],
    "REMITTANCE_IN": ["customer", "account_id", "amount", "source_country"],
    "RULES_UPDATE": ["rules"],
    "SALARY_CREDIT": ["customer", "account_id", "amount", "source"],
    "SESSION_END": [],
    "SESSION_START": ["config"],
    "SIM_SWAP": ["customer"],
    "TRANSFER": ["customer", "account_id", "amount", "rail", "device_id", "geo", "counterparty"],
}
CUSTOMER_FIELDS = {
    "id": str, "segment": str, "age_band": str, "account_age_days": int,
    "last_active_days": int, "avg_monthly_out": int, "home_geo": str,
}
SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}


class ApiError(Exception):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(code)

    def body(self) -> dict[str, str]:
        return {"error": self.code}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _required(obj: dict[str, Any], keys: list[str]) -> None:
    for key in keys:
        if key not in obj or obj[key] is None:
            raise ApiError(400, "MISSING_FIELD")


def _str(obj: dict[str, Any], key: str, *, nonempty: bool = False) -> str:
    if key not in obj or obj[key] is None:
        raise ApiError(400, "MISSING_FIELD")
    val = obj[key]
    if not isinstance(val, str) or (nonempty and not val):
        raise ApiError(400, "INVALID_FIELD")
    return val


def _int(obj: dict[str, Any], key: str, *, minimum: int | None = None) -> int:
    if key not in obj or obj[key] is None:
        raise ApiError(400, "MISSING_FIELD")
    val = obj[key]
    if not _is_int(val) or (minimum is not None and val < minimum):
        raise ApiError(400, "INVALID_FIELD")
    return val


def parse_ts(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ApiError(400, "INVALID_FIELD")
    # The bank sends whole-second Bangladesh timestamps with an explicit +06:00.
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00", value):
        raise ApiError(400, "INVALID_FIELD")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise ApiError(400, "INVALID_FIELD")


def _require_obj(parent: dict[str, Any], key: str) -> dict[str, Any]:
    if key not in parent or parent[key] is None:
        raise ApiError(400, "MISSING_FIELD")
    if not isinstance(parent[key], dict):
        raise ApiError(400, "INVALID_FIELD")
    return parent[key]


def _validate_customer(customer: Any) -> None:
    if customer is None:
        raise ApiError(400, "MISSING_FIELD")
    if not isinstance(customer, dict):
        raise ApiError(400, "INVALID_FIELD")
    _required(customer, list(CUSTOMER_FIELDS))
    for field, typ in CUSTOMER_FIELDS.items():
        v = customer[field]
        if typ is str:
            if not isinstance(v, str) or not v:
                raise ApiError(400, "INVALID_FIELD")
        elif not _is_int(v) or v < 0:
            raise ApiError(400, "INVALID_FIELD")
    if not isinstance(customer["segment"], str) or not isinstance(customer["age_band"], str):
        raise ApiError(400, "INVALID_FIELD")
    if customer["segment"] not in SEGMENTS or customer["age_band"] not in AGE_BANDS:
        raise ApiError(400, "INVALID_FIELD")


def _validate_start_config(config: Any) -> None:
    if config is None:
        raise ApiError(400, "MISSING_FIELD")
    if not isinstance(config, dict):
        raise ApiError(400, "INVALID_FIELD")
    _required(config, ["night_start", "night_end", "hold_capacity_per_hour", "gap_timeout_ms", "accounts", "rules"])
    parse_ts(config["night_start"])
    parse_ts(config["night_end"])
    cap = config["hold_capacity_per_hour"]
    gap = config["gap_timeout_ms"]
    if not _is_int(cap) or cap < 0 or not _is_int(gap) or gap < 0:
        raise ApiError(400, "INVALID_FIELD")
    if not isinstance(config["accounts"], list):
        raise ApiError(400, "INVALID_FIELD")
    seen: set[str] = set()
    for acc in config["accounts"]:
        if not isinstance(acc, dict):
            raise ApiError(400, "INVALID_FIELD")
        _required(acc, ["account_id", "customer_id", "balance"])
        if not isinstance(acc["account_id"], str) or not acc["account_id"] or not isinstance(acc["customer_id"], str) or not acc["customer_id"]:
            raise ApiError(400, "INVALID_FIELD")
        if not _is_int(acc["balance"]) or acc["balance"] < 0:
            raise ApiError(400, "INVALID_FIELD")
        if acc["account_id"] in seen:
            raise ApiError(400, "INVALID_FIELD")
        seen.add(acc["account_id"])
    if not isinstance(config["rules"], dict):
        raise ApiError(400, "INVALID_FIELD")


def validate_event(event: Any, *, full: bool = True) -> tuple[str, int, str, datetime]:
    if not isinstance(event, dict):
        raise ApiError(400, "MALFORMED_JSON")
    _required(event, ["session_id", "seq", "type", "ts", "received_at"])
    sid = _str(event, "session_id", nonempty=True)
    seq = _int(event, "seq", minimum=1)
    typ = _str(event, "type", nonempty=True)
    if typ not in REQUIRED_BY_TYPE:
        raise ApiError(400, "UNKNOWN_TYPE")
    ts = parse_ts(event["ts"])
    received = parse_ts(event["received_at"])
    if received < ts:
        raise ApiError(400, "INVALID_FIELD")
    if not full:
        return sid, seq, typ, ts

    _required(event, REQUIRED_BY_TYPE[typ])
    # Validate every block and scalar in the public schema. Unknown fields are ignored.
    if typ == "SESSION_START":
        _validate_start_config(event.get("config"))
    elif typ == "RULES_UPDATE":
        if not isinstance(event.get("rules"), dict):
            raise ApiError(400, "INVALID_FIELD")
    elif typ in {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY", "SALARY_CREDIT", "REMITTANCE_IN"}:
        _validate_customer(event.get("customer"))
        _str(event, "account_id", nonempty=True)
        _int(event, "amount", minimum=1)
        if typ == "TRANSFER":
            if not isinstance(event.get("rail"), str) or event["rail"] not in {"NPSB", "BEFTN", "RTGS", "INTERNAL"}:
                raise ApiError(400, "INVALID_FIELD")
            _str(event, "device_id", nonempty=True)
            _str(event, "geo")
            cp = _require_obj(event, "counterparty")
            _required(cp, ["account_id", "bank", "name"])
            if "first_seen" not in cp:
                raise ApiError(400, "MISSING_FIELD")
            for f in ("account_id", "bank", "name"): 
                if not isinstance(cp[f], str):
                    raise ApiError(400, "INVALID_FIELD")
            if cp["first_seen"] is not None:
                if not isinstance(cp["first_seen"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", cp["first_seen"]):
                    raise ApiError(400, "INVALID_FIELD")
                try:
                    date.fromisoformat(cp["first_seen"])
                except ValueError:
                    raise ApiError(400, "INVALID_FIELD")
            if "memo" in event and event["memo"] is not None and not isinstance(event["memo"], str):
                raise ApiError(400, "INVALID_FIELD")
        elif typ == "MFS_CASHOUT":
            _str(event, "agent_id", nonempty=True)
            _str(event, "geo")
            if "memo" in event and event["memo"] is not None and not isinstance(event["memo"], str):
                raise ApiError(400, "INVALID_FIELD")
        elif typ == "CARD_TXN":
            _str(event, "card_id", nonempty=True)
            if not isinstance(event.get("entry_mode"), str) or event["entry_mode"] not in {"ONLINE", "POS"}:
                raise ApiError(400, "INVALID_FIELD")
            merchant = _require_obj(event, "merchant")
            _required(merchant, ["id", "category", "country"])
            if not all(isinstance(merchant[k], str) for k in ("id", "category", "country")):
                raise ApiError(400, "INVALID_FIELD")
        elif typ == "BILL_PAY":
            _str(event, "biller_category")
        elif typ == "SALARY_CREDIT":
            _str(event, "source")
        elif typ == "REMITTANCE_IN":
            _str(event, "source_country")
    elif typ in {"BENEFICIARY_ADD", "SIM_SWAP"}:
        _validate_customer(event.get("customer"))
        if typ == "BENEFICIARY_ADD":
            beneficiary = _require_obj(event, "beneficiary")
            _required(beneficiary, ["account_id", "bank", "name"])
            if not all(isinstance(beneficiary[k], str) for k in ("account_id", "bank", "name")):
                raise ApiError(400, "INVALID_FIELD")
    elif typ == "LOGIN":
        _validate_customer(event.get("customer"))
        _str(event, "device_id", nonempty=True)
        _str(event, "geo")
        if not isinstance(event.get("success"), bool):
            raise ApiError(400, "INVALID_FIELD")
    elif typ == "DEVICE_CHANGE":
        _validate_customer(event.get("customer"))
        _str(event, "old_device_id", nonempty=True)
        _str(event, "new_device_id", nonempty=True)
    elif typ == "PASSWORD_RESET":
        _validate_customer(event.get("customer"))
        _str(event, "device_id", nonempty=True)
        _str(event, "method")
    elif typ == "ANALYST_VERDICT":
        ref = _int(event, "ref_seq", minimum=1)
        if ref >= seq:
            raise ApiError(400, "INVALID_FIELD")
        if not isinstance(event.get("verdict"), str) or event["verdict"] not in {"FRAUD", "LEGIT"}:
            raise ApiError(400, "INVALID_FIELD")
    return sid, seq, typ, ts


def _json_key(value: Any) -> tuple[str, str]:
    if isinstance(value, bool):
        tag = "boolean"
    elif isinstance(value, (int, float)):
        tag = "number"
    elif isinstance(value, str):
        tag = "string"
    elif value is None:
        tag = "null"
    else:
        tag = type(value).__name__
    return tag, json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _same_type_equal(a: Any, b: Any) -> bool:
    return _json_key(a) == _json_key(b)


def _get_path(obj: Any, path: str) -> Any:
    cur = obj
    for bit in path.split("."):
        if isinstance(cur, dict) and bit in cur:
            cur = cur[bit]
        else:
            return None
    return cur


def _time(event: dict[str, Any]) -> datetime:
    # Validated event, so this cannot fail.
    return datetime.fromisoformat(event["ts"])


def _within(e: dict[str, Any], now: datetime, minutes: int) -> bool:
    t = _time(e)
    return now - timedelta(minutes=minutes) <= t <= now


def _same_key(a: Any, b: Any) -> bool:
    return a is not None and b is not None and _same_type_equal(a, b)


def eval_condition(node: Any, facts: dict[str, Any]) -> bool:
    if not isinstance(node, dict):
        return False
    if "all" in node:
        return all(eval_condition(c, facts) for c in node["all"])
    if "any" in node:
        return any(eval_condition(c, facts) for c in node["any"])
    if "not" in node:
        return not eval_condition(node["not"], facts)
    if "fact" not in node:
        return False
    name, op, expected = node["fact"], node.get("op"), node.get("value")
    actual = facts.get(name)
    missing = actual is None
    if op == "is_missing":
        return missing
    if missing:
        return False
    if op in {"eq", "neq"}:
        if not _same_type_equal(actual, expected):
            return False
        return actual == expected if op == "eq" else actual != expected
    if op in {"gt", "gte", "lt", "lte"}:
        if isinstance(actual, bool) or not isinstance(actual, (int, float)) or isinstance(expected, bool) or not isinstance(expected, (int, float)):
            return False
        return {"gt": actual > expected, "gte": actual >= expected, "lt": actual < expected, "lte": actual <= expected}[op]
    if op in {"in", "not_in"}:
        if not isinstance(expected, list):
            return False
        found = any(_same_type_equal(actual, x) for x in expected)
        return found if op == "in" else not found
    if op == "contains_any":
        if not isinstance(actual, str) or not isinstance(expected, list) or not all(isinstance(x, str) for x in expected):
            return False
        hay = unicodedata.normalize("NFC", actual).lower()
        return any(unicodedata.normalize("NFC", x).lower() in hay for x in expected)
    return False


class NightSession:
    def __init__(self, session_id: str, config: dict[str, Any]):
        self.session_id = session_id
        self.config = config
        self.gap_timeout = max(0, config.get("gap_timeout_ms", 1500)) / 1000.0
        self.hold_capacity = config.get("hold_capacity_per_hour", 0)
        self.accounts: dict[str, dict[str, Any]] = {
            a["account_id"]: {"customer_id": a["customer_id"], "balance": a["balance"]}
            for a in config.get("accounts", [])
        }
        self.compiled, self.default = compile_ruleset(config.get("rules"))
        self.next_seq = 1
        self.condition = threading.Condition(threading.RLock())
        self.accepted_payloads: dict[int, str] = {}
        self.pending: dict[int, dict[str, Any]] = {}
        self.responses: dict[int, tuple[int, dict[str, Any]]] = {}
        self.transient_errors: dict[int, tuple[str, int, dict[str, Any]]] = {}
        self.gap_deadline: float | None = None
        self.history: list[dict[str, Any]] = []
        self.processed_events: dict[int, dict[str, Any]] = {}
        self.holds: dict[int, dict[str, Any]] = {}
        self.holds_used: dict[str, int] = defaultdict(int)
        self.frozen: set[str] = set()
        self.confirmed_fraud: set[str] = set()
        self.last_ts: datetime | None = None

    @staticmethod
    def _canonical(event: dict[str, Any]) -> str:
        # The organizer defines a duplicate by session_id, seq and payload;
        # received_at is transport metadata and may differ on a redelivery.
        payload = {key: value for key, value in event.items() if key != "received_at"}
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def _validate_for_session(self, event: dict[str, Any], typ: str) -> None:
        if typ == "SESSION_START":
            # Initial config was validated before the session was created.
            return
        if typ in MONEY_TYPES:
            account_id = event["account_id"]
            if account_id not in self.accounts:
                raise ApiError(400, "UNKNOWN_ACCOUNT")
            customer_id = (event.get("customer") or {}).get("id")
            if customer_id is not None and self.accounts[account_id]["customer_id"] != customer_id:
                raise ApiError(400, "INVALID_FIELD")
            if typ == "TRANSFER" and event["rail"] == "INTERNAL":
                target = event["counterparty"]["account_id"]
                if target not in self.accounts:
                    raise ApiError(400, "UNKNOWN_ACCOUNT")

    def submit(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        # Minimal envelope is read first so an exact retry returns its original
        # response and a conflicting retry is rejected before revalidation.
        sid, seq, typ, ts = validate_event(event, full=False)
        if sid != self.session_id:
            raise ApiError(400, "UNKNOWN_SESSION")
        payload = self._canonical(event)
        with self.condition:
            if seq in self.accepted_payloads:
                if self.accepted_payloads[seq] != payload:
                    raise ApiError(409, "PAYLOAD_MISMATCH")
                while seq not in self.responses:
                    err = self.transient_errors.get(seq)
                    if err and err[0] == payload:
                        return err[1], err[2]
                    self.condition.wait(timeout=0.25)
                return self.responses[seq]
            if seq in self.transient_errors:
                old_payload, status, body = self.transient_errors[seq]
                if old_payload == payload:
                    return status, body
                self.transient_errors.pop(seq, None)
            if seq < self.next_seq:
                raise ApiError(409, "STALE_SEQ")
            # Invalid events never enter pending/history and never claim their seq.
            validate_event(event, full=True)
            self._validate_for_session(event, typ)
            if seq == 1 and typ != "SESSION_START":
                # Sessions are only installed after a valid SESSION_START.
                raise ApiError(400, "UNKNOWN_SESSION")
            if seq != 1 and typ == "SESSION_START":
                raise ApiError(400, "INVALID_FIELD")
            if seq > 1 and self.last_ts is not None and seq == self.next_seq and ts <= self.last_ts:
                raise ApiError(400, "INVALID_FIELD")
            self.accepted_payloads[seq] = payload
            self.pending[seq] = event
            if seq > self.next_seq and self.gap_deadline is None:
                self.gap_deadline = time.monotonic() + self.gap_timeout
            self.condition.notify_all()

            while seq not in self.responses:
                err = self.transient_errors.get(seq)
                if err and err[0] == payload:
                    return err[1], err[2]
                self._drain_ready()
                if seq in self.responses:
                    break
                if seq in self.transient_errors and self.transient_errors[seq][0] == payload:
                    return self.transient_errors[seq][1], self.transient_errors[seq][2]
                wait_for = 0.25
                if self.gap_deadline is not None:
                    wait_for = max(0.001, min(wait_for, self.gap_deadline - time.monotonic()))
                self.condition.wait(timeout=wait_for)
            return self.responses[seq]

    def _drain_ready(self) -> None:
        """Process in seq order, or give up missing slots after the configured gap."""
        while True:
            if self.next_seq in self.pending:
                event = self.pending.pop(self.next_seq)
                payload = self.accepted_payloads[self.next_seq]
                seq = self.next_seq
                try:
                    status, body = self._process(event)
                    self.responses[seq] = (status, body)
                    self.last_ts = _time(event)
                    self.next_seq += 1
                    self.gap_deadline = None
                    if self.pending and self.next_seq not in self.pending:
                        self.gap_deadline = time.monotonic() + self.gap_timeout
                    self.condition.notify_all()
                    continue
                except ApiError as exc:
                    # A sequence-level validation failure is not stored and does
                    # not take its turn; a corrected event may use the same seq.
                    self.transient_errors[seq] = (payload, exc.status, exc.body())
                    self.accepted_payloads.pop(seq, None)
                    self.condition.notify_all()
                    continue
            if not self.pending:
                self.gap_deadline = None
                return
            if self.gap_deadline is None:
                self.gap_deadline = time.monotonic() + self.gap_timeout
            if time.monotonic() < self.gap_deadline:
                return
            # Missing seqs are considered dropped. A late delivery will be STALE_SEQ.
            first_pending = min(self.pending)
            if first_pending <= self.next_seq:
                self.gap_deadline = None
                continue
            self.next_seq = first_pending
            self.gap_deadline = None

    def _process(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        typ = event["type"]
        seq = event["seq"]
        ts = _time(event)
        if self.last_ts is not None and ts <= self.last_ts:
            raise ApiError(400, "INVALID_FIELD")
        if typ == "SESSION_START":
            # A failed compiler would be a 422, but valid desk texts always compile
            # under the published grammar. The deterministic compiler keeps the
            # prior/default ruleset and handles unknown keywords as missing facts.
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        if typ == "RULES_UPDATE":
            self.compiled, self.default = compile_ruleset(event["rules"])
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        if typ == "SESSION_END":
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        if typ == "ANALYST_VERDICT":
            self._apply_verdict(event)
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        if typ in {"LOGIN", "SIM_SWAP", "DEVICE_CHANGE", "PASSWORD_RESET", "BENEFICIARY_ADD"}:
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        if typ in MONEY_IN:
            account_id = event["account_id"]
            self.accounts[account_id]["balance"] += event["amount"]
            body = {
                "decision": "APPROVE", "reason_codes": ["NONE"], "matched_rules": [],
                "actions": [], "balance_after": self.accounts[account_id]["balance"],
                "explanation": "APPROVE with no fraud reason; incoming funds are credited in full.",
            }
            self.history.append(event)
            self.processed_events[seq] = event
            return 200, body
        if typ in MONEY_OUT:
            return 200, self._process_money_out(event)
        # validate_event prevents this; keep a safe deterministic fallback.
        raise ApiError(400, "UNKNOWN_TYPE")

    def _apply_verdict(self, event: dict[str, Any]) -> None:
        ref = event["ref_seq"]
        original = self.processed_events.get(ref)
        held = self.holds.get(ref)
        verdict = event["verdict"]
        if held and held.get("status") == "open":
            if verdict == "FRAUD":
                acc = held["account_id"]
                self.accounts[acc]["balance"] += held["amount"]
                held["status"] = "fraud"
            else:  # LEGIT captures the reservation; no further sender debit.
                held["status"] = "legit"
                if held.get("target_account"):
                    target = held["target_account"]
                    self.accounts[target]["balance"] += held["amount"]
        # FRAUD on a transfer identifies the payee even if the transfer was not held.
        if verdict == "FRAUD" and original and original.get("type") == "TRANSFER":
            payee = original.get("counterparty", {}).get("account_id")
            if isinstance(payee, str):
                self.confirmed_fraud.add(payee)

    def _process_money_out(self, event: dict[str, Any]) -> dict[str, Any]:
        typ = event["type"]
        account_id = event["account_id"]
        amount = event["amount"]
        account = self.accounts[account_id]
        balance = account["balance"]
        # Pipeline step 2: frozen account.
        if account_id in self.frozen:
            body = self._system_decline("ACCOUNT_FROZEN", balance, "The source account is frozen.")
            self.history.append(event)
            self.processed_events[event["seq"]] = event
            return body
        # Pipeline step 3: funds are checked before any rules are evaluated.
        if balance < amount:
            body = self._system_decline("INSUFFICIENT_FUNDS", balance, "The available balance is lower than the requested amount.")
            self.history.append(event)
            self.processed_events[event["seq"]] = event
            return body

        # Pipeline step 4: compile/evaluate only the facts the live, enabled rules read.
        needed = referenced_rule_facts(self.compiled)
        all_facts = self._compute_facts(event, needed)
        eval_facts = dict(all_facts)
        eval_facts["account.balance"] = balance
        matched: list[str] = []
        matched_outcomes: list[tuple[str, str]] = []
        freeze_requested = False
        for rule in self.compiled:
            if not rule.get("enabled"):
                continue
            if eval_condition(rule.get("when"), eval_facts):
                matched.append(rule.get("id", ""))
                action = rule.get("then", {})
                rule_decision = action.get("decision", "APPROVE")
                rule_reason = action.get("reason", "NONE")
                matched_outcomes.append((rule_decision, rule_reason))
                if rule_decision == "DECLINE" and action.get("freeze", False):
                    freeze_requested = True
                if rule.get("stop", False):
                    break

        if matched_outcomes:
            # Priority controls evaluation order; when several rules match, the
            # outcome is the strictest decision among them.
            decision = max(
                (outcome[0] for outcome in matched_outcomes),
                key=lambda value: DECISION_STRENGTH[value],
            )
            # Only winning-decision rules contribute their reasons, in evaluation
            # order. NONE is reported only when no winner supplies a fraud reason.
            reason_codes = [
                reason for rule_decision, reason in matched_outcomes
                if rule_decision == decision and reason != "NONE"
            ] or ["NONE"]
        else:
            decision = self.default.get("decision", "APPROVE")
            reason_codes = [self.default.get("reason", "NONE")]
        hour_key = event["ts"][:13]
        if decision == "HOLD":
            if self.holds_used[hour_key] >= self.hold_capacity:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_used[hour_key] += 1

        actions: list[dict[str, str]] = []
        if decision == "DECLINE" and freeze_requested:
            self.frozen.add(account_id)
            actions = [{"type": "FREEZE", "account_id": account_id}]

        if decision == "APPROVE":
            account["balance"] -= amount
            if typ == "TRANSFER" and event["rail"] == "INTERNAL":
                target = event["counterparty"]["account_id"]
                self.accounts[target]["balance"] += amount
        elif decision == "HOLD":
            account["balance"] -= amount  # reserve: available balance is reduced now
            target = event["counterparty"]["account_id"] if typ == "TRANSFER" and event["rail"] == "INTERNAL" else None
            self.holds[event["seq"]] = {
                "status": "open", "account_id": account_id, "amount": amount,
                "target_account": target, "type": typ,
            }
        # DECLINE makes no money movement; freeze is persistent if requested above.

        body: dict[str, Any] = {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched,
            "actions": actions,
            "balance_after": account["balance"],
            "facts": {k: v for k, v in all_facts.items() if k not in EVENT_FACTS},
            "explanation": self._explain(decision, reason_codes, matched, all_facts),
        }
        self.history.append(event)
        self.processed_events[event["seq"]] = event
        return body

    @staticmethod
    def _system_decline(code: str, balance: int, explanation: str) -> dict[str, Any]:
        return {
            "decision": "DECLINE", "reason_codes": [code], "matched_rules": [],
            "actions": [], "balance_after": balance, "explanation": explanation,
        }

    @staticmethod
    def _explain(decision: str, reason_codes: list[str], matched: list[str], facts: dict[str, Any]) -> str:
        if matched and reason_codes == ["HOLD_CAPACITY_EXCEEDED"]:
            return f"APPROVE after hold capacity was exceeded; matched rules: {', '.join(matched)}; evaluated against {len(facts)} live fact(s)."
        if matched:
            return f"{decision} selected as the strictest matched decision; matched rules: {', '.join(matched)} ({', '.join(reason_codes)}); evaluated against {len(facts)} live fact(s)."
        return f"{decision} by the live default ({', '.join(reason_codes)}); no enabled rule matched."

    def _compute_facts(self, event: dict[str, Any], needed: set[str]) -> dict[str, Any]:
        """Compute referenced facts from immutable, seq-ordered night history."""
        result: dict[str, Any] = {}
        now = _time(event)
        typ = event["type"]
        account_id = event.get("account_id")
        customer_id = (event.get("customer") or {}).get("id")
        cp_id = (event.get("counterparty") or {}).get("account_id")

        # All event.* facts are available to rule evaluation but intentionally are
        # not returned in the facts object (the API contract says not to echo them).
        for name in needed:
            if name in EVENT_FACTS:
                result[name] = _get_path(event, name.removeprefix("event."))

        if "account.balance" in needed:
            result["account.balance"] = self.accounts.get(account_id, {}).get("balance")
        if "txn.hour" in needed:
            result["txn.hour"] = now.hour
        if "txn.geo_is_home" in needed:
            if typ in {"TRANSFER", "MFS_CASHOUT"} and isinstance(event.get("geo"), str):
                result["txn.geo_is_home"] = event["geo"] == (event.get("customer") or {}).get("home_geo")
            else:
                result["txn.geo_is_home"] = None
        if "txn.amount_pct_of_monthly_avg" in needed:
            avg = (event.get("customer") or {}).get("avg_monthly_out")
            result["txn.amount_pct_of_monthly_avg"] = (event["amount"] * 100) // max(1, avg) if isinstance(avg, int) else None
        if "counterparty.is_new" in needed:
            result["counterparty.is_new"] = (event.get("counterparty", {}).get("first_seen") is None) if typ == "TRANSFER" else None
        if "counterparty.first_seen_days" in needed:
            first = event.get("counterparty", {}).get("first_seen") if typ == "TRANSFER" else None
            result["counterparty.first_seen_days"] = (now.date() - date.fromisoformat(first)).days if first else None
        if "counterparty.confirmed_fraud" in needed:
            result["counterparty.confirmed_fraud"] = (cp_id in self.confirmed_fraud) if typ == "TRANSFER" and cp_id is not None else None
        if "counterparty.mins_since_beneficiary_add" in needed:
            matches = [h for h in self.history if h.get("type") == "BENEFICIARY_ADD"
                       and (h.get("customer") or {}).get("id") == customer_id
                       and (h.get("beneficiary") or {}).get("account_id") == cp_id]
            result["counterparty.mins_since_beneficiary_add"] = self._minutes_since(matches, now)

        features = {n for n in needed if n in KNOWN_FEATURES}
        if features:
            result.update(self._compute_features(features, event, now, account_id, customer_id, cp_id))
        return result

    @staticmethod
    def _minutes_since(events: list[dict[str, Any]], now: datetime) -> int | None:
        if not events:
            return None
        return int((now - _time(events[-1])) // timedelta(minutes=1))

    def _compute_features(self, features: set[str], event: dict[str, Any], now: datetime,
                          account_id: Any, customer_id: Any, cp_id: Any) -> dict[str, Any]:
        hist = self.history
        typ = event.get("type")
        out: dict[str, Any] = {}

        def prior(types: set[str], keypath: str, keyval: Any, window: int | None = None,
                  include_current: bool = False) -> list[dict[str, Any]] | None:
            if keyval is None:
                return None
            seq = [h for h in hist if h.get("type") in types and _same_key(_get_path(h, keypath), keyval)
                   and (window is None or _within(h, now, window))]
            if include_current and typ in types and _same_key(_get_path(event, keypath), keyval) and (window is None or _within(event, now, window)):
                seq.append(event)
            return seq

        def count(name: str, rows: list[dict[str, Any]] | None, unique: str | None = None) -> None:
            if rows is None:
                out[name] = None
            elif unique is None:
                out[name] = len(rows)
            else:
                values = [_get_path(r, unique) for r in rows]
                out[name] = len({_json_key(v) for v in values if v is not None})

        # Event-key-specific time-since and latest-value features.
        customer_latest = {
            "f.mins_since_device_change": ("DEVICE_CHANGE", None),
            "f.mins_since_fail": ("LOGIN", lambda h: h.get("success") is False),
            "f.mins_since_login": ("LOGIN", lambda h: h.get("success") is True),
            "f.mins_since_reset": ("PASSWORD_RESET", None),
            "f.mins_since_sim_swap": ("SIM_SWAP", None),
        }
        account_latest = {"f.mins_since_out": MONEY_OUT}
        for name in features:
            if name in customer_latest:
                event_type, predicate = customer_latest[name]
                rows = [h for h in hist if h.get("type") == event_type and (h.get("customer") or {}).get("id") == customer_id
                        and (predicate is None or predicate(h))]
                out[name] = self._minutes_since(rows, now)
            elif name in account_latest:
                rows = [h for h in hist if h.get("type") in MONEY_OUT and h.get("account_id") == account_id]
                out[name] = self._minutes_since(rows, now)
            elif name == "f.last_memo":
                rows = [h for h in hist if h.get("type") == "TRANSFER" and h.get("account_id") == account_id]
                out[name] = rows[-1].get("memo") if rows and rows[-1].get("memo") is not None else None
            elif name == "f.last_out_memo":
                rows = [h for h in hist if h.get("type") in {"TRANSFER", "MFS_CASHOUT"} and h.get("account_id") == account_id]
                out[name] = rows[-1].get("memo") if rows and rows[-1].get("memo") is not None else None
            elif name == "f.last_reset_method":
                rows = [h for h in hist if h.get("type") == "PASSWORD_RESET" and (h.get("customer") or {}).get("id") == customer_id]
                out[name] = rows[-1].get("method") if rows and rows[-1].get("method") is not None else None
            elif name == "f.new_device":
                rows = [h for h in hist if h.get("type") == "DEVICE_CHANGE" and (h.get("customer") or {}).get("id") == customer_id]
                out[name] = rows[-1].get("new_device_id") if rows and rows[-1].get("new_device_id") is not None else None

        # Account-level outgoing counts and sums.
        for name in features:
            m = re.fullmatch(r"f\.out_count_(\d+)m", name)
            if name == "f.out_cnt_60m":
                count(name, prior(MONEY_OUT, "account_id", account_id, 60))
            elif m:
                count(name, prior(MONEY_OUT, "account_id", account_id, int(m.group(1))))
            elif name == "f.out_sum_30m_inc":
                rows = prior(MONEY_OUT, "account_id", account_id, 30, include_current=True)
                out[name] = None if rows is None else sum(r["amount"] for r in rows if _is_int(r.get("amount")))
            elif re.fullmatch(r"f\.out_sum_(\d+)m", name):
                minutes = int(re.fullmatch(r"f\.out_sum_(\d+)m", name).group(1))
                rows = prior(MONEY_OUT, "account_id", account_id, minutes)
                out[name] = None if rows is None else sum(r["amount"] for r in rows if _is_int(r.get("amount")))
            elif name == "f.out_new_sum_90m":
                rows = prior({"TRANSFER"}, "account_id", account_id, 90)
                out[name] = None if rows is None else sum(r["amount"] for r in rows
                    if _is_int(r.get("amount")) and (r.get("counterparty", {}).get("first_seen") is None))

        # Account/card/customer transaction families.
        for name in features:
            m = re.fullmatch(r"f\.failed_logins_(\d+)m", name)
            if name == "f.failed_25m" or m:
                window = 25 if name == "f.failed_25m" else int(m.group(1))
                rows = prior({"LOGIN"}, "customer.id", customer_id, window)
                count(name, [h for h in rows if h.get("success") is False] if rows is not None else None)
            elif name == "f.agents_90m":
                rows = prior({"MFS_CASHOUT"}, "account_id", account_id, 90, include_current=True)
                count(name, rows, "agent_id")
            elif name == "f.bills_20m":
                count(name, prior({"BILL_PAY"}, "account_id", account_id, 20))
            elif name == "f.card_30m":
                count(name, prior({"CARD_TXN"}, "card_id", event.get("card_id"), 30))
            elif name == "f.card_cnt_5m":
                count(name, prior({"CARD_TXN"}, "card_id", event.get("card_id"), 5))
            elif name == "f.card_count_10m":
                count(name, prior({"CARD_TXN"}, "card_id", event.get("card_id"), 10))
            elif name == "f.card_txn_15m":
                count(name, prior({"CARD_TXN"}, "card_id", event.get("card_id"), 15))
            elif name in {"f.card_max_120m", "f.card_max_30m"}:
                window = 120 if name.endswith("120m") else 30
                rows = prior({"CARD_TXN"}, "card_id", event.get("card_id"), window, include_current=(window == 120))
                values = [r.get("amount") for r in rows or [] if _is_int(r.get("amount"))]
                out[name] = max(values) if values else None
            elif name == "f.cash_count_60m":
                count(name, prior({"MFS_CASHOUT"}, "customer.id", customer_id, 60))
            elif name == "f.cash_max_45m":
                rows = prior({"MFS_CASHOUT"}, "account_id", account_id, 45)
                values = [r.get("amount") for r in rows or [] if _is_int(r.get("amount"))]
                out[name] = max(values) if values else None
            elif name == "f.cashouts_10m":
                count(name, prior({"MFS_CASHOUT"}, "account_id", account_id, 10))
            elif name in {"f.cp_senders_30m", "f.payers_60m", "f.senders_15m", "f.senders_to_cp_60m"}:
                if name == "f.cp_senders_30m":
                    window, include = 30, True
                elif name == "f.payers_60m":
                    window, include = 60, False
                elif name == "f.senders_15m":
                    window, include = 15, True
                else:
                    window, include = 60, True
                rows = prior({"TRANSFER"}, "counterparty.account_id", cp_id, window, include_current=include)
                count(name, rows, "account_id")
            elif name == "f.cust_amt_60m":
                rows = prior({"TRANSFER", "LOGIN"}, "customer.id", customer_id, 60)
                out[name] = None if rows is None else sum(r["amount"] for r in rows if _is_int(r.get("amount")))
            elif name == "f.dev_big_60m":
                rows = prior({"TRANSFER", "MFS_CASHOUT"}, "device_id", event.get("device_id"), 60)
                count(name, [h for h in rows if _is_int(h.get("amount")) and h["amount"] >= 10000] if rows is not None else None)
            elif name == "f.dev_fail_30m":
                rows = prior({"LOGIN"}, "device_id", event.get("device_id"), 30)
                count(name, [h for h in rows if h.get("success") is False] if rows is not None else None)
            elif name == "f.dev_people_60m":
                rows = prior({"LOGIN", "TRANSFER"}, "device_id", event.get("device_id"), 60)
                count(name, rows, "customer.id")
            elif name == "f.devices_60m":
                rows = prior({"LOGIN"}, "customer.id", customer_id, 60)
                count(name, rows, "device_id")
            elif name == "f.small_card_10m":
                rows = prior({"CARD_TXN"}, "card_id", event.get("card_id"), 10)
                count(name, [h for h in rows if _is_int(h.get("amount")) and h["amount"] <= 100] if rows is not None else None)
            elif name == "f.tr_max_60m":
                rows = prior({"TRANSFER"}, "account_id", account_id, 60)
                values = [r.get("amount") for r in rows or [] if _is_int(r.get("amount"))]
                out[name] = max(values) if values else None

        # Features whose availability depends on event keys. A defined key missing
        # on the current event is missing, rather than a misleading zero.
        # The loops above return None for missing card/device/payee keys; keep that.
        for name in features:
            if name not in out:
                # This catches a future feature name without inventing a value.
                out[name] = None
        return out


class NightWatchEngine:
    def __init__(self):
        self.sessions: dict[str, NightSession] = {}
        self.sessions_lock = threading.RLock()

    def handle(self, event: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(event, dict):
            raise ApiError(400, "MALFORMED_JSON")
        sid, seq, typ, _ = validate_event(event, full=False)
        if typ == "SESSION_START":
            # A new session is visible only after its config has passed validation.
            with self.sessions_lock:
                session = self.sessions.get(sid)
                if session is None:
                    validate_event(event, full=True)
                    if seq != 1:
                        raise ApiError(400, "INVALID_FIELD")
                    session = NightSession(sid, event["config"])
                    self.sessions[sid] = session
        else:
            with self.sessions_lock:
                session = self.sessions.get(sid)
            if session is None:
                raise ApiError(400, "UNKNOWN_SESSION")
        return session.submit(event)


def make_engine() -> NightWatchEngine:
    return NightWatchEngine()
