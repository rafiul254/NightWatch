"""Deterministic compiler for Night Watch's constrained spoken-rule language.

The contest's rule desk uses a small, explicitly documented English grammar.  This
module normalizes those phrases into a tiny boolean AST; it deliberately does not
use an LLM or add fraud heuristics of its own.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

EVENT_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN",
    "DEVICE_CHANGE", "LOGIN", "MFS_CASHOUT", "PASSWORD_RESET",
    "REMITTANCE_IN", "RULES_UPDATE", "SALARY_CREDIT", "SESSION_END",
    "SESSION_START", "SIM_SWAP", "TRANSFER",
}
REASONS = {
    "ACCOUNT_TAKEOVER": ["account takeover"],
    "MULE_ACTIVITY": ["mule activity"],
    "SOCIAL_ENGINEERING_SCAM": ["social engineering scam"],
    "CARD_TESTING": ["card testing"],
    "DORMANT_REACTIVATION": ["dormant reactivation"],
    "NONE": ["no fraud reason", "none"],
}
DECISIONS = {"APPROVE": "approve it", "HOLD": "hold it", "DECLINE": "decline it"}

# Fixed windows in the published feature table.
KNOWN_FEATURES: set[str] = {
    "f.agents_90m", "f.bills_20m", "f.card_30m", "f.card_cnt_5m",
    "f.card_count_10m", "f.card_max_120m", "f.card_max_30m",
    "f.card_txn_15m", "f.cash_count_60m", "f.cash_max_45m",
    "f.cashouts_10m", "f.cp_senders_30m", "f.cust_amt_60m",
    "f.dev_big_60m", "f.dev_fail_30m", "f.dev_people_60m",
    "f.devices_60m", "f.failed_25m", "f.last_memo", "f.last_out_memo",
    "f.last_reset_method", "f.mins_since_device_change", "f.mins_since_fail",
    "f.mins_since_login", "f.mins_since_out", "f.mins_since_reset",
    "f.mins_since_sim_swap", "f.new_device", "f.out_cnt_60m",
    "f.out_new_sum_90m", "f.out_sum_30m_inc", "f.payers_60m",
    "f.senders_15m", "f.senders_to_cp_60m", "f.small_card_10m",
    "f.tr_max_60m",
}
for _n in (10, 15, 20, 25, 30):
    KNOWN_FEATURES.add(f"f.out_count_{_n}m")
for _n in (15, 30, 60, 90):
    KNOWN_FEATURES.add(f"f.out_sum_{_n}m")
for _n in (20, 30, 45, 60):
    KNOWN_FEATURES.add(f"f.failed_logins_{_n}m")

BUILTIN_FACTS = {
    "account.balance", "txn.hour", "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg", "counterparty.is_new",
    "counterparty.first_seen_days", "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}
EVENT_FACTS = {
    "event.type", "event.amount", "event.account_id", "event.customer.id",
    "event.customer.segment", "event.customer.age_band",
    "event.customer.account_age_days", "event.customer.last_active_days",
    "event.customer.avg_monthly_out", "event.customer.home_geo", "event.geo",
    "event.device_id", "event.rail", "event.memo", "event.counterparty.account_id",
    "event.counterparty.bank", "event.counterparty.name", "event.counterparty.first_seen",
    "event.agent_id", "event.card_id", "event.merchant.id", "event.merchant.category",
    "event.merchant.country", "event.entry_mode", "event.biller_category",
    "event.source", "event.source_country", "event.success", "event.old_device_id",
    "event.new_device_id", "event.method", "event.beneficiary.account_id",
    "event.beneficiary.bank", "event.beneficiary.name", "event.ref_seq", "event.verdict",
}
ALL_KNOWN_FACTS = KNOWN_FEATURES | BUILTIN_FACTS | EVENT_FACTS
BOOL_FACTS = {"counterparty.is_new", "counterparty.confirmed_fraud", "txn.geo_is_home", "event.success"}


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFC", s).lower()
    return (s.replace("’", "'").replace("‘", "'").replace("–", "-")
             .replace("—", "-").replace("‑", "-").replace("\u00a0", " "))


def _strip_parens(s: str) -> str:
    """Remove explanatory parentheticals, retaining quoted parentheses."""
    out: list[str] = []
    depth = 0
    quoted = False
    escaped = False
    for ch in s:
        if ch == '"' and not escaped:
            quoted = not quoted
        if not quoted:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
            elif depth:
                pass
            else:
                out.append(ch)
        elif depth == 0:
            out.append(ch)
        escaped = (ch == "\\" and not escaped)
        if ch != "\\":
            escaped = False
    return " ".join("".join(out).split())


def _outcome(text: str) -> dict[str, Any]:
    t = _norm(text)
    decision = "APPROVE"
    for d, phrase in DECISIONS.items():
        if re.search(r"\b" + re.escape(phrase) + r"\b", t):
            decision = d
            break
    # A few harmless grammatical variants, while keeping outcome vocabulary exact.
    if decision == "APPROVE" and re.search(r"\bapprove\s+(?:the payment|this|it)\b", t):
        decision = "APPROVE"
    if decision == "HOLD" and re.search(r"\bhold\s+(?:the payment|this|it)\b", t):
        decision = "HOLD"
    reason = "NONE"
    for code, phrases in REASONS.items():
        for phrase in phrases:
            if phrase == "none":
                continue
            if re.search(r"\b" + re.escape(phrase) + r"\b", t):
                reason = code
                break
        if reason != "NONE":
            break
    freeze = bool(re.search(r"\bfreeze\s+(?:the|this|their|that)\s+account\b", t))
    stop = bool(re.search(r"\b(?:do\s+not|don't|dont)\s+check\s+any\s+further\s+rules\b", t))
    if not stop and re.search(r"\bkeep\s+checking\s+(?:the\s+)?rest\b", t):
        stop = False
    return {"decision": decision, "reason": reason, "freeze": freeze, "stop": stop}


def _condition_text(text: str) -> str:
    t = _norm(text)
    # The rule desk always states the condition with one of these introducers.
    intro = re.search(r"\b(if|when|whenever|provided that|as long as)\b", t)
    if not intro:
        return ""
    start = intro.end()
    rest = t[start:]
    # Conventional bridge between the condition and a trailing outcome.
    then = re.search(r"\bthen\b", rest)
    if then:
        rest = rest[:then.start()]
    else:
        # Outcome-first rules place the condition after "when"; outcome-last rules
        # place the decision immediately after the condition.
        decision_starts = [m.start() for p in DECISIONS.values() if (m := re.search(r"\b" + re.escape(p) + r"\b", rest))]
        if decision_starts:
            rest = rest[:min(decision_starts)]
        # Supporting text may follow the condition after a terminal full stop or
        # an explicit "once that matches" explanation.
        for marker in (" once that matches", " once this matches", " once it matches", ";"):
            pos = rest.find(marker)
            if pos >= 0:
                rest = rest[:pos]
        # Stop instructions are never part of the condition.
        m = re.search(r"\b(?:do\s+not|don't|dont)\s+check\s+any\s+further\s+rules\b|\bkeep\s+checking\s+(?:the\s+)?rest\b", rest)
        if m:
            rest = rest[:m.start()]
    # Cut sentence-final outcome wording in case it follows a comma rather than "then".
    rest = re.split(r"[.;]", rest, maxsplit=1)[0]
    return rest.strip(" ,:")


# Phrase aliases are intentionally human-language only; code names are not needed
# by the desk and are not used to infer meanings.
ALIASES: dict[str, list[str]] = {
    "account.balance": [r"\b(?:available|remaining|spendable|current) balance\b", r"\bwhat (?:the customer|they) could still spend\b"],
    "txn.hour": [r"\b(?:hour of the day|hour in dhaka|hour on the dhaka clock|time of day)\b"],
    "txn.geo_is_home": [r"\b(?:whether|if) (?:the event|this (?:payment|transfer|cash[- ]?out)) (?:was|is|happened) (?:made )?at (?:the )?(?:customer's|their) home (?:city|location|district)\b", r"\bhome location match\b"],
    "txn.amount_pct_of_monthly_avg": [r"\bamount as (?:a )?percentage of (?:the )?(?:average )?monthly (?:outgoing|outgoings|spending|out)\b", r"\bpercentage of (?:the )?average monthly (?:outgoing|outgoings|spending)\b"],
    "counterparty.is_new": [r"\bpayee (?:they|the customer|this customer) (?:have|has) never paid before\b", r"\bpayee (?:is|was) (?:a )?new\b", r"\bnever paid (?:this )?(?:payee|beneficiary) before\b", r"\bfirst[- ]time payee\b"],
    "counterparty.first_seen_days": [r"\b(?:days|how many days) (?:ago )?(?:since|from) (?:the customer )?(?:first )?paid (?:this )?(?:payee|beneficiary)\b", r"\b(?:first payment|first paid) to (?:this )?(?:payee|beneficiary)\b"],
    "counterparty.confirmed_fraud": [r"\bpayee (?:has been|was) confirmed (?:as|to be) (?:a )?fraudster\b", r"\b(?:confirmed|known) fraudster payee\b", r"\bpayee (?:is|was) (?:a )?known fraudster\b"],
    "counterparty.mins_since_beneficiary_add": [r"\b(?:minutes|time) since (?:the customer )?(?:added|saved) (?:this )?(?:payee|beneficiary)\b", r"\b(?:payee|beneficiary) (?:was )?added (?:as a beneficiary )?\d+ minutes? ago\b"],
    "event.type": [r"\bevent type\b", r"\bkind of event\b", r"\b(?:this|the current) event is (?:a )?(?:transfer|login|sim swap|device change|password reset|beneficiary add|mfs cash[- ]?out|card payment|bill payment|salary credit|incoming remittance)\b"],
    "event.amount": [r"\b(?:transaction|payment|transfer|cash[- ]?out|bill|card) amount\b", r"\bamount (?:of|for) (?:this|the current) (?:payment|transaction|transfer)\b", r"\bthe amount\b"],
    "event.account_id": [r"\b(?:source|sender|customer's own|own) account id\b", r"\baccount identifier\b"],
    "event.customer.id": [r"\bcustomer id\b", r"\bcustomer identifier\b"],
    "event.customer.segment": [r"\bcustomer segment\b", r"\bsegment of the customer\b", r"\bcustomer (?:is|belongs to) (?:a )?(?:student|salaried|business|elderly|expat family|general)\b"],
    "event.customer.age_band": [r"\bcustomer age band\b", r"\bage band\b", r"\bcustomer's age\b", r"\bcustomer aged? (?:18|26|36|46|60)\b"],
    "event.customer.account_age_days": [r"\baccount age\b", r"\bdays since (?:the )?account was opened\b", r"\bhow long (?:the )?account has been open\b", r"\baccount (?:is|has been) \d+ days old\b", r"\baccount (?:was )?opened \d+ days ago\b"],
    "event.customer.last_active_days": [r"\bdays since (?:the )?customer(?:'s)? last activity\b", r"\blast active days\b", r"\bdays inactive\b", r"\bcustomer (?:has not|hasn't|was not) (?:been )?active (?:for )?\d+ days?\b"],
    "event.customer.avg_monthly_out": [r"\baverage monthly (?:outgoing amount|outgoings|outflow|spending)\b", r"\bmonthly average outgoing\b"],
    "event.customer.home_geo": [r"\bcustomer's usual (?:city|district|location|place)\b", r"\bhome (?:city|district|geo)\b", r"\b(?:city|district) where (?:the )?customer lives\b"],
    "event.geo": [r"\b(?:transaction|payment|transfer|cash[- ]?out|login) location\b", r"\bplace where (?:the )?(?:event|payment|transfer|login) (?:was )?made\b", r"\bwhere (?:the )?(?:transfer|payment|cash[- ]?out|login) (?:was )?made\b"],
    "event.device_id": [r"\b(?:device used|current device|device id)\b", r"\bdevice used for (?:this )?(?:transfer|login|payment)\b"],
    "event.rail": [r"\b(?:transfer )?rail\b", r"\bpayment rail\b"],
    "event.memo": [r"\b(?:this )?(?:transfer|cash[- ]?out|payment)'s memo\b", r"\bcurrent memo\b"],
    "event.counterparty.account_id": [r"\bpayee account id\b", r"\bcounterparty account\b", r"\baccount id of (?:the )?payee\b"],
    "event.counterparty.bank": [r"\bpayee's bank\b", r"\bcounterparty bank\b"],
    "event.counterparty.name": [r"\bpayee name\b", r"\bcounterparty name\b"],
    "event.counterparty.first_seen": [r"\bdate (?:the customer )?first paid (?:this )?(?:payee|beneficiary)\b", r"\bfirst payment date (?:for|of) (?:this )?(?:payee|beneficiary)\b"],
    "event.agent_id": [r"\b(?:mfs )?agent id\b", r"\bagent who paid\b"],
    "event.card_id": [r"\bcard id\b", r"\bcard being used\b"],
    "event.merchant.id": [r"\bmerchant id\b", r"\bmerchant identifier\b"],
    "event.merchant.category": [r"\bmerchant category\b", r"\bwhat (?:the )?merchant sells\b"],
    "event.merchant.country": [r"\bmerchant country\b", r"\bcountry of (?:the )?merchant\b"],
    "event.entry_mode": [r"\bentry mode\b", r"\bhow (?:the )?card was used\b"],
    "event.biller_category": [r"\bbiller category\b", r"\btype of bill\b"],
    "event.source": [r"\bsalary source\b", r"\bwho paid (?:the )?salary\b"],
    "event.source_country": [r"\bremittance source country\b", r"\bcountry (?:the )?remittance came from\b"],
    "event.success": [r"\blogin success\b", r"\bwhether (?:the )?login (?:worked|succeeded)\b"],
    "event.old_device_id": [r"\b(?:old|previous) device id\b", r"\bdevice before (?:the )?change\b"],
    "event.new_device_id": [r"\bnew device id\b", r"\bdevice after (?:the )?change\b"],
    "event.method": [r"\bpassword reset method\b", r"\bmethod used to reset (?:the )?password\b"],
    "event.beneficiary.account_id": [r"\bbeneficiary account id\b", r"\baccount id of (?:the )?(?:new )?beneficiary\b"],
    "event.beneficiary.bank": [r"\bbeneficiary bank\b"],
    "event.beneficiary.name": [r"\bbeneficiary name\b"],
    "event.ref_seq": [r"\bsequence number of (?:the )?(?:earlier )?event (?:the )?verdict is about\b", r"\bverdict's reference sequence\b"],
    "event.verdict": [r"\banalyst verdict\b", r"\bverdict on (?:the )?(?:earlier )?event\b"],
}

# Additional alias patterns assembled for the features whose names are explicitly
# described in the companion keyword table.
ALIASES.update({
    "f.agents_90m": [r"\b(?:number of )?different (?:mfs )?agents?\b.{0,70}\b(?:cash[- ]?outs?|cash withdrawals?)\b.{0,50}\b90 minutes?\b"],
    "f.bills_20m": [r"\b(?:number of )?(?:earlier )?(?:bill payments?|bills)\b.{0,70}\b20 minutes?\b"],
    "f.card_30m": [r"\b(?:number of )?(?:earlier )?card payments?\b.{0,70}\b30 minutes?\b"],
    "f.card_cnt_5m": [r"\b(?:number of )?(?:earlier )?card payments?\b.{0,70}\b5 minutes?\b"],
    "f.card_count_10m": [r"\b(?:number of )?(?:earlier )?card payments?\b.{0,70}\b10 minutes?\b"],
    "f.card_max_120m": [r"\b(?:largest|highest|maximum|max(?:imum)? amount)\b.{0,90}\bcard payments?\b.{0,60}\b120 minutes?\b", r"\bcard payments?\b.{0,50}\b120 minutes?\b.{0,40}\b(?:largest|highest|maximum)\b"],
    "f.card_max_30m": [r"\b(?:largest|highest|maximum|max(?:imum)? amount)\b.{0,90}\bcard payments?\b.{0,60}\b30 minutes?\b", r"\bcard payments?\b.{0,50}\b30 minutes?\b.{0,40}\b(?:largest|highest|maximum)\b"],
    "f.card_txn_15m": [r"\b(?:number of )?(?:earlier )?card (?:payments?|transactions?)\b.{0,70}\b15 minutes?\b"],
    "f.cash_count_60m": [r"\b(?:number of )?(?:earlier )?(?:mfs )?cash[- ]?outs?\b.{0,80}\b(?:same )?customer\b.{0,60}\b60 minutes?\b", r"\b(?:number of )?(?:earlier )?(?:mfs )?cash[- ]?outs? by (?:this|the same) customer\b.{0,50}\b60 minutes?\b"],
    "f.cash_max_45m": [r"\b(?:largest|highest|maximum|max(?:imum)? amount)\b.{0,90}\b(?:mfs )?cash[- ]?outs?\b.{0,60}\b45 minutes?\b"],
    "f.cashouts_10m": [r"\b(?:number of )?(?:earlier )?(?:mfs )?cash[- ]?outs?\b.{0,70}\b10 minutes?\b"],
    "f.cp_senders_30m": [r"\b(?:number of )?(?:different )?(?:source )?accounts?\b.{0,80}\b(?:sent|sending|transferred)\b.{0,70}\b(?:same )?payee\b.{0,70}\b30 minutes?\b", r"\b(?:senders|accounts) to (?:the )?(?:same )?payee\b.{0,70}\b30 minutes?\b"],
    "f.cust_amt_60m": [r"\b(?:sum|total|combined amount|amount)\b.{0,100}\b(?:transfers?|logins?)\b.{0,70}\b(?:same )?customer\b.{0,70}\b60 minutes?\b"],
    "f.dev_big_60m": [r"\b(?:number|count) of (?:earlier )?(?:transfers?|mfs cash[- ]?outs?|cash[- ]?outs?)\b.{0,90}\b(?:same )?device\b.{0,60}\b(?:10000|10,000)\b.{0,60}\b60 minutes?\b", r"\b(?:10000|10,000) taka or more\b.{0,80}\b(?:same )?device\b.{0,80}\b60 minutes?\b"],
    "f.dev_fail_30m": [r"\b(?:number|count) of (?:earlier )?failed logins?\b.{0,80}\b(?:same )?device\b.{0,60}\b30 minutes?\b", r"\bfailed to log in\b.{0,80}\bdevice\b.{0,60}\b30 minutes?\b"],
    "f.dev_people_60m": [r"\b(?:number of )?different customers?\b.{0,100}\b(?:same )?device\b.{0,80}\b(?:logins?|transfers?)\b.{0,60}\b60 minutes?\b", r"\bcustomers? using (?:the )?(?:same )?device\b.{0,70}\b60 minutes?\b"],
    "f.devices_60m": [r"\b(?:number of )?different devices?\b.{0,80}\b(?:same )?customer\b.{0,70}\b(?:logins?|login attempts?)\b.{0,60}\b60 minutes?\b", r"\bdevices? used by (?:the )?(?:same )?customer\b.{0,70}\b60 minutes?\b"],
    "f.failed_25m": [r"\b(?:number of )?(?:earlier )?failed logins?\b.{0,80}\b(?:same )?customer\b.{0,60}\b25 minutes?\b"],
    "f.last_memo": [r"\b(?:memo|message) (?:on|from) (?:the )?(?:latest|most recent|last) (?:earlier )?transfer\b", r"\b(?:latest|most recent|last) (?:earlier )?transfer(?:'s)? memo\b"],
    "f.last_out_memo": [r"\b(?:memo|message) (?:on|from) (?:the )?(?:latest|most recent|last) (?:earlier )?(?:transfer|mfs cash[- ]?out|cash[- ]?out)\b", r"\b(?:latest|most recent|last) (?:earlier )?(?:outgoing payment|transfer|cash[- ]?out)(?:'s)? memo\b"],
    "f.last_reset_method": [r"\b(?:method|way) of (?:the )?(?:latest|most recent|last) (?:earlier )?password reset\b", r"\b(?:latest|most recent|last) password reset method\b"],
    "f.mins_since_device_change": [r"\bminutes? since (?:the )?(?:latest )?device change\b", r"\bdevice change (?:happened|occurred) \d+ minutes? ago\b"],
    "f.mins_since_fail": [r"\bminutes? since (?:the )?(?:latest )?failed login\b", r"\blast failed login\b.{0,40}\bminutes? ago\b"],
    "f.mins_since_login": [r"\bminutes? since (?:the )?(?:latest )?successful login\b", r"\blast successful login\b.{0,40}\bminutes? ago\b"],
    "f.mins_since_out": [r"\bminutes? since (?:the )?(?:latest )?(?:outgoing payment|transfer|mfs cash[- ]?out|card payment|bill payment)\b", r"\blast (?:outgoing payment|transfer|mfs cash[- ]?out|card payment|bill payment)\b.{0,40}\bminutes? ago\b"],
    "f.mins_since_reset": [r"\bminutes? since (?:the )?(?:latest )?password reset\b", r"\blast password reset\b.{0,40}\bminutes? ago\b"],
    "f.mins_since_sim_swap": [r"\bminutes? since (?:the )?(?:latest )?sim (?:card )?swap\b", r"\bsim (?:card )?(?:was )?swapped \d+ minutes? ago\b", r"\bsim swap (?:happened|occurred) \d+ minutes? ago\b"],
    "f.new_device": [r"\b(?:new device|device id) from (?:the )?(?:latest|most recent|last) device change\b", r"\bnew device (?:in|from) (?:the )?(?:latest|most recent|last) device change\b"],
    "f.out_cnt_60m": [r"\b(?:number|count) of (?:earlier )?(?:outgoing payments?|outflows|transfers?, mfs cash[- ]?outs?, card payments? and bill payments?)\b.{0,100}\b60 minutes?\b"],
    "f.out_new_sum_90m": [r"\b(?:sum|total)(?: amount)?\b.{0,100}\b(?:earlier )?transfers?\b.{0,70}\b(?:new payees?|never paid before|first[- ]time payees?)\b.{0,70}\b90 minutes?\b", r"\bnew payees?\b.{0,80}\b(?:sum|total)\b.{0,80}\b90 minutes?\b"],
    "f.out_sum_30m_inc": [r"\b(?:sum|total)(?: amount)?\b.{0,100}\b(?:outgoing payments?|outflows|transfers?)\b.{0,90}\b30 minutes?\b.{0,50}\b(?:including|counts? this|current)\b", r"\b(?:including|counts? this|current) (?:payment|event|transaction)\b.{0,100}\b(?:sum|total)\b.{0,80}\b30 minutes?\b"],
    "f.payers_60m": [r"\b(?:number of )?different (?:source )?accounts?\b.{0,80}\b(?:transfers?|payments?)\b.{0,60}\b(?:same )?payee\b.{0,70}\b60 minutes?\b", r"\bnumber of distinct senders\b.{0,80}\bpayee\b.{0,70}\b60 minutes?\b"],
    "f.senders_15m": [r"\b(?:number of )?different (?:source )?accounts?\b.{0,80}\b(?:transfers?|payments?)\b.{0,60}\b(?:same )?payee\b.{0,70}\b15 minutes?\b.{0,50}\b(?:including|counts? this|current)\b", r"\b(?:including|counts? this|current) (?:transfer|event)\b.{0,100}\b(?:different )?senders?\b.{0,60}\b15 minutes?\b"],
    "f.senders_to_cp_60m": [r"\b(?:number of )?different (?:source )?accounts?\b.{0,80}\b(?:transfers?|payments?)\b.{0,60}\b(?:same )?payee\b.{0,70}\b60 minutes?\b.{0,50}\b(?:including|counts? this|current)\b", r"\b(?:including|counts? this|current) (?:transfer|event)\b.{0,100}\b(?:different )?senders?\b.{0,60}\b60 minutes?\b"],
    "f.small_card_10m": [r"\b(?:number of )?(?:earlier )?(?:small )?card payments?\b.{0,100}\b(?:100|one hundred)\b.{0,70}\b10 minutes?\b", r"\bcard payments? (?:of|for) 100 taka or less\b.{0,80}\b10 minutes?\b"],
    "f.tr_max_60m": [r"\b(?:largest|highest|maximum|max(?:imum)? amount)\b.{0,90}\b(?:earlier )?transfers?\b.{0,60}\b60 minutes?\b", r"\btransfers?\b.{0,60}\b60 minutes?\b.{0,40}\b(?:largest|highest|maximum)\b"],
})

# Generate the windowed families.
for _n in (20, 30, 45, 60):
    ALIASES[f"f.failed_logins_{_n}m"] = [
        rf"\b(?:number of )?(?:earlier )?(?:failed logins?|failed attempts? to log in|times? (?:the )?customer (?:has )?failed to log in)\b.{{0,100}}\b{_n} minutes?\b",
        rf"\bfailed to log in\b.{{0,90}}\b{_n} minutes?\b",
    ]
for _n in (10, 15, 20, 25, 30):
    ALIASES[f"f.out_count_{_n}m"] = [
        rf"\b(?:number|count) of (?:earlier )?(?:outgoing payments?|outflows|transfers?, mfs cash[- ]?outs?, card payments? and bill payments?)\b.{{0,110}}\b{_n} minutes?\b",
        rf"\b(?:sent|made|processed) \d+ or more (?:earlier )?outgoing payments?\b.{{0,100}}\b{_n} minutes?\b",
        rf"\boutgoing payments?\b.{{0,100}}\b{_n} minutes?\b",
    ]
for _n in (15, 30, 60, 90):
    ALIASES[f"f.out_sum_{_n}m"] = [
        rf"\b(?:sum|total)(?: amount)?\b.{{0,100}}\b(?:earlier )?(?:outgoing payments?|outflows|transfers?)\b.{{0,100}}\b{_n} minutes?\b",
        rf"\b(?:earlier )?(?:outgoing payments?|outflows)\b.{{0,100}}\b(?:sum|total)\b.{{0,100}}\b{_n} minutes?\b",
    ]

# Regexes used only to identify the fact named in an atom. They are compiled on demand.
def _window(s: str) -> int | None:
    patterns = [r"\b(\d+)\s+minutes?\s+(?:before|prior|earlier|preceding|leading up to)\b", r"\b(?:last|past|previous)\s+(\d+)\s+minutes?\b"]
    vals = []
    for p in patterns:
        vals.extend(int(m.group(1)) for m in re.finditer(p, s))
    return vals[-1] if vals else None


def infer_feature(atom: str) -> str | None:
    t = _strip_parens(_norm(atom))
    w = _window(t)
    has_count = bool(re.search(r"\b(?:number|count|times|how many|distinct|different)\b", t))
    has_sum = bool(re.search(r"\b(?:sum|total|combined amount|amount spent|amount of money)\b", t))
    has_max = bool(re.search(r"\b(?:largest|highest|maximum|max(?:imum)? amount)\b", t))
    current = bool(re.search(r"\b(?:including|counts? this|current (?:event|payment|transaction|transfer)|this (?:event|payment|transaction|transfer) also counts|current (?:event|payment|transaction|transfer) counts)\b", t))

    # Time-since features ("X minutes ago or less" and "minutes since ...").
    if re.search(r"\bsim (?:card )?(?:swap|swapped)", t) and re.search(r"\bminutes? (?:ago|since)\b", t):
        return "f.mins_since_sim_swap"
    if re.search(r"\bdevice change", t) and re.search(r"\bminutes? (?:ago|since)\b", t):
        return "f.mins_since_device_change"
    if re.search(r"\bfailed (?:login|log in|attempt)", t) and re.search(r"\bminutes? (?:ago|since)\b", t) and not re.search(r"\bin (?:the )?\d+ minutes?\b", t):
        return "f.mins_since_fail"
    if re.search(r"\bsuccessful login", t) and re.search(r"\bminutes? (?:ago|since)\b", t):
        return "f.mins_since_login"
    if re.search(r"\bpassword reset", t) and re.search(r"\bminutes? (?:ago|since)\b", t):
        return "f.mins_since_reset"
    if re.search(r"\b(?:outgoing payment|transfer|mfs cash[- ]?out|cash[- ]?out|card payment|bill payment)", t) and re.search(r"\bminutes? (?:ago|since)\b", t) and re.search(r"\bsince|latest|last", t):
        return "f.mins_since_out"
    if re.search(r"\b(?:minutes since|how many minutes since)\b", t) and re.search(r"\bbeneficiar(?:y|ies)|payee\b", t):
        return "counterparty.mins_since_beneficiary_add"

    # Last-value features.
    if re.search(r"\b(?:latest|most recent|last)\b", t) and re.search(r"\bmemo|message\b", t):
        if re.search(r"\b(?:mfs cash[- ]?out|cash[- ]?out|outgoing payment)\b", t):
            return "f.last_out_memo"
        if re.search(r"\btransfer\b", t):
            return "f.last_memo"
    if re.search(r"\b(?:latest|most recent|last)\b", t) and re.search(r"\bpassword reset\b", t) and re.search(r"\bmethod|way\b", t):
        return "f.last_reset_method"
    if re.search(r"\b(?:latest|most recent|last)\b", t) and re.search(r"\bdevice change\b", t) and re.search(r"\bnew device\b", t):
        return "f.new_device"

    # Login failure features.
    if re.search(r"\bfailed (?:to log in|login|logins|login attempts|attempts to log in)", t):
        if re.search(r"\bsame device\b", t) or re.search(r"\bdevice\b.{0,30}\bfailed", t):
            return "f.dev_fail_30m"
        if w == 25:
            return "f.failed_25m"
        if w in (20, 30, 45, 60):
            return f"f.failed_logins_{w}m"

    # Distinct agents, bills, card, and cash-out features.
    if re.search(r"\b(?:different|distinct) (?:mfs )?agents?\b", t) and re.search(r"\bcash[- ]?outs?", t):
        return "f.agents_90m"
    if re.search(r"\b(?:bill payments?|bills)\b", t) and w == 20 and has_count:
        return "f.bills_20m"
    if re.search(r"\bcard\b", t) and re.search(r"\b(?:payments?|transactions?)\b", t):
        if (re.search(r"\b100\b.{0,30}\b(?:or less|at most|no more than)\b", t)
                or re.search(r"\b(?:at most|no more than)\s+100\b", t)
                or re.search(r"\bsmall card", t)):
            return "f.small_card_10m"
        if has_max:
            if w == 120:
                return "f.card_max_120m"
            if w == 30:
                return "f.card_max_30m"
        if has_count:
            return {5: "f.card_cnt_5m", 10: "f.card_count_10m", 15: "f.card_txn_15m", 30: "f.card_30m"}.get(w)
    if re.search(r"\b(?:mfs )?cash[- ]?outs?\b", t):
        if has_max and w == 45:
            return "f.cash_max_45m"
        if has_count and w == 60 and re.search(r"\bcustomer\b", t):
            return "f.cash_count_60m"
        if has_count and w == 10:
            return "f.cashouts_10m"

    # Payee/sender history features.
    if re.search(r"\b(?:payee|beneficiary|counterparty)\b", t) and re.search(r"\b(?:different|distinct|number of)\b", t) and re.search(r"\b(?:accounts?|senders?|payers?)\b", t):
        if w == 30:
            return "f.cp_senders_30m"
        if w == 15 and current:
            return "f.senders_15m"
        if w == 60 and current:
            return "f.senders_to_cp_60m"
        if w == 60:
            return "f.payers_60m"

    # Device/customer interaction features.
    if re.search(r"\bdevices?\b", t) and w == 60:
        if re.search(r"\b(?:10000|10,000)\b", t) and re.search(r"\b(?:transfers?|cash[- ]?outs?)\b", t):
            return "f.dev_big_60m"
        if re.search(r"\b(?:logins?|login attempts?)\b", t) and re.search(r"\b(?:failed|unsuccessful|success equals false)\b", t) and w == 30:
            return "f.dev_fail_30m"
        if re.search(r"\b(?:different|distinct) customers?\b", t) or re.search(r"\bcustomers? (?:used|using|shared) (?:the )?device\b", t):
            return "f.dev_people_60m"
        if re.search(r"\b(?:different|distinct) devices?\b", t) or re.search(r"\bdevices? used by (?:the )?(?:same )?customer\b", t):
            return "f.devices_60m"

    # Outgoing account flow features.
    outflow = bool(re.search(r"\b(?:outgoing payments?|outflows|money sent|payments sent|transfers?, mfs cash[- ]?outs?, card payments?,? and bill payments?)\b", t))
    if re.search(r"\bnew payee|never paid (?:this )?payee|first[- ]time payee", t) and w == 90 and has_sum:
        return "f.out_new_sum_90m"
    if outflow:
        if has_sum:
            if w == 30 and current:
                return "f.out_sum_30m_inc"
            if w in (15, 30, 60, 90):
                return f"f.out_sum_{w}m"
        if has_count:
            if w == 60:
                return "f.out_cnt_60m"
            if w in (10, 15, 20, 25, 30):
                return f"f.out_count_{w}m"
    if re.search(r"\b(?:earlier )?transfers?\b", t) and has_max and w == 60:
        return "f.tr_max_60m"
    if re.search(r"\b(?:transfers?|logins?)\b", t) and has_sum and w == 60 and re.search(r"\bcustomer\b", t):
        return "f.cust_amt_60m"
    return None


def _fact_in_atom(atom: str) -> str | None:
    t = _strip_parens(_norm(atom))
    inferred = infer_feature(t)
    if inferred:
        return inferred
    matches: list[tuple[int, int, str]] = []
    for fact, patterns in ALIASES.items():
        for p in patterns:
            try:
                for m in re.finditer(p, t, flags=re.IGNORECASE):
                    matches.append((m.end() - m.start(), -m.start(), fact))
            except re.error:
                continue
    # Explicit semantic phrases not expressed as a bare table heading.
    if re.search(r"\bpayee\b", t) and re.search(r"\bnever paid\b|\bnew payee\b|\bfirst[- ]time payee\b", t):
        matches.append((100, 0, "counterparty.is_new"))
    if re.search(r"\bsim (?:card )?(?:was )?swapp", t) and re.search(r"\bminutes? ago\b", t):
        matches.append((100, 0, "f.mins_since_sim_swap"))
    if re.search(r"\b(?:home geo|home city|home location)\b", t) and re.search(r"\b(?:same|match|exactly|at home)\b", t):
        matches.append((80, 0, "txn.geo_is_home"))
    if re.search(r"\b(?:successful|succeeded|worked) login\b", t) or re.search(r"\blogin (?:succeeded|worked)\b", t):
        matches.append((50, 0, "event.success"))
    if re.search(r"\bfailed login\b|\blogin failed\b", t) and re.search(r"\b(?:is|equals|equal to)\s+(?:false|unsuccessful)\b", t):
        matches.append((50, 0, "event.success"))
    if re.search(r"\b(?:incoming remittance|remittance from abroad)\b", t):
        matches.append((30, 0, "event.type"))
    if re.search(r"\bsalary credit\b|\bsalary payment\b", t):
        matches.append((30, 0, "event.type"))
    if re.search(r"\b(?:this|the) transfer\b", t) and re.search(r"\b(?:over|via|using|sent by)\s+(?:npsb|beftn|rtgs|internal)\b", t):
        matches.append((60, 0, "event.rail"))
    if re.search(r"\b(?:customer )?segment\b", t) or (re.search(r"\bcustomer\b", t) and re.search(r"\b(?:student|salaried|business|elderly|expat family|general) customers?\b", t)):
        matches.append((75, 0, "event.customer.segment"))
    if re.search(r"\b(?:customer|person) (?:is )?(?:aged|age(?:d)?|between)\b", t) or re.search(r"\baged? (?:18|26|36|46|60)(?:\s*[-–]|\s+or more|\s+and older|\s*\+)", t):
        matches.append((75, 0, "event.customer.age_band"))
    if re.search(r"\b(?:usual|home) (?:city|district|location)\b", t) and re.search(r"\b(?:customer|they|their)\b", t):
        matches.append((65, 0, "event.customer.home_geo"))
    if re.search(r"\b(?:where|location|city)\b", t) and re.search(r"\b(?:transfer|payment|cash[- ]?out|login)\b", t) and re.search(r"\b(?:made|occurred|happened)\b", t):
        matches.append((55, 0, "event.geo"))
    if re.search(r"\b(?:this|the current) event (?:is|was) (?:a )?(?:transfer|login|sim swap|device change|password reset|beneficiary add|mfs cash[- ]?out|card payment|bill payment|salary credit|incoming remittance)\b", t):
        matches.append((60, 0, "event.type"))
    if not matches:
        return None
    matches.sort(reverse=True)
    return matches[0][2]


def _value_from_text(s: str, expected: str | None = None) -> Any:
    s = s.strip()
    if not s:
        return None
    qm = re.search(r'"([^"]*)"', s)
    if qm:
        return qm.group(1)
    if re.search(r"\btrue\b", s):
        return True
    if re.search(r"\bfalse\b", s):
        return False
    if re.search(r"\bnull\b", s):
        return None
    if re.search(r"\bnone\b", s):
        return None
    if expected == "event.customer.age_band":
        if re.search(r"\b60\s*(?:or more|and older|and above|plus)\b|\b60\+", s):
            return "60+"
        m = re.search(r"\b(18|26|36|46)\s*[-–]\s*(25|35|45|59)\b", s)
        if m:
            return f"{m.group(1)}-{m.group(2)}"
    # A numeric threshold is always an integer in this rule language.
    nm = re.search(r"(?<![\w])(-?\d[\d,]*)(?![\w])", s)
    if nm:
        try:
            return int(nm.group(1).replace(",", ""))
        except ValueError:
            pass
    # Enum values, including the age-band wording used by the desk.
    u = s.upper()
    for token in ("NPSB", "BEFTN", "RTGS", "INTERNAL", "STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL", "ONLINE", "POS", "FRAUD", "LEGIT", "BD"):
        if re.search(r"\b" + re.escape(token) + r"\b", u):
            return token
    if expected == "event.type":
        for typ in EVENT_TYPES:
            if typ.lower().replace("_", " ") in s:
                return typ
        for name, typ in [("login", "LOGIN"), ("transfer", "TRANSFER"), ("card payment", "CARD_TXN"), ("bill payment", "BILL_PAY"), ("cash-out", "MFS_CASHOUT"), ("cash out", "MFS_CASHOUT"), ("device change", "DEVICE_CHANGE"), ("password reset", "PASSWORD_RESET"), ("sim swap", "SIM_SWAP"), ("beneficiary add", "BENEFICIARY_ADD")]:
            if name in s:
                return typ
    if expected == "event.customer.segment":
        for name, value in [("expat family", "EXPAT_FAMILY"), ("student", "STUDENT"), ("salaried", "SALARIED"), ("business", "BUSINESS"), ("elderly", "ELDERLY"), ("general", "GENERAL")]:
            if name in s:
                return value
    if expected == "event.customer.age_band":
        if re.search(r"\b60\s*(?:or more|and older|and above|plus)\b", s):
            return "60+"
        m = re.search(r"\b(18|26|36|46)\s*[-–]\s*(25|35|45|59)\b", s)
        if m:
            return f"{m.group(1)}-{m.group(2)}"
    if expected == "event.entry_mode":
        if "online" in s:
            return "ONLINE"
        if "point of sale" in s or re.search(r"\bpos\b", s):
            return "POS"
    if expected == "event.verdict":
        if "fraud" in s:
            return "FRAUD"
        if "legit" in s or "legitimate" in s:
            return "LEGIT"
    # If no quotes and no enum/numeric, retain the cleaned phrase only for facts
    # whose values are open strings. Explicit quoted values are preferred by spec.
    return None


def _comparison(atom: str, fact: str | None) -> tuple[str, Any]:
    t = _norm(atom)
    # The age-band keyword is an enum string: "aged 60 or more" means the
    # published value "60+", not a numeric comparison.
    if fact == "event.customer.age_band":
        v_age = _value_from_text(atom, fact)
        if v_age is not None:
            return "eq", v_age
    # Protect ordered list/value syntax before the looser comparisons below.
    if re.search(r"\bis missing or null\b", t):
        return "is_missing", None
    if re.search(r"\bcontains any of these\b|\bcontains any of\b", t):
        values = re.findall(r'"([^"]*)"', atom)
        if not values:
            tail = re.split(r"\bcontains any of(?: these)?\b", t, maxsplit=1)[-1]
            values = [x.strip().strip(' .,:;') for x in re.split(r",|\bor\b|\band\b", tail) if x.strip()]
        return "contains_any", values
    if re.search(r"\bis one of\b|\bone of an empty list\b", t):
        values = re.findall(r'"([^"]*)"', atom)
        if not values:
            tail = re.split(r"\bis one of(?: these)?\b", t, maxsplit=1)[-1]
            values = [] if "empty list" in tail else [x.strip().strip(' .,:;') for x in re.split(r",|\bor\b|\band\b", tail) if x.strip()]
        return "in", values
    if re.search(r"\bis none of\b|\bnone of these\b", t):
        values = re.findall(r'"([^"]*)"', atom)
        if not values:
            tail = re.split(r"\bis none of(?: these)?\b", t, maxsplit=1)[-1]
            values = [x.strip().strip(' .,:;') for x in re.split(r",|\bor\b|\band\b", tail) if x.strip()]
        return "not_in", values
    # Not-equal forms precede the simpler equality patterns.
    m = re.search(r"\b(?:is not equal to|is something other than|does not equal|is different from)\s+(.+)$", t)
    if m:
        v = _value_from_text(atom[m.start(1):], fact)
        return "neq", v
    # Bounded numeric prose. Handle the SIM-swap idiom where the value is followed
    # by "minutes ago" before the boundary phrase.
    for pattern, op in [
        (r"\b(-?\d[\d,]*)\s+minutes?\s+ago\s+or\s+less\b", "lte"),
        (r"\b(-?\d[\d,]*)\s+minutes?\s+ago\s+or\s+more\b", "gte"),
        (r"\b(-?\d[\d,]*)\s*(?:taka\s+)?or\s+more\b", "gte"),
        (r"\b(-?\d[\d,]*)\s*(?:taka\s+)?or\s+less\b", "lte"),
        (r"\bat least\s+(-?\d[\d,]*)\b", "gte"),
        (r"\bno more than\s+(-?\d[\d,]*)\b", "lte"),
        (r"\bat most\s+(-?\d[\d,]*)\b", "lte"),
        (r"\bmore than\s+(-?\d[\d,]*)\b", "gt"),
        (r"\bless than\s+(-?\d[\d,]*)\b", "lt"),
        (r"\bgreater than\s+(-?\d[\d,]*)\b", "gt"),
        (r"\bgreater than or equal to\s+(-?\d[\d,]*)\b", "gte"),
        (r"\bless than or equal to\s+(-?\d[\d,]*)\b", "lte"),
    ]:
        m = re.search(pattern, t)
        if m:
            return op, int(m.group(1).replace(",", ""))
    # Equality and direct string/enum values.
    for pattern in (r"\b(?:is|equals|equal to)\s+(?:exactly\s+)?(.+)$", r"\bexactly\s+(.+)$"):
        m = re.search(pattern, t)
        if m:
            v = _value_from_text(atom[m.start(1):], fact)
            if v is not None or re.search(r"\bnull\b", m.group(1)):
                return "eq", v
    # Implicit boolean meanings spoken by the desk.
    if fact in BOOL_FACTS:
        if fact == "counterparty.is_new":
            if re.search(r"\bnever paid\b|\bnew payee\b|\bfirst[- ]time payee\b", t):
                return "eq", True
            if re.search(r"\b(?:already|previously|before) paid\b|\bexisting payee\b|\bnot new\b", t):
                return "eq", False
        if fact == "counterparty.confirmed_fraud":
            if re.search(r"\bconfirmed\b|\bknown fraudster\b", t):
                return "eq", True
            if re.search(r"\bnot confirmed\b|\bnot a known fraudster\b", t):
                return "eq", False
        if fact == "txn.geo_is_home":
            if re.search(r"\b(?:at|matches|same as) (?:the )?(?:customer's|their) home\b|\bhome location match\b", t):
                return "eq", True
            if re.search(r"\bnot (?:at|the same as) (?:the )?(?:customer's|their) home\b|\baway from home\b", t):
                return "eq", False
        if fact == "event.success":
            if re.search(r"\b(?:successful|succeeded|worked) login\b|\blogin (?:succeeded|worked)\b", t):
                return "eq", True
            if re.search(r"\bfailed login\b|\blogin failed\b|\bunsuccessful login\b", t):
                return "eq", False
    # Published enum names and exact values often follow a noun without "is".
    v = _value_from_text(atom, fact)
    if v is not None:
        if fact == "event.type" or fact in {"event.customer.segment", "event.customer.age_band", "event.rail", "event.entry_mode", "event.verdict"}:
            return "eq", v
    # A condition mentioning an unlisted phrase compiles to a missing fact. An
    # explicit missing test remains meaningful; other operators will be false.
    # Fall back to a neutral equality so the rule remains a valid compiled rule.
    return "eq", None


def _strip_examples_and_preambles(s: str) -> str:
    t = _strip_parens(_norm(s))
    # The four event classes are explanatory text in the published name for an
    # outgoing payment feature, not boolean branches.
    t = re.sub(r"\btransfers?,\s*mfs cash[- ]?outs?,\s*card payments?,?\s*(?:or|and)\s*bill payments?\b", "outgoing payments", t)
    t = re.sub(r"\btransfers?\s*(?:,|and|or)\s*logins?\b", "transfers logins", t)
    t = re.sub(r"\b(?:all of these|any one of these|both of these|both of those|both)\s*:?", " ", t)
    t = re.sub(r"\b(?:one|two|three|four|five|six) things (?:come together|are true|are met|happen)\s*:?", " ", t)
    t = re.sub(r"\b(?:all|any) of the following\s*:?", " ", t)
    t = re.sub(r"\bon top of (?:both|all) of (?:them|those)\s*:?", " ", t)
    t = re.sub(r"\bon top of (?:both|all)\s*:?", " ", t)
    t = re.sub(r"\b(?:either|both)\b", " ", t)
    t = re.sub(r"\b(?:conditions?|things?) (?:are|is) (?:met|true)\b", " ", t)
    return " ".join(t.split())


def _split_top(text: str, want: str) -> list[str]:
    """Split at boolean connectors outside quotes; comparison/list 'or' is protected."""
    t = text
    # Protect standard comparison phrases and list operators from the boolean scan.
    protect_patterns = [
        r"\b-?\d[\d,]*(?:\s+taka)?\s+or\s+(?:more|less)\b",
        r"\b-?\d+\s+minutes?\s+ago\s+or\s+(?:more|less)\b",
        r"\bis missing or null\b",
    ]
    protected: list[tuple[int, int]] = []
    for p in protect_patterns:
        for m in re.finditer(p, t):
            protected.append((m.start(), m.end()))
    def is_protected(i: int) -> bool:
        return any(a <= i < b for a, b in protected)
    parts: list[str] = []
    last = 0
    quoted = False
    i = 0
    while i < len(t):
        if t[i] == '"':
            quoted = not quoted
            i += 1
            continue
        if quoted or is_protected(i):
            i += 1
            continue
        m = re.match(r"\b(and|or)\b", t[i:])
        if m:
            op = m.group(1)
            if op == want:
                parts.append(t[last:i].strip(" ,;:"))
                last = i + len(op)
                i = last
                continue
            i += len(m.group(0))
            continue
        i += 1
    if not parts:
        return [text.strip(" ,;:")]
    parts.append(t[last:].strip(" ,;:"))
    return [p for p in parts if p]


def _split_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quoted = False
    for i, ch in enumerate(text):
        if ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            parts.append(text[start:i].strip(" ,;:"))
            start = i + 1
    parts.append(text[start:].strip(" ,;:"))
    return [p for p in parts if p]


def _parse_expr(raw: str, depth: int = 0) -> dict[str, Any]:
    if depth > 8:
        return {"fact": "__unknown__", "op": "eq", "value": None}
    s = _strip_examples_and_preambles(raw)
    s = re.sub(r",\s*and\b", " and ", s)
    s = s.strip(" ,;:")
    if not s:
        return {"all": []}
    if re.search(r"\ball of an empty list of conditions\b", s):
        return {"all": []}
    if re.search(r"\bany one of an empty list of conditions\b|\bone of an empty list of conditions\b", s):
        return {"any": []}
    if re.search(r"\bit is not the case that\b", s):
        s = re.sub(r"^.*?\bit is not the case that\b", "", s, count=1).strip()
        return {"not": _parse_expr(s, depth + 1)}

    # Explicit either/or grouping, including the common nested form
    # "A and on top of both of those either B or C".
    em = re.search(r"\beither\b", _norm(raw))
    if em:
        t = _strip_parens(_norm(raw))
        e = re.search(r"\beither\b", t)
        if e:
            prefix = t[:e.start()].strip(" ,;:")
            tail = t[e.end():].strip(" ,;:")
            # remove verbal scaffolding preceding either; it is not a condition
            prefix = re.sub(r"\bon top of (?:both|all) of (?:them|those)\b", "", prefix).strip(" ,;:")
            prefix = re.sub(r"\bon top of (?:both|all)\b", "", prefix).strip(" ,;:")
            ors = _split_top(tail, "or")
            if len(ors) >= 2:
                group = {"any": [_parse_expr(x, depth + 1) for x in ors]}
                if prefix:
                    # The usual precondition phrase ends in a conjunction marker.
                    prefix = re.sub(r"\band\s*$", "", prefix).strip(" ,;:")
                    if prefix:
                        return {"all": [_parse_expr(prefix, depth + 1), group]}
                return group

    # Spoken lists use commas without a final connector as well as commas before
    # "and". The desk marks such lists explicitly ("three things", "all of these",
    # etc.); ordinary comma clauses are also safe to join when each side names a
    # different table fact. Quoted list values are kept intact.
    comma_parts = _split_commas(s)
    force_any = bool(re.search(r"\bany one of these\b|(?<!contains )\bany of these\b|\bany of the following\b", _norm(raw)))
    force_all = bool(re.search(r"\b(?:all of these|both of these|both of those|three things|two things|four things|five things|all of the following)\b", _norm(raw)))
    if len(comma_parts) > 1 and (force_any or force_all or all(_fact_in_atom(p) for p in comma_parts)):
        key = "any" if force_any else "all"
        return {key: [_parse_expr(p, depth + 1) for p in comma_parts]}

    # Standard grammar: AND binds more tightly than OR. Bare mixed "A and B or C"
    # is disallowed by the rulebook; explicit either/or was handled above.
    ors = _split_top(s, "or")
    if len(ors) > 1:
        return {"any": [_parse_expr(x, depth + 1) for x in ors]}
    ands = _split_top(s, "and")
    if len(ands) > 1:
        return {"all": [_parse_expr(x, depth + 1) for x in ands]}

    fact = _fact_in_atom(s)
    op, value = _comparison(s, fact)
    if not fact:
        # An intentionally undefined keyword is a missing fact, not a compile
        # failure. Its exact spelling cannot affect the result.
        fact = "__unknown__"
    return {"fact": fact, "op": op, "value": value}


def compile_text(text: str) -> dict[str, Any]:
    """Compile one spoken rule to condition/outcome/stop."""
    outcome = _outcome(text)
    condition = _condition_text(text)
    when = _parse_expr(condition)
    return {"when": when, "then": {"decision": outcome["decision"], "reason": outcome["reason"], "freeze": outcome["freeze"]}, "stop": outcome["stop"]}


def compile_ruleset(ruleset: dict[str, Any] | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return priority-sorted compiled rules and the default action."""
    if not ruleset:
        return [], {"decision": "APPROVE", "reason": "NONE"}
    default = ruleset.get("default") or {"decision": "APPROVE", "reason": "NONE"}
    compiled: list[dict[str, Any]] = []
    for rule in ruleset.get("rules", []):
        text = rule.get("text", "")
        parsed = compile_text(text)
        compiled.append({
            "id": rule.get("id", ""),
            "priority": rule.get("priority", 0),
            "enabled": rule.get("enabled", False),
            **parsed,
        })
    compiled.sort(key=lambda r: (r["priority"], r["id"]))
    return compiled, {"decision": default.get("decision", "APPROVE"), "reason": default.get("reason", "NONE")}


def referenced_rule_facts(compiled: list[dict[str, Any]]) -> set[str]:
    """Facts the enabled rules read; event.* facts are evaluated but not echoed."""
    result: set[str] = set()
    def walk(node: Any) -> None:
        if not isinstance(node, dict):
            return
        if "fact" in node:
            f = node["fact"]
            if f in ALL_KNOWN_FACTS:
                result.add(f)
        for k in ("all", "any"):
            for child in node.get(k, []):
                walk(child)
        if "not" in node:
            walk(node["not"])
    for rule in compiled:
        if rule.get("enabled"):
            walk(rule.get("when"))
    return result
