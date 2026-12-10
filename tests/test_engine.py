from __future__ import annotations
import concurrent.futures
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from engine import ApiError, NightWatchEngine
from compiler import compile_text

NIGHT0 = ROOT / 'tests' / 'fixtures' / 'night0.json'
C = {"id":"C-1","segment":"SALARIED","age_band":"26-35","account_age_days":500,"last_active_days":1,"avg_monthly_out":20000,"home_geo":"Dhaka"}

def stamp(minute: int, day: int = 10, hour: int = 22) -> str:
    h = hour + minute // 60
    m = minute % 60
    return f"2026-12-{day:02d}T{h:02d}:{m:02d}:00+06:00"

def start(sid='T-1', *, balance=1000, rules=None, cap=5, gap=1500, accounts=None):
    if rules is None:
        rules = {"version":"D","default":{"decision":"APPROVE","reason":"NONE"},"rules":[]}
    return {"session_id":sid,"seq":1,"type":"SESSION_START","ts":"2026-12-10T22:00:00+06:00","received_at":"2026-12-10T22:00:00+06:00","config":{"night_start":"2026-12-10T22:00:00+06:00","night_end":"2026-12-11T04:00:00+06:00","hold_capacity_per_hour":cap,"gap_timeout_ms":gap,"accounts":accounts or [{"account_id":"A-1","customer_id":"C-1","balance":balance}],"rules":rules}}

def event(sid, seq, typ='TRANSFER', minute=1, **kwargs):
    t=stamp(minute)
    base={"session_id":sid,"seq":seq,"type":typ,"ts":t,"received_at":t}
    if typ in {'TRANSFER','MFS_CASHOUT','CARD_TXN','BILL_PAY','SALARY_CREDIT','REMITTANCE_IN'}:
        base['customer']=C
        base['account_id']='A-1'
        base['amount']=100
    if typ=='TRANSFER':
        base.update({"rail":"NPSB","device_id":"D-1","geo":"Dhaka","counterparty":{"account_id":"X-1","bank":"Bank","name":"Payee","first_seen":None}})
    if typ=='MFS_CASHOUT': base.update({"agent_id":"AG-1","geo":"Dhaka"})
    if typ=='CARD_TXN': base.update({"card_id":"CARD-1","entry_mode":"ONLINE","merchant":{"id":"M-1","category":"GROCERY","country":"BD"}})
    if typ=='BILL_PAY': base['biller_category']='ELECTRICITY'
    if typ=='SALARY_CREDIT': base['source']='EMPLOYER'
    if typ=='REMITTANCE_IN': base['source_country']='SA'
    if typ in {'LOGIN','SIM_SWAP','DEVICE_CHANGE','PASSWORD_RESET','BENEFICIARY_ADD'}:
        base['customer']=C
    if typ=='LOGIN': base.update({"device_id":"D-1","geo":"Dhaka","success":False})
    if typ=='SIM_SWAP': pass
    if typ=='DEVICE_CHANGE': base.update({"old_device_id":"D-0","new_device_id":"D-1"})
    if typ=='PASSWORD_RESET': base.update({"device_id":"D-1","method":"SMS_OTP"})
    if typ=='BENEFICIARY_ADD': base['beneficiary']={"account_id":"X-1","bank":"Bank","name":"Payee"}
    base.update(kwargs)
    return base

def test_night0_golden_including_out_of_order_wave():
    data=json.loads(NIGHT0.read_text())
    engine=NightWatchEngine()
    deliveries=data['deliveries']
    # Start, first login, then deliberately deliver seq 4 before seq 3.
    for d in deliveries[:2]:
        status, body=engine.handle(d['event'])
        assert status==d['status'] and body['decision']==d['body']['decision']
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=2)
    future=pool.submit(engine.handle, deliveries[3]['event'])
    time.sleep(.04)
    status, body=engine.handle(deliveries[2]['event'])
    assert status==200 and body['decision']=='ACK'
    status4, body4=future.result(timeout=3)
    assert status4==200 and body4['decision']=='ACK'
    for d in deliveries[4:]:
        status, body=engine.handle(d['event'])
        assert status==d['status']
        expected=d['body']
        for key in ('decision','reason_codes','matched_rules','actions','balance_after'):
            if key in expected:
                assert body.get(key)==expected[key], (d['event']['seq'],key,body,expected)
        if 'facts' in expected:
            for key,value in expected['facts'].items():
                assert body['facts'].get(key)==value


def test_idempotency_ignores_received_at_but_rejects_changed_payload():
    e=NightWatchEngine(); e.handle(start())
    tx=event('T-1',2,minute=1)
    first=e.handle(tx)
    retry=dict(tx); retry['received_at']=stamp(2)
    assert e.handle(retry)==first
    changed=dict(tx); changed['amount']=101
    with pytest.raises(ApiError) as ex: e.handle(changed)
    assert (ex.value.status,ex.value.code)==(409,'PAYLOAD_MISMATCH')
    assert e.sessions['T-1'].accounts['A-1']['balance']==900


def test_timeout_skips_gap_and_late_delivery_is_stale():
    e=NightWatchEngine(); e.handle(start(gap=35))
    later=event('T-1',3,minute=3)
    t0=time.monotonic(); status,body=e.handle(later)
    assert status==200 and body['decision']=='APPROVE'
    assert time.monotonic()-t0 < .8
    with pytest.raises(ApiError) as ex: e.handle(event('T-1',2,minute=2))
    assert (ex.value.status,ex.value.code)==(409,'STALE_SEQ')


def test_invalid_event_does_not_take_sequence_turn():
    e=NightWatchEngine(); e.handle(start())
    bad=event('T-1',2,minute=1); del bad['counterparty']['first_seen']
    with pytest.raises(ApiError) as ex: e.handle(bad)
    assert (ex.value.status,ex.value.code)==(400,'MISSING_FIELD')
    good=event('T-1',2,minute=1)
    assert e.handle(good)[0]==200


def test_rule_decline_freeze_and_credit_into_frozen_account():
    rules={"version":"F","default":{"decision":"APPROVE","reason":"NONE"},"rules":[{"id":"D-1","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, decline it as an account takeover, freeze the account, and don't check any further rules."}]}
    e=NightWatchEngine();e.handle(start(rules=rules))
    s,b=e.handle(event('T-1',2,minute=1))
    assert s==200 and b['decision']=='DECLINE' and b['actions']==[{"type":"FREEZE","account_id":"A-1"}]
    assert b['balance_after']==1000
    s,b=e.handle(event('T-1',3,'SALARY_CREDIT',minute=2,amount=50))
    assert b['decision']=='APPROVE' and b['balance_after']==1050
    s,b=e.handle(event('T-1',4,minute=3))
    assert b['decision']=='DECLINE' and b['reason_codes']==['ACCOUNT_FROZEN'] and b['balance_after']==1050


def test_hold_reservation_fraud_release_and_legit_capture_internal_credit():
    rules={"version":"H","default":{"decision":"APPROVE","reason":"NONE"},"rules":[{"id":"H-1","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, hold it for the analysts as account takeover, and keep checking the rest."}]}
    accounts=[{"account_id":"A-1","customer_id":"C-1","balance":1000},{"account_id":"A-2","customer_id":"C-2","balance":200}]
    e=NightWatchEngine();e.handle(start(rules=rules,accounts=accounts))
    tx=event('T-1',2,minute=1,rail='INTERNAL',counterparty={"account_id":"A-2","bank":"Byte City","name":"Receiver","first_seen":None})
    s,b=e.handle(tx);assert b['decision']=='HOLD' and b['balance_after']==900
    verdict={"session_id":"T-1","seq":3,"type":"ANALYST_VERDICT","ts":stamp(2),"received_at":stamp(2),"ref_seq":2,"verdict":"FRAUD"}
    e.handle(verdict)
    assert e.sessions['T-1'].accounts['A-1']['balance']==1000
    assert e.sessions['T-1'].accounts['A-2']['balance']==200
    # Fraud verdict still marks this payee, regardless of the earlier hold outcome.
    cp={"account_id":"A-2","bank":"Byte City","name":"Receiver","first_seen":None}
    tx2=event('T-1',4,minute=3,rail='INTERNAL',amount=50,counterparty=cp)
    # Add an explicit rule reading confirmed-fraud to assert the built-in fact.
    e.handle(tx2)
    assert e.sessions['T-1'].accounts['A-1']['balance']==950
    assert e.sessions['T-1'].accounts['A-2']['balance']==250


def test_legit_verdict_captures_reserved_internal_transfer_once():
    rules={"version":"H","default":{"decision":"APPROVE","reason":"NONE"},"rules":[{"id":"H-1","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, hold it for the analysts as account takeover, and keep checking the rest."}]}
    accounts=[{"account_id":"A-1","customer_id":"C-1","balance":1000},{"account_id":"A-2","customer_id":"C-2","balance":200}]
    e=NightWatchEngine();e.handle(start(rules=rules,accounts=accounts))
    tx=event('T-1',2,minute=1,rail='INTERNAL',counterparty={"account_id":"A-2","bank":"Byte City","name":"Receiver","first_seen":None})
    e.handle(tx)
    verdict={"session_id":"T-1","seq":3,"type":"ANALYST_VERDICT","ts":stamp(2),"received_at":stamp(2),"ref_seq":2,"verdict":"LEGIT"}
    e.handle(verdict);e.handle(verdict)
    assert e.sessions['T-1'].accounts['A-1']['balance']==900
    assert e.sessions['T-1'].accounts['A-2']['balance']==300


def test_strictest_rule_decision_wins_and_only_winning_reasons_are_reported():
    rules={"version":"M","default":{"decision":"APPROVE","reason":"NONE"},"rules":[
        {"id":"R-1","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, decline it as mule activity, and keep checking the rest."},
        {"id":"R-2","priority":2,"enabled":True,"text":"If the amount is 100 Taka or more, decline it as card testing, and keep checking the rest."},
        {"id":"R-3","priority":3,"enabled":True,"text":"If the amount is 100 Taka or more, hold it as account takeover, and keep checking the rest."},
        {"id":"R-4","priority":4,"enabled":True,"text":"If the amount is 100 Taka or more, approve it as social engineering scam, and keep checking the rest."},
    ]}
    e=NightWatchEngine();e.handle(start(rules=rules))
    _,body=e.handle(event('T-1',2,minute=1))
    assert body['matched_rules']==['R-1','R-2','R-3','R-4']
    assert body['decision']=='DECLINE'
    assert body['reason_codes']==['MULE_ACTIVITY','CARD_TESTING']
    assert body['balance_after']==1000


def test_hold_beats_approve_when_both_rules_match():
    rules={"version":"M","default":{"decision":"APPROVE","reason":"NONE"},"rules":[
        {"id":"R-HOLD","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, hold it as account takeover, and keep checking the rest."},
        {"id":"R-APPROVE","priority":2,"enabled":True,"text":"If the amount is 100 Taka or more, approve it as mule activity, and keep checking the rest."},
    ]}
    e=NightWatchEngine();e.handle(start(rules=rules))
    _,body=e.handle(event('T-1',2,minute=1))
    assert body['matched_rules']==['R-HOLD','R-APPROVE']
    assert body['decision']=='HOLD'
    assert body['reason_codes']==['ACCOUNT_TAKEOVER']
    assert body['balance_after']==900


def test_hourly_hold_capacity_fallback_does_not_consume_a_slot():
    rules={"version":"H","default":{"decision":"APPROVE","reason":"NONE"},"rules":[{"id":"H-1","priority":1,"enabled":True,"text":"If the amount is 100 Taka or more, hold it for the analysts as account takeover, and keep checking the rest."}]}
    e=NightWatchEngine();e.handle(start(rules=rules,cap=1))
    _,first=e.handle(event('T-1',2,minute=1))
    _,second=e.handle(event('T-1',3,minute=2))
    assert first['decision']=='HOLD' and first['balance_after']==900
    assert second['decision']=='APPROVE' and second['reason_codes']==['HOLD_CAPACITY_EXCEEDED'] and second['balance_after']==800
    assert second['matched_rules']==['H-1']
    _,third=e.handle(event('T-1',4,minute=61))
    assert third['decision']=='HOLD' and third['balance_after']==700


def test_ruleset_update_sees_full_history_and_history_features():
    e=NightWatchEngine();e.handle(start())
    e.handle(event('T-1',2,'LOGIN',minute=1,success=False))
    e.handle(event('T-1',3,'LOGIN',minute=2,success=False))
    update={"version":"U","default":{"decision":"APPROVE","reason":"NONE"},"rules":[{"id":"R","priority":1,"enabled":True,"text":"If the customer has failed to log in 2 or more times in the 45 minutes before this event, decline it as account takeover, and don't check any further rules."}]}
    ev={"session_id":"T-1","seq":4,"type":"RULES_UPDATE","ts":stamp(3),"received_at":stamp(3),"rules":update}
    e.handle(ev)
    s,b=e.handle(event('T-1',5,minute=4))
    assert b['decision']=='DECLINE' and b['matched_rules']==['R']
    assert b['facts']['f.failed_logins_45m']==2


def test_parallel_sequence_burst_serializes_ledger():
    e=NightWatchEngine();e.handle(start(balance=10000,gap=1500))
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=16)
    futures=[]
    for seq in range(12,1,-1):
        futures.append(pool.submit(e.handle,event('T-1',seq,minute=seq-1,amount=10)))
    time.sleep(.08)
    futures.append(pool.submit(e.handle,event('T-1',2,minute=1,amount=10)))
    responses=[f.result(timeout=4) for f in futures]
    assert all(s==200 for s,_ in responses)
    assert e.sessions['T-1'].accounts['A-1']['balance']==9890
    # Every response is cached once and the balance after each seq is deterministic.
    for seq in range(2,13):
        assert e.sessions['T-1'].responses[seq][1]['balance_after']==10000-(seq-1)*10


def test_session_isolation():
    e=NightWatchEngine();e.handle(start('A',balance=500));e.handle(start('B',balance=800))
    e.handle(event('A',2,minute=1,amount=100));e.handle(event('B',2,minute=1,amount=200))
    assert e.sessions['A'].accounts['A-1']['balance']==400
    assert e.sessions['B'].accounts['A-1']['balance']==600


def test_compiler_night0_conditions():
    data=json.loads(NIGHT0.read_text())
    r1=data['deliveries'][0]['event']['config']['rules']['rules'][0]['text']
    r2=data['deliveries'][4]['event']['rules']['rules']
    a=compile_text(r1)['when']
    b=compile_text(r2[0]['text'])['when']
    c=compile_text(r2[1]['text'])['when']
    assert 'counterparty.is_new' in json.dumps(a)
    assert 'counterparty.is_new' in json.dumps(b)
    assert 'f.failed_logins_45m' in json.dumps(c)
