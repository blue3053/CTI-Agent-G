import pytest
import datetime
from src.lifecycle.lifecycle import IoCLifecycle
from src.db.dao import db

def clean_db():
    # 모든 CTI 관련 3대 테이블 청소하여 완벽한 테스트 격리 보장
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")

def test_lifecycle_states():
    clean_db()

    # 0. mock report 삽입
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('LIFECYCLE-TEST', '기타', NULL, 'Lifecycle Mock', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 어제 날짜
    yesterday = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d")
    # 65일 전 날짜 (grace 60일 초과)
    over_grace_date = (datetime.datetime.now() - datetime.timedelta(days=65)).strftime("%Y-%m-%d")
    # 8일 전 날짜 (promote 7일 초과)
    eight_days_ago = (datetime.datetime.now() - datetime.timedelta(days=8)).isoformat()

    # 테스트 데이터셋 삽입
    # first_seen_basis는 'report_date_fallback'으로 제약조건 맞춤
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score, expiry_at, deployed_at
        ) VALUES 
        ('IOC-L1', 'LIFECYCLE-TEST', 'expiry-grace.com', 'expiry-grace.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 80.0, ?, ?),
        ('IOC-L2', 'LIFECYCLE-TEST', 'grace-expired.com', 'grace-expired.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'grace', 80.0, ?, ?),
        ('IOC-L3', 'LIFECYCLE-TEST', 'promote-block.com', 'promote-block.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 85.0, '2026-08-01', ?),
        ('IOC-L4', 'LIFECYCLE-TEST', 'relay-no-promote.com', 'relay-no-promote.com', 'domain', 'relay_node', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 85.0, '2026-08-01', ?)
        """,
        (
            datetime.datetime.now().isoformat(), yesterday, datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat(), over_grace_date, datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat(), eight_days_ago,
            datetime.datetime.now().isoformat(), eight_days_ago
        )
    )

    lifecycle = IoCLifecycle()
    
    # 1. expiry_at 경과로 grace/expired 상태 전이 테스트
    lifecycle.process_expiry_transitions()
    
    l1 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-L1'")
    assert l1["status"] == "grace" # expiry_at 어제이므로 grace 전환 완료

    l2 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-L2'")
    assert l2["status"] == "expired" # expiry_at 65일 전이므로 expired 전환 완료

    # 2. block 승격 테스트
    lifecycle.config["deployment"]["ops_freeze"] = False
    lifecycle.process_block_promotions()

    l3 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-L3'")
    assert l3["status"] == "approved_block" # 최초배포 8일 전이므로 block 승격 완료

    l4 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-L4'")
    assert l4["status"] == "approved_detect" # relay_node 는 block 승격에서 제외 확인
