import pytest
import json
import os
import datetime
from src.pipeline.ioc_vetting import IoCVetter
from src.pipeline.register_builder import RegisterBuilder
from src.db.dao import db

def clean_db():
    # 모든 CTI 관련 3대 테이블 청소하여 완벽한 테스트 격리 보장
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")

def test_allowlist_reject_100():
    clean_db()
    
    # 1. 외래키 제약조건 충족용 mock report 삽입 (publisher를 talos로 하여 Tier-1 가점 확보)
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('VETTING-TEST-001', '기타', NULL, 'Vetting Mock', 'talos', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 2. 테스트용 지표들 삽입 (status = 'pending')
    # - lian-group-c2.com : 정상 악성 (교차검증 +40, Tier-1 +25, c2 +15 -> 총 80점으로 approved_detect 판정 유도)
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score
        ) VALUES 
        ('IOC-V1', 'VETTING-TEST-001', '10.0.0.99', '10.0.0.99', 'ip', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'pending', 0.0),
        ('IOC-V2', 'VETTING-TEST-001', 'own-asset.com', 'own-asset.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'pending', 0.0),
        ('IOC-V3', 'VETTING-TEST-001', 'tranco-top-domain.com', 'tranco-top-domain.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'pending', 0.0),
        ('IOC-V4', 'VETTING-TEST-001', 'lian-group-c2.com', 'lian-group-c2.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'pending', 0.0)
        """,
        (
            datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat()
        )
    )

    vetter = IoCVetter()
    # Mock allowlist 캐시에 지표 강제 주입
    vetter.own_assets.add("own-asset.com")
    vetter.tranco_domains.add("tranco-top-domain.com")
    vetter.cloud_ranges["aws"] = ["10.0.0.0/24"] # IP CIDR 매치용

    vetted_cnt = vetter.run_vetting()
    assert vetted_cnt == 4

    # G1 Allowlist 대상 (V1, V2, V3) 은 100% REJECT(status='rejected') 되었는지 확인
    v1 = db.fetchone("SELECT status, decision_reason FROM iocs WHERE ioc_id = 'IOC-V1'")
    assert v1["status"] == "rejected"
    assert "allowlist:cloud_ranges" in v1["decision_reason"]

    v2 = db.fetchone("SELECT status, decision_reason FROM iocs WHERE ioc_id = 'IOC-V2'")
    assert v2["status"] == "rejected"
    assert "allowlist:own_assets" in v2["decision_reason"]

    v3 = db.fetchone("SELECT status, decision_reason FROM iocs WHERE ioc_id = 'IOC-V3'")
    assert v3["status"] == "rejected"
    assert "allowlist:tranco_top_10k" in v3["decision_reason"]

    # Allowlist 대상이 아닌 V4 는 approved_detect 가 되었는지 확인
    v4 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-V4'")
    assert v4["status"] == "approved_detect"

def test_registry_no_bleed():
    clean_db()
    # 1. mock report 삽입
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('VETTING-TEST-001', '기타', NULL, 'Vetting Mock', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 2. approved_detect, quarantined, pending 상태의 IoC 삽입
    # first_seen_basis는 'report_date_fallback'으로 제약조건 맞춤
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score
        ) VALUES 
        ('IOC-V4', 'VETTING-TEST-001', 'lian-group-c2.com', 'lian-group-c2.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 80.0),
        ('IOC-V5', 'VETTING-TEST-001', 'quarantine-ioc.com', 'quarantine-ioc.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'quarantined', 50.0),
        ('IOC-V6', 'VETTING-TEST-001', 'pending-ioc.com', 'pending-ioc.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'pending', 0.0)
        """,
        (
            datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat(),
            datetime.datetime.now().isoformat()
        )
    )

    builder = RegisterBuilder()
    builder.run()

    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    csv_path = f"output/{today_str}/ioc_approved_{today_str}.csv"
    stix_path = f"output/{today_str}/ioc_bundle_{today_str}.stix2.json"

    # CSV 파일에 approved만 들어있고 quarantined/pending은 없는지 검증
    assert os.path.exists(csv_path)
    with open(csv_path, "r", encoding="utf-8") as f:
        content = f.read()
        assert "lian-group-c2.com" in content
        assert "quarantine-ioc.com" not in content
        assert "pending-ioc.com" not in content

    # STIX Bundle에 approved만 들어있고 quarantined/pending은 없는지 검증
    assert os.path.exists(stix_path)
    with open(stix_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)
        objects = bundle.get("objects", [])
        
        indicators = [obj for obj in objects if obj["type"] == "indicator"]
        assert len(indicators) == 1
        assert "lian-group-c2.com" in indicators[0]["pattern"]
        
        for ind in indicators:
            assert "quarantine-ioc.com" not in ind["pattern"]
            assert "pending-ioc.com" not in ind["pattern"]
