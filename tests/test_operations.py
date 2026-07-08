import pytest
import datetime
import os
from src.pipeline.coordinator import CTIOrchestrator
from src.lifecycle.lifecycle import IoCLifecycle
from src.utils.reports_generator import ReportsGenerator
from src.db.dao import db

def clean_db():
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")

def test_ops_freeze_prevention():
    clean_db()
    # 0. mock report 등록
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('OPS-TEST', '기타', NULL, 'Ops Mock', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    eight_days_ago = (datetime.datetime.now() - datetime.timedelta(days=8)).isoformat()

    # 1. 최초배포일이 8일 전인 approved_detect IoC 등록
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score, expiry_at, deployed_at
        ) VALUES 
        ('IOC-O1', 'OPS-TEST', 'freeze-test.com', 'freeze-test.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 85.0, '2026-08-01', ?)
        """,
        (datetime.datetime.now().isoformat(), eight_days_ago)
    )

    lifecycle = IoCLifecycle()
    
    # 2. ops_freeze 가 True 인 경우 승격 중단 확인
    lifecycle.config["deployment"]["ops_freeze"] = True
    lifecycle.process_block_promotions()
    
    o1 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-O1'")
    assert o1["status"] == "approved_detect" # ops_freeze 작동 중이므로 status 유지되어야 함

    # 3. ops_freeze 가 False 인 경우 승격 처리 확인
    lifecycle.config["deployment"]["ops_freeze"] = False
    lifecycle.process_block_promotions()
    
    o2 = db.fetchone("SELECT status FROM iocs WHERE ioc_id = 'IOC-O1'")
    assert o2["status"] == "approved_block" # ops_freeze 해제되자 승격됨

def test_qa_gate_leak_detection():
    clean_db()
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, attribution_confidence, ingested_at
        ) VALUES ('OPS-TEST', '기타', NULL, 'Ops Mock', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', 'suspected', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # approved_detect 상태인 leak.com 등록
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score
        ) VALUES 
        ('IOC-O2', 'OPS-TEST', 'test-extract-kimsuky.com', 'test-extract-kimsuky[.]com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 80.0)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    orchestrator = CTIOrchestrator()
    # 1. allowlist 매칭이 안 될 때는 QA Gate PASS
    is_passed, reason = orchestrator.run_qa_gate()
    assert is_passed is True

    # 2. allowlist (자사 자산) 에 test-extract-kimsuky.com 등록 시 QA Gate FAIL
    orchestrator.vetter.own_assets.add("test-extract-kimsuky.com")
    is_passed, reason = orchestrator.run_qa_gate()
    assert is_passed is False
    assert "allowlist_leak:test-extract-kimsuky.com" in reason

def test_qa_gate_volume_anomaly():
    clean_db()
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('OPS-TEST', '기타', NULL, 'Ops Mock', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 오늘 날짜로 승인된 지표를 12개 등록 (과거 7일간 일평균은 0이므로, 2배 및 10개 이상 임계치를 넘어 급증 경보 작동해야 함)
    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    
    for i in range(12):
        db.execute(
            """
            INSERT INTO iocs (
                ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
                first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
                status, vetting_score, deployed_at
            ) VALUES 
            (?, 'OPS-TEST', ?, ?, 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 80.0, ?)
            """,
            (f"IOC-ANOMALY-{i}", f"spike-{i}.com", f"spike-{i}.com", datetime.datetime.now().isoformat(), datetime.datetime.now().isoformat())
        )

    orchestrator = CTIOrchestrator()
    is_passed, reason = orchestrator.run_qa_gate()
    assert is_passed is False
    assert reason == "volume_anomaly_spike"

def test_report_generation():
    clean_db()
    # 보고서 및 지표 삽입
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES ('REPORT-TEST', 'APT', 'Kimsuky', 'Test Threat', 'Mock', '2026-07-07', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score
        ) VALUES 
        ('IOC-R1', 'REPORT-TEST', 'test-domain.com', 'test-domain.com', 'domain', 'malicious', '2026-07-07', 'report_date_fallback', '2026-07-07', 'initial', ?, 'approved_detect', 80.0)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    generator = ReportsGenerator()
    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    
    daily_md = generator.generate_daily_report(today_str)
    assert "CTI 보고서 수집 건수" in daily_md
    assert "Vetting 심사 상태 분포" in daily_md
    assert "test-domain.com" not in daily_md # 지표값은 ioc_register 조인을 안하므로 daily_report의 지표 현황 카운트에만 반영
    assert "daily_report.md" in os.listdir(f"output/{today_str}")

    weekly_md = generator.generate_weekly_report(today_str)
    assert "주간 주요 위협 행위자" in weekly_md
    assert "weekly_report.md" in os.listdir(f"output/{today_str}")
