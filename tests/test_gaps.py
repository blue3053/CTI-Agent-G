import pytest
import datetime
import os
import json
from unittest.mock import patch, MagicMock
from src.pipeline.dedup_refine import DedupRefine
from src.pipeline.qa_gate import QAGate
from src.lifecycle.cohort_report import CohortReportGenerator
from src.db.dao import db

def clean_db():
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")
    db.execute("DELETE FROM campaigns")

def test_dedup_refine_clustering():
    clean_db()

    # 1. 2개의 동일 Actor를 가진 보고서 삽입
    db.execute(
        """
        INSERT INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES 
        ('R1', '기타', 'Kimsuky', 'Title 1', 'Mock', '2026-07-08', 'https://mock1.com', 'html', 'Summary 1', 'tests/fixtures/asec_report_example.html', ?),
        ('R2', '기타', 'Kimsuky', 'Title 2', 'Mock', '2026-07-08', 'https://mock2.com', 'html', 'Summary 2', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(), datetime.datetime.now().isoformat())
    )

    refine = DedupRefine()
    
    # run 실행
    processed = refine.run()
    assert processed == 2

    # 두 보고서가 동일한 campaign_id로 묶였는지 검증
    r1 = db.fetchone("SELECT campaign_id FROM reports WHERE source_id = 'R1'")
    r2 = db.fetchone("SELECT campaign_id FROM reports WHERE source_id = 'R2'")
    
    assert r1["campaign_id"] is not None
    assert r1["campaign_id"] == r2["campaign_id"]

    # 2. CVE 매칭 시나리오
    clean_db()
    db.execute(
        """
        INSERT INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, attack_mapping, raw_text_path, ingested_at
        ) VALUES 
        ('R3', '기타', NULL, 'Title 3', 'Mock', '2026-07-08', 'https://mock3.com', 'html', 'Exploiting CVE-2026-1234', '["CVE-2026-1234"]', 'tests/fixtures/asec_report_example.html', ?),
        ('R4', '기타', NULL, 'Title 4', 'Mock', '2026-07-08', 'https://mock4.com', 'html', 'Also CVE-2026-1234', '["CVE-2026-1234"]', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(), datetime.datetime.now().isoformat())
    )
    
    processed = refine.run()
    assert processed == 2
    
    r3 = db.fetchone("SELECT campaign_id FROM reports WHERE source_id = 'R3'")
    r4 = db.fetchone("SELECT campaign_id FROM reports WHERE source_id = 'R4'")
    
    assert r3["campaign_id"] is not None
    assert r3["campaign_id"] == r4["campaign_id"]


@patch("requests.head")
@patch("src.pipeline.qa_gate.QAGate.verify_nvd_cve")
def test_qa_gate_http_and_nvd(mock_nvd, mock_head):
    clean_db()
    
    # mock 설정
    mock_head.return_value.status_code = 200
    mock_nvd.return_value = True

    # 1. 보고서 및 지표 등록
    db.execute(
        """
        INSERT INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, attribution_confidence, ingested_at
        ) VALUES 
        ('QA-R1', '기타', NULL, 'QA Title', 'Mock', '2026-07-08', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', 'suspected', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # test-extract-kimsuky[.]com 은 raw_form 대조에 부합하므로 검증 성공해야 함
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score
        ) VALUES 
        ('IOC-QA1', 'QA-R1', 'test-extract-kimsuky.com', 'test-extract-kimsuky[.]com', 'domain', 'malicious', '2026-07-08', 'report_date_fallback', '2026-07-08', 'initial', ?, 'approved_detect', 80.0)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    qa = QAGate()
    is_passed, failed_iocs, qa_logs = qa.verify()
    
    assert is_passed is True
    assert len(failed_iocs) == 0


def test_cohort_report_generation():
    clean_db()
    
    # 1. expired 지표들 등록
    db.execute(
        """
        INSERT INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES 
        ('CO-R1', '기타', NULL, 'Cohort Title', 'Mock', '2026-07-08', 'https://mock.com', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 35일 전 expiry_at 으로 expired 상태 지표 1개 삽입
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, vetting_score, expiry_at
        ) VALUES 
        ('IOC-CO1', 'CO-R1', 'cohort-domain.com', 'cohort-domain.com', 'domain', 'malicious', '2026-07-08', 'report_date_fallback', '2026-07-08', 'initial', ?, 'expired', 80.0, '2026-06-01')
        """,
        (datetime.datetime.now().isoformat(),)
    )

    # 재관측(reobservations) 기록 추가 (만료 후 10일 뒤)
    db.execute(
        """
        INSERT INTO reobservations (ioc_id, observed_at, channel, source_ref, days_after_expiry)
        VALUES ('IOC-CO1', '2026-06-11', 'report', 'CO-R1', 10)
        """
    )

    generator = CohortReportGenerator()
    report = generator.generate()
    
    assert "Cohort Expiration Analysis Report" in report
    assert "cohort-domain.com" not in report # 테이블에는 ioc_scope 가 매칭되므로 'domain' 이 표기됨
    assert "domain" in report
    assert "2026-06" in report
    assert os.path.exists("output/cohort_recommendations.md")
