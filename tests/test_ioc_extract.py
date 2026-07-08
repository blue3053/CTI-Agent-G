import pytest
import datetime
from unittest.mock import patch, MagicMock
from src.pipeline.ioc_extract import IoCExtractor
from src.pipeline.dedup_refine import DedupRefine
from src.db.dao import db

# Mock LLM response for extract using unique test IOCs to avoid test pollution
MOCK_EXTRACTED_IOCS = [
    {
        "raw_form": "test-extract-kimsuky[.]com",
        "ioc_scope": "domain",
        "context": "malicious",
        "observed_date": "observed in June 2026"
    },
    {
        "raw_form": "198.51.100.99",
        "ioc_scope": "ip",
        "context": "malicious",
        "observed_date": "2026-06-15"
    },
    {
        "raw_form": "d2f567b3ef5d299bc08aea1ad4e530fe",
        "ioc_scope": "hash_md5",
        "context": "malicious",
        "observed_date": None
    },
    {
        "raw_form": "hallucinated[.]com",  # HTML 원문에 없는 IoC
        "ioc_scope": "domain",
        "context": "malicious",
        "observed_date": None
    }
]

def clean_db():
    # 모든 CTI 관련 3대 테이블 청소하여 타 테스트 잔재 및 순서 문제 격리
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")

def test_ioc_extract_defang():
    extractor = IoCExtractor()
    # hxxp:// -> http://
    assert extractor.defang_normalization("hxxp://example[.]com") == "http://example.com"
    # hxxps:// -> https://
    assert extractor.defang_normalization("hxxps://malicious{.}org/path") == "https://malicious.org/path"
    # [.] -> .
    assert extractor.defang_normalization("1.1.1[.]1") == "1.1.1.1"
    # (.) -> .
    assert extractor.defang_normalization("1.1.1(.)1") == "1.1.1.1"
    # [:] -> :
    assert extractor.defang_normalization("1.1.1.1[:]80") == "1.1.1.1:80"

@patch("src.llm.client.gemini_client.call_gemini")
def test_ioc_extract_pipeline_and_raw_match(mock_call):
    clean_db()
    # Gemini API 응답 모킹
    mock_call.return_value = MOCK_EXTRACTED_IOCS
    
    # 1. reports 테이블에 mock report 등록
    source_id = "ASEC-TEST-001"
    published_date = "2026-07-07"
    fixture_path = "tests/fixtures/asec_report_example.html"
    
    # DB에 mock report 삽입
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES (?, '기타', NULL, 'ASEC Example Report', 'ASEC', ?, 'https://asec.com/123', 'html', 'Summary', ?, ?)
        """,
        (source_id, published_date, fixture_path, datetime.datetime.now().isoformat())
    )
    
    extractor = IoCExtractor()
    extracted_count = extractor.run()
    
    # DB에서 조회하여 확인
    cnt = db.fetchone("SELECT COUNT(*) as cnt FROM iocs WHERE source_id = ?", (source_id,))["cnt"]
    assert cnt == 3
    
    domain_ioc = db.fetchone("SELECT ioc_value, first_seen, first_seen_basis FROM iocs WHERE source_id = ? AND ioc_scope = 'domain'", (source_id,))
    assert domain_ioc is not None
    assert domain_ioc["ioc_value"] == "test-extract-kimsuky.com"
    assert domain_ioc["first_seen"] == published_date
    assert domain_ioc["first_seen_basis"] == "report_date_fallback"

    ip_ioc = db.fetchone("SELECT ioc_value, first_seen, first_seen_basis FROM iocs WHERE source_id = ? AND ioc_scope = 'ip'", (source_id,))
    assert ip_ioc is not None
    assert ip_ioc["ioc_value"] == "198.51.100.99"
    assert ip_ioc["first_seen"] == "2026-06-15"
    assert ip_ioc["first_seen_basis"] == "observed_in_report"

def test_reobservation_expired_to_pending():
    clean_db()
    
    ioc_value = "expired-c2.com"
    ioc_scope = "domain"
    
    # 1. 만료 상태인 IoC 생성
    ioc_id = "IOC-EXPIRED-TEST"
    source_id = "ASEC-TEST-001"
    
    # 외래 키 제약 조건 만족을 위해 reports에 source_id 등록 보장
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES (?, '기타', NULL, 'ASEC Example Report', 'ASEC', '2026-07-07', 'https://asec.com/123', 'html', 'Summary', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (source_id, datetime.datetime.now().isoformat())
    )
    
    db.execute(
        """
        INSERT INTO iocs (
            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
            status, expiry_at
        ) VALUES (?, ?, ?, ?, ?, 'malicious', '2026-01-01', 'observed_in_report', '2026-01-01', 'initial', ?, 'expired', '2026-02-01')
        """,
        (ioc_id, source_id, ioc_value, ioc_value, ioc_scope, datetime.datetime.now().isoformat())
    )
    
    refine = DedupRefine()
    # 2. 재관측 보고서 유입 시뮬레이션
    observed_date = "2026-07-07"
    new_source_ref = "ASEC-TEST-002"
    
    # 외래 키 제약 조건 만족을 위해 reports에 ASEC-TEST-002 등록 보장
    db.execute(
        """
        INSERT OR REPLACE INTO reports (
            source_id, threat_type, campaign_actor, report_title, publisher,
            published_date, source_url, report_format, summary, raw_text_path, ingested_at
        ) VALUES (?, '기타', NULL, 'ASEC Example Report 2', 'ASEC', '2026-07-07', 'https://asec.com/456', 'html', 'Summary 2', 'tests/fixtures/asec_report_example.html', ?)
        """,
        (new_source_ref, datetime.datetime.now().isoformat())
    )

    result = refine.process_reobservation(ioc_value, ioc_scope, observed_date, new_source_ref)
    assert result == "reobserved_expired"
    
    # 3. 상태 검증
    updated_ioc = db.fetchone("SELECT status, last_seen, last_seen_basis FROM iocs WHERE ioc_id = ?", (ioc_id,))
    assert updated_ioc["status"] == "pending"  # expired -> pending 전환 검증
    assert updated_ioc["last_seen"] == observed_date
    assert updated_ioc["last_seen_basis"] == "reobserved_report"
    
    # 4. reobservations 기록 검증
    reobs = db.fetchone("SELECT days_after_expiry, source_ref FROM reobservations WHERE ioc_id = ?", (ioc_id,))
    assert reobs is not None
    assert reobs["source_ref"] == new_source_ref
    # 2026-07-07 - 2026-02-01 = 156일 차이
    assert reobs["days_after_expiry"] == 156
