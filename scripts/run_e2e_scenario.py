import os
import sys
import datetime
from pathlib import Path
from unittest.mock import patch

# CWD를 프로젝트 루트로 강제 설정하여 임포트 경로 정합성 확보
sys.path.insert(0, str(Path(__file__).parent.parent.absolute()))

from src.db.dao import db
from src.collectors.feed_collector import FeedCollector
from src.collectors.search_collector import SearchCollector
from src.pipeline.ioc_extract import IoCExtractor
from src.pipeline.analysis import ThreatAnalysis
from src.pipeline.ioc_vetting import IoCVetter
from src.pipeline.register_builder import RegisterBuilder
from src.lifecycle.lifecycle import IoCLifecycle
from scripts.recall import run_recall

# Mock RSS XML feed data
MOCK_RSS_XML = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>E2E Threat Blog</title>
    <link>https://mock-threat-blog.com</link>
    <item>
      <title>E2E Test Threat Report</title>
      <link>https://mock-threat-blog.com/e2e-report-123</link>
      <description>This is a mock description.</description>
      <pubDate>Tue, 07 Jul 2026 01:00:00 KST</pubDate>
    </item>
  </channel>
</rss>
"""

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
        "raw_form": "own-asset[.]com", # 자사 자산 (G1 REJECT 대상)
        "ioc_scope": "domain",
        "context": "malicious",
        "observed_date": None
    }
]

MOCK_ANALYSIS_RESULT = {
    "threat_type": "APT",
    "campaign_actor": "Kimsuky",
    "attribution_confidence": "confirmed",
    "severity": "High",
    "summary": "This is a validated threat activity targeting Korean institutions.",
    "extracted_products": ["windows", "active directory"],
    "extracted_industries": ["금융", "공공"],
    "extracted_regions": ["KR"]
}

def clean_db():
    print("[E2E] Wiping database for pristine E2E scenario run...")
    db.execute("DELETE FROM reobservations")
    db.execute("DELETE FROM iocs")
    db.execute("DELETE FROM reports")

def main():
    print("==================================================")
    print("      Starting AntiGravity CTI Engine E2E Scenario")
    print("==================================================")

    clean_db()

    # 1. 수집 시뮬레이션
    print("\n[E2E Step 1] Simulating Ingestion Feed & Search Ingestion...")
    
    # 1.1 FeedCollector 수집 모방
    collector = FeedCollector()
    collector.feeds_config = [{
        "id": "e2e_feed",
        "name": "E2E Blog Feed",
        "type": "rss",
        "url": "https://mock-threat-blog.com/feed.xml"
    }]
    
    # fetch_url에서 mock RSS 피드 XML을 리턴하게 함
    with patch.object(FeedCollector, "fetch_url", return_value=MOCK_RSS_XML):
        ingested_feeds = collector.collect()
        
    print(f"[E2E] Ingested {len(ingested_feeds)} reports from feed.")
    assert len(ingested_feeds) == 1, "Feed ingestion failed."

    # 1.2 수집된 report의 raw_text_path를 mock HTML fixture 파일로 강제 업데이트
    # (추출기가 3-way check 원문 100% 대조를 통과하기 위함)
    fixture_path = "tests/fixtures/asec_report_example.html"
    with open(fixture_path, "r", encoding="utf-8") as f:
        html_content = f.read()

    # index.html 등에 own-asset.com 등 텍스트 주입 보장
    if "own-asset[.]com" not in html_content:
        html_content += "\n<p>C2 Domain: own-asset[.]com</p>"
        with open(fixture_path, "w", encoding="utf-8") as f:
            f.write(html_content)

    # DB에 적재된 보고서의 raw_text_path 갱신
    db.execute("UPDATE reports SET raw_text_path = ?", (fixture_path,))
    print(f"[E2E] Updated raw_text_path for ingested reports to {fixture_path}")

    # 2. 추출 시뮬레이션 (3-Way check & Defang)
    print("\n[E2E Step 2] Running IoC Extraction (3-Way Check)...")
    extractor = IoCExtractor()
    with patch("src.llm.client.gemini_client.call_gemini", return_value=MOCK_EXTRACTED_IOCS):
        extracted_cnt = extractor.run()
        
    print(f"[E2E] Extracted {extracted_cnt} indicator candidates.")
    # test-extract-kimsuky[.]com, 198.51.100.99, d2f567b3ef5d299bc08aea1ad4e530fe, own-asset[.]com = 총 4개 정상 적재
    assert extracted_cnt == 4, f"Extraction count mismatch. Got {extracted_cnt}"

    # 3. 분석 프로파일링 시뮬레이션
    print("\n[E2E Step 3] Running Threat Profiling & Relevance Scoring...")
    analysis = ThreatAnalysis()
    with patch("src.llm.client.gemini_client.call_gemini", return_value=MOCK_ANALYSIS_RESULT):
        analyzed_cnt = analysis.run()
        
    print(f"[E2E] Analyzed and updated {analyzed_cnt} reports.")
    assert analyzed_cnt == 1, "Analysis profiling failed."

    # 4. 검증 게이트 Vetting 시뮬레이션 (Allowlist REJECT 작동 포함)
    print("\n[E2E Step 4] Executing G1-G5 Safety Vetting Gates...")
    vetter = IoCVetter()
    # G1 Allowlist 주입
    vetter.own_assets.add("own-asset.com")
    
    # publisher 가 'talos' 인 보고서로 강제 업데이트하여 vetting score >= 70 통과 유도 (Tier-1 가점)
    db.execute("UPDATE reports SET publisher = 'talos'")
    
    vetted_cnt = vetter.run_vetting()
    print(f"[E2E] Vetted and decided status for {vetted_cnt} indicators.")
    assert vetted_cnt == 4, "Vetting execution mismatch."

    # G1 작동 확인: own-asset.com은 rejected로 전이되었는가?
    v_own = db.fetchone("SELECT status, decision_reason FROM iocs WHERE ioc_value = 'own-asset.com'")
    print(f"[E2E] G1 Allowlist verification: own-asset.com status is '{v_own['status']}', reason: {v_own['decision_reason']}")
    assert v_own["status"] == "rejected", "G1 allowlist gating failed."

    # 정상 악성지표들은 approved_detect 상태여야 함 (lian-group mock match, 198.51.100.99 등 mock match)
    v_ok = db.fetchone("SELECT status FROM iocs WHERE ioc_value = 'test-extract-kimsuky.com'")
    assert v_ok["status"] == "approved_detect", f"Approved detect transition failed. Got status: {v_ok['status']}"

    # 5. Excel 대장 및 STIX2.1 배포 번들 생성 시뮬레이션
    print("\n[E2E Step 5] Generating Excel Register & STIX 2.1 Approved Bundle...")
    builder = RegisterBuilder()
    builder.run()
    
    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    csv_path = Path("output") / today_str / f"ioc_approved_{today_str}.csv"
    stix_path = Path("output") / today_str / f"ioc_bundle_{today_str}.stix2.json"
    xlsx_path = Path("output") / today_str / "ioc_register.xlsx"

    assert csv_path.exists(), "Approved CSV not generated."
    assert stix_path.exists(), "STIX 2.1 bundle not generated."
    assert xlsx_path.exists(), "Excel register workbook not generated."
    print("[E2E] Generated Excel and Deployment bundles successfully.")

    # 6. 수명 주기 시뮬레이션
    print("\n[E2E Step 6] Simulating Daily Lifecycle Expirations & Promotions...")
    lifecycle = IoCLifecycle()
    lifecycle.run()
    print("[E2E] Lifecycle manager completed without errors.")

    # 7. 긴급 회수 시뮬레이션 (Single IoC)
    print("\n[E2E Step 7] Executing Emergency Recall CLI Simulation...")
    # approved 중 하나인 IOC ID 조회
    approved_ioc = db.fetchone("SELECT ioc_id, ioc_value FROM iocs WHERE status = 'approved_detect'")
    ioc_id = approved_ioc["ioc_id"]
    ioc_val = approved_ioc["ioc_value"]
    
    # CLI 인자 모킹 후 실행
    print(f"[E2E] Attempting to recall {ioc_id} ({ioc_val})...")
    with patch("sys.argv", ["recall.py", "--ioc", ioc_id]):
        run_recall()

    # 회수 상태 검증
    recalled_ioc = db.fetchone("SELECT status FROM iocs WHERE ioc_id = ?", (ioc_id,))
    print(f"[E2E] Recalled indicator status is now: {recalled_ioc['status']}")
    assert recalled_ioc["status"] == "recalled", "Recall status transition failed."

    # 회수 명령 Manifest 존재 검증
    recall_cmd_path = Path("output") / today_str / f"recall_commands_{today_str}.txt"
    assert recall_cmd_path.exists(), "Recall emergency command file not generated."

    print("\n==================================================")
    print("      E2E Scenario Execution Success (exit 0)     ")
    print("==================================================")
    sys.exit(0)

if __name__ == "__main__":
    main()
