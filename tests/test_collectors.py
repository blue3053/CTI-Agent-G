import pytest
import os
import json
from unittest.mock import MagicMock, patch
from src.collectors.feed_collector import FeedCollector
from src.collectors.ioc_feed_collector import IoCFeedCollector
from src.collectors.search_collector import SearchCollector
from src.db.dao import db

# Mock HTML/XML responses for feeds
MOCK_RSS_XML = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0">
  <channel>
    <title>Mock Threat Blog</title>
    <link>https://mock-threat-blog.com</link>
    <item>
      <title>APT37 exploits Zero-Day in Web Browser</title>
      <link>https://mock-threat-blog.com/apt37-zero-day</link>
      <description>APT37 (Reaper) has been observed exploiting a new zero-day vulnerability.</description>
      <pubDate>Tue, 07 Jul 2026 01:00:00 KST</pubDate>
    </item>
  </channel>
</rss>
"""

MOCK_THREATFOX_JSON = {
    "query_status": "ok",
    "data": [
        {
            "ioc": "192.0.2.1",
            "ioc_type": "ip:port",
            "first_seen": "2026-07-07 10:00:00",
            "threat_type": "botnet_c2"
        },
        {
            "ioc": "bad-domain[.]com",
            "ioc_type": "domain",
            "first_seen": "2026-07-07 11:00:00",
            "threat_type": "payload_delivery"
        }
    ]
}

def clean_db():
    # 외래 키 무결성 제약조건에 맞춰 순차적으로 테스트용 데이터만 청소
    test_urls = (
        'https://mock-threat-blog.com/apt37-zero-day',
        'https://unit42.paloaltonetworks.com/volt-typhoon-covert-relay-network/',
        'https://asec.ahnlab.com/ko/lazarus-malicious-macro-campaign/',
        'https://malicious-spam-domain.com/report-123/'
    )
    
    # 1. reobservations 삭제
    db.execute(
        """
        DELETE FROM reobservations 
        WHERE ioc_id IN (
            SELECT ioc_id FROM iocs 
            WHERE source_id LIKE 'THREATFOX-%' 
               OR source_id LIKE 'SEARCH-%'
               OR source_id IN (SELECT source_id FROM reports WHERE source_url IN (?, ?, ?, ?))
        )
        """,
        test_urls
    )
    # 2. iocs 삭제
    db.execute(
        """
        DELETE FROM iocs 
        WHERE source_id LIKE 'THREATFOX-%' 
           OR source_id LIKE 'SEARCH-%'
           OR ioc_value IN ('192.0.2.1', 'bad-domain[.]com')
           OR source_id IN (SELECT source_id FROM reports WHERE source_url IN (?, ?, ?, ?))
        """,
        test_urls
    )
    # 3. reports 삭제
    db.execute(
        """
        DELETE FROM reports 
        WHERE source_id LIKE 'THREATFOX-%' 
           OR source_id LIKE 'SEARCH-%'
           OR source_url IN (?, ?, ?, ?)
        """,
        test_urls
    )

@pytest.fixture
def mock_fetch_url():
    with patch.object(FeedCollector, "fetch_url", return_value=MOCK_RSS_XML) as mock_fetch:
        yield mock_fetch

def test_feed_collector_rss(mock_fetch_url):
    clean_db()
    collector = FeedCollector()
    source_conf = {
        "id": "mock_source",
        "name": "Mock Source",
        "type": "rss",
        "url": "https://mock-threat-blog.com/feed.xml"
    }
    
    results = collector.parse_rss_feed(source_conf)
    assert len(results) == 1
    assert results[0]["title"] == "APT37 exploits Zero-Day in Web Browser"
    assert results[0]["url"] == "https://mock-threat-blog.com/apt37-zero-day"

def test_feed_collector_collect(mock_fetch_url):
    clean_db()
    collector = FeedCollector()
    initial_count = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    
    collector.feeds_config = [{
        "id": "mock_source",
        "name": "Mock Source",
        "type": "rss",
        "url": "https://mock-threat-blog.com/feed.xml"
    }]
    
    ingested = collector.collect()
    assert len(ingested) == 1
    
    new_count = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    assert new_count == initial_count + 1

@patch("requests.post")
def test_ioc_feed_collector_threatfox(mock_post):
    mock_res = MagicMock()
    mock_res.status_code = 200
    mock_res.json.return_value = MOCK_THREATFOX_JSON
    mock_post.return_value = mock_res
    
    clean_db()
    collector = IoCFeedCollector()
    
    initial_reports = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    initial_iocs = db.fetchone("SELECT COUNT(*) as cnt FROM iocs")["cnt"]
    
    collector.collect_threatfox()
    
    new_reports = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    assert new_reports == initial_reports + 1
    
    new_iocs = db.fetchone("SELECT COUNT(*) as cnt FROM iocs")["cnt"]
    assert new_iocs == initial_iocs + 2

def test_search_collector():
    clean_db()
    collector = SearchCollector()
    
    assert collector.is_whitelisted("https://unit42.paloaltonetworks.com/test") == True
    assert collector.is_whitelisted("https://bad-spam-site.com/test") == False
    
    queries = collector.generate_queries()
    assert len(queries) > 0
    has_typhoon_query = any("Volt Typhoon" in q or "Flax Typhoon" in q for q in queries)
    assert has_typhoon_query == True
    
    initial_reports = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    
    ingested = collector.collect()
    assert len(ingested) == 2
    
    new_reports = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
    assert new_reports == initial_reports + 2
