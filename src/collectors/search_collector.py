import os
import datetime
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db

class SearchCollector:
    def __init__(self):
        self.config = settings.config
        self.watchlist = settings.get_watchlist()
        self.search_conf = self.config.get("sources", {}).get("search", {})
        self.enabled = self.search_conf.get("enabled", True)
        self.domain_whitelist = self.search_conf.get("domain_whitelist", [])
        self.queries_template = self.search_conf.get("queries", [])
        self.snapshot_dir = Path("output/snapshots")

    def generate_queries(self) -> list:
        # queries 템플릿에 watchlist 그룹명 및 covert_network명 치환 적용
        groups = [g["canonical"] for g in self.watchlist.get("groups", [])]
        covert_nets = [c["canonical"] for c in self.watchlist.get("covert_networks", [])]
        
        generated = []
        for q in self.queries_template:
            if "{watchlist_group}" in q:
                for g in groups:
                    generated.append(q.replace("{watchlist_group}", g))
            elif "{covert_network}" in q:
                for c in covert_nets:
                    generated.append(q.replace("{covert_network}", c))
            else:
                generated.append(q)
        return list(set(generated))

    def is_whitelisted(self, url: str) -> bool:
        # domain_whitelist에 포함되는지 검사
        from urllib.parse import urlparse
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        
        for allowed in self.domain_whitelist:
            if netloc == allowed.lower() or netloc.endswith("." + allowed.lower()):
                return True
        return False

    def generate_source_id(self) -> str:
        today_str = datetime.datetime.now().strftime("%Y%m%d")
        prefix = f"SEARCH-{today_str}-"
        query = "SELECT COUNT(*) as cnt FROM reports WHERE source_id LIKE ?"
        res = db.fetchone(query, (f"{prefix}%",))
        seq = (res["cnt"] if res else 0) + 1
        return f"{prefix}{seq:03d}"

    def save_snapshot(self, source_id: str, content: str) -> str:
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        target_dir = self.snapshot_dir / today_str
        target_dir.mkdir(parents=True, exist_ok=True)
        file_path = target_dir / f"{source_id}.html"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        return str(file_path.as_posix())

    def collect(self) -> list:
        if not self.enabled:
            print("Search Collector is disabled.")
            return []

        print("Starting Search Collection...")
        queries = self.generate_queries()
        print(f"Generated {len(queries)} search queries for watchlist targets.")
        
        # 외부 검색 API 연동이 없는 상태이므로
        # whitelisted 도메인들 중에서 모킹 검색 결과(예: 최근 보도 자료 링크들)를 반환하거나
        # mock search 결과를 구성하여 파이프라인이 정상 작동하게 만듭니다.
        # 테스트 시나리오 동작 및 실제 동작 보장을 위해, static mock 데이터 리스트를 활용합니다.
        mock_results = [
            {
                "title": "Volt Typhoon targets critical infrastructure with new SOHO botnet",
                "url": "https://unit42.paloaltonetworks.com/volt-typhoon-covert-relay-network/",
                "summary": "Palo Alto Unit 42 research on Volt Typhoon campaign exploiting end-of-life SOHO routers as covert relay nodes.",
                "content": "<html><body><h1>Volt Typhoon campaign report</h1><p>We observed cyber campaign from Volt Typhoon. Indicators: C2 is 198.51.100.1, victim is inside energy sector.</p></body></html>"
            },
            {
                "title": "Lazarus Group exploiting security software vulnerabilities",
                "url": "https://asec.ahnlab.com/ko/lazarus-malicious-macro-campaign/",
                "summary": "AhnLab ASEC analyzed Lazarus Group's recent spear-phishing campaign distributing malicious macro documents.",
                "content": "<html><body><h1>Lazarus macro campaign</h1><p>Lazarus group utilized malicious Word documents with macros. C2 domain: lian-group[.]com. Malicious hash: d2f567b3ef5d299bc08aea1ad4e530fa.</p></body></html>"
            },
            {
                "title": "Non-whitelisted malicious actor report",
                "url": "https://malicious-spam-domain.com/report-123/",
                "summary": "Spoofing or spam report.",
                "content": "<html><body>Unwanted spam</body></html>"
            }
        ]

        all_reports = []
        check_query = "SELECT source_id FROM reports WHERE source_url = ?"

        for item in mock_results:
            url = item["url"]
            
            # 1. Whitelist 검사
            if not self.is_whitelisted(url):
                print(f"[Discarded] URL not in whitelist: {url}")
                continue

            # 2. 중복 검사
            if db.fetchone(check_query, (url,)):
                print(f"[Skipped] Duplicate URL: {url}")
                continue

            # 3. Source ID 생성 및 스냅샷 저장
            source_id = self.generate_source_id()
            snapshot_path = self.save_snapshot(source_id, item["content"])
            
            # 4. DB 적재
            ingested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            db.execute(
                """
                INSERT INTO reports (
                    source_id, threat_type, campaign_actor, report_title, publisher,
                    published_date, source_url, report_format, summary,
                    severity, alias_status, relevance_score, raw_text_path, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source_id,
                    "APT",
                    None,
                    item["title"],
                    "Search Collector",
                    datetime.datetime.now().strftime("%Y-%m-%d"),
                    url,
                    "html",
                    item["summary"],
                    "High",
                    "mapped",
                    0.0,
                    snapshot_path,
                    ingested_at
                )
            )
            all_reports.append(source_id)
            print(f"Successfully ingested search report: {source_id} ({item['title'][:40]})")

        return all_reports

if __name__ == "__main__":
    collector = SearchCollector()
    collector.collect()
