import os
import re
import datetime
import feedparser
from bs4 import BeautifulSoup
from curl_cffi import requests
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db

class FeedCollector:
    def __init__(self):
        self.config = settings.config
        self.feeds_config = self.config.get("sources", {}).get("feeds", [])
        self.window_hours = self.config.get("collection", {}).get("window_hours", 48)
        self.snapshot_dir = Path("output/snapshots")

    def get_headers(self):
        return {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"
        }

    def fetch_url(self, url: str) -> str:
        # CISA 등 Akamai 우회를 위해 curl_cffi 사용
        res = requests.get(url, impersonate="chrome120", headers=self.get_headers(), timeout=20)
        res.raise_for_status()
        return res.text

    def parse_pub_date(self, entry_date_struct) -> datetime.datetime:
        # feedparser의 date_parsed struct를 datetime 객체로 변환 (UTC 기준)
        if entry_date_struct:
            return datetime.datetime(*entry_date_struct[:6], tzinfo=datetime.timezone.utc)
        return datetime.datetime.now(datetime.timezone.utc)

    def is_within_window(self, pub_date: datetime.datetime) -> bool:
        now = datetime.datetime.now(datetime.timezone.utc)
        delta = now - pub_date
        return delta.total_seconds() <= self.window_hours * 3600

    def generate_source_id(self, source_id_prefix: str) -> str:
        # {SRC}-{YYYYMMDD}-{seq} 형식
        today_str = datetime.datetime.now().strftime("%Y%m%d")
        prefix = f"{source_id_prefix.upper()}-{today_str}-"
        
        # 오늘 이미 입력된 prefix 개수 조회
        query = "SELECT COUNT(*) as cnt FROM reports WHERE source_id LIKE ?"
        res = db.fetchone(query, (f"{prefix}%",))
        seq = (res["cnt"] if res else 0) + 1
        return f"{prefix}{seq:03d}"

    def save_snapshot(self, source_id: str, content: str, ext: str = "html") -> str:
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        target_dir = self.snapshot_dir / today_str
        target_dir.mkdir(parents=True, exist_ok=True)
        file_path = target_dir / f"{source_id}.{ext}"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        return str(file_path.as_posix())

    def parse_rss_feed(self, source_conf: dict) -> list:
        print(f"Parsing RSS Feed for {source_conf['id']} ...")
        url = source_conf["url"]
        html_text = self.fetch_url(url)
        feed = feedparser.parse(html_text)
        
        results = []
        for entry in feed.entries:
            pub_date = self.parse_pub_date(entry.get("published_parsed"))
            if not self.is_within_window(pub_date):
                continue
                
            title = entry.get("title", "No Title")
            link = entry.get("link", url)
            summary = entry.get("summary", "")
            if not summary and "content" in entry:
                summary = entry.content[0].value
                
            # HTML 태그 제거
            summary_clean = BeautifulSoup(summary, "html.parser").get_text()[:300]
            
            results.append({
                "title": title,
                "url": link,
                "published_date": pub_date.strftime("%Y-%m-%d"),
                "summary": summary_clean,
                "raw_content": entry.get("summary", "") or entry.get("description", "")
            })
        return results

    def parse_mandiant_html(self, source_conf: dict) -> list:
        # Mandiant (Google Cloud Blog) 특화 파서
        # WIZ JSON serialization 또는 HTML 내 /blog/ 링크 및 제목 파싱
        print(f"Parsing Mandiant HTML for {source_conf['id']} ...")
        url = "https://cloud.google.com/blog/topics/threat-intelligence"
        html_text = self.fetch_url(url)
        
        soup = BeautifulSoup(html_text, "html.parser")
        results = []
        
        # 1. HTML 내 모든 blog 포스팅 링크 수집
        # URL 형태: https://cloud.google.com/blog/topics/threat-intelligence/research-and-analysis-or-similar
        # 또는 상대 경로 /blog/topics/threat-intelligence/...
        links = []
        for a in soup.find_all("a"):
            href = a.get("href") or ""
            if "/blog/" in href and ("threat-intelligence" in href or "mandiant" in href):
                if href.startswith("/"):
                    href = "https://cloud.google.com" + href
                title = a.text.strip()
                if title and len(title) > 10 and href not in [l["url"] for l in links]:
                    links.append({"title": title, "url": href})
                    
        # 2. 만약 WIZ global data가 있다면 정규식으로 추가 추출
        # WIZ array 내에서 /blog/ 포스트 링크 추출
        urls_in_wiz = re.findall(r'https://cloud\.google\.com/blog/topics/threat-intelligence/[a-zA-Z0-9\-]+', html_text)
        for u in set(urls_in_wiz):
            if u not in [l["url"] for l in links]:
                # 제목은 URL 구조에서 유추하거나 기본 제목 부여 (LLM이 나중에 수정할 것임)
                slug = u.split("/")[-1].replace("-", " ").title()
                links.append({"title": slug, "url": u})

        # 필터링 및 리포트 데이터 포맷팅 (날짜는 오늘 날짜 폴백 후 LLM 갱신 예정)
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        for item in links[:10]: # 최근 10개만
            results.append({
                "title": item["title"],
                "url": item["url"],
                "published_date": today_str,
                "summary": "Mandiant threat intelligence report.",
                "raw_content": html_text  # 전체 페이지 또는 이후 개별 페이지 스크래핑을 위해 HTML 저장
            })
        return results

    def parse_lumen_html(self, source_conf: dict) -> list:
        # Lumen Black Lotus Labs 특화 파서
        print(f"Parsing Lumen HTML for {source_conf['id']} ...")
        url = "https://blog.lumen.com/"
        html_text = self.fetch_url(url)
        
        soup = BeautifulSoup(html_text, "html.parser")
        results = []
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        
        links = []
        for a in soup.find_all("a"):
            href = a.get("href") or ""
            # https://www.lumen.com/blog/en-us/... 또는 상대경로 /blog/...
            if "lumen.com/blog/en-us/" in href or (href.startswith("/blog/") and "en-us" in href):
                if href.startswith("/"):
                    href = "https://www.lumen.com" + href
                title = a.text.strip()
                # Black Lotus Labs 글만 타겟팅하거나 주요 분석 글 수집
                if title and len(title) > 10 and href not in [l["url"] for l in links]:
                    links.append({"title": title, "url": href})
                    
        for item in links[:10]:
            results.append({
                "title": item["title"],
                "url": item["url"],
                "published_date": today_str,
                "summary": "Lumen Black Lotus Labs threat intelligence blog post.",
                "raw_content": html_text
            })
        return results

    def collect(self) -> list:
        print("Starting Feed Collection...")
        all_reports = []
        
        for source in self.feeds_config:
            fid = source["id"]
            ftype = source["type"]
            url = source["url"]
            
            try:
                # 1. 중복 수집 방지: 이미 DB에 등록된 URL인지 확인
                # (중복 제거 기준: source_url)
                check_query = "SELECT source_id FROM reports WHERE source_url = ?"
                
                # HTML 크롤링 또는 RSS 파싱 실행
                articles = []
                if fid == "mandiant" or ftype == "html_crawl" and fid == "mandiant":
                    articles = self.parse_mandiant_html(source)
                elif fid == "lumen_bll" or ftype == "html_crawl" and fid == "lumen_bll":
                    articles = self.parse_lumen_html(source)
                elif ftype == "rss" or ftype == "atom":
                    articles = self.parse_rss_feed(source)
                elif ftype == "json":
                    # CISA KEV JSON 등
                    html_text = self.fetch_url(url)
                    articles = self.parse_json_feed(source, html_text)
                else:
                    # 기타 API/RSS 기본 파싱
                    articles = self.parse_rss_feed(source)
                
                for art in articles:
                    # 중복 체크
                    if db.fetchone(check_query, (art["url"],)):
                        # 이미 가져온 보고서이면 스킵
                        continue
                        
                    # 2. Source ID 생성
                    source_id = self.generate_source_id(fid)
                    
                    # 3. Snapshot 저장
                    snapshot_path = self.save_snapshot(source_id, art["raw_content"])
                    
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
                            "기타",                # 기본값 (analysis.py에서 갱신 예정)
                            None,                  # campaign_actor (analysis.py에서 갱신 예정)
                            art["title"],
                            source["name"],
                            art["published_date"],
                            art["url"],
                            "html",
                            art["summary"],
                            "Medium",              # 기본값
                            "mapped",              # 기본값
                            0.0,                   # 기본값
                            snapshot_path,
                            ingested_at
                        )
                    )
                    
                    all_reports.append(source_id)
                    print(f"Successfully ingested feed report: {source_id} ({art['title'][:40]})")
                    
            except Exception as e:
                # 소스 실패 격리
                print(f"[Error] Failed to collect from source {fid}: {e}")
                continue
                
        return all_reports

    def parse_json_feed(self, source_conf: dict, raw_json_text: str) -> list:
        # CISA KEV JSON 등
        import json
        data = json.loads(raw_json_text)
        results = []
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        
        # KEV JSON 의 구조 파싱
        title = data.get("title", "CISA KEV Catalog")
        vulnerabilities = data.get("vulnerabilities", [])
        
        # CISA KEV는 카탈로그 전체가 1개 파일로 옵니다.
        # 최근 48시간 이내에 추가된 KEV가 있는지 확인하거나, 전체 요약본을 reports에 1개 행으로 넣습니다.
        # 여기서는 전체 카탈로그 요약 보고서 형태로 1건 적재합니다.
        results.append({
            "title": f"{title} - Released {data.get('dateReleased', today_str)}",
            "url": source_conf["url"],
            "published_date": today_str,
            "summary": f"CISA KEV catalog update. Count: {data.get('count', 0)}",
            "raw_content": raw_json_text
        })
        return results

if __name__ == "__main__":
    collector = FeedCollector()
    collector.collect()
