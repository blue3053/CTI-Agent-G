import os
import json
import datetime
import requests
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db

class IoCFeedCollector:
    def __init__(self):
        self.config = settings.config
        self.github_token = os.getenv("GITHUB_TOKEN")
        self.otx_api_key = os.getenv("OTX_API_KEY")
        self.structured_sources = self.config.get("sources", {}).get("structured_ioc_sources", [])
        self.snapshot_dir = Path("output/snapshots")
        self.rules_dir = Path("output/rules")

    def get_github_headers(self):
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "CTI-Agent"
        }
        if self.github_token:
            headers["Authorization"] = f"token {self.github_token}"
        return headers

    def save_rules(self, source_id: str, filename: str, content: str):
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        file_path = self.rules_dir / f"{source_id}_{filename}"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Saved rule file to {file_path}")

    def generate_synthetic_report(self, fid: str, title: str, url: str) -> str:
        # 합성 보고서 생성 및 reports 테이블 적재
        today_str = datetime.datetime.now().strftime("%Y%m%d")
        prefix = f"{fid.upper()}-{today_str}-"
        
        query = "SELECT COUNT(*) as cnt FROM reports WHERE source_id LIKE ?"
        res = db.fetchone(query, (f"{prefix}%",))
        seq = (res["cnt"] if res else 0) + 1
        source_id = f"{prefix}{seq:03d}"
        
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
                title,
                fid.upper(),
                datetime.datetime.now().strftime("%Y-%m-%d"),
                url,
                "json",
                f"Synthetic report for structured IoC feed {fid}",
                "High",
                "mapped",
                0.0,
                None,
                ingested_at
            )
        )
        return source_id

    def collect_threatfox(self):
        print("Collecting from ThreatFox...")
        url = "https://threatfox-api.abuse.ch/api/v1/"
        payload = {"query": "get_iocs", "days": 1}
        try:
            res = requests.post(url, json=payload, timeout=20)
            if res.status_code == 200:
                data = res.json()
                if data.get("query_status") == "ok":
                    iocs = data.get("data", [])
                    if not iocs:
                        print("No new ThreatFox indicators.")
                        return
                    
                    # 합성 보고서 등록
                    source_id = self.generate_synthetic_report("threatfox", "ThreatFox Daily Indicators Feed", url)
                    
                    # 수집 시각
                    ingested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    
                    count = 0
                    for item in iocs:
                        # iocs 테이블에 삽입 시도 (중복 무시 또는 ON CONFLICT DO NOTHING은 unique 제약조건으로 처리)
                        # unique(ioc_value, ioc_scope)
                        ioc_value = item.get("ioc")
                        raw_form = item.get("ioc") # 원형 보존
                        ioc_type = item.get("ioc_type")
                        
                        # scope 매핑
                        scope = "unknown"
                        if "ip" in ioc_type:
                            scope = "ip"
                        elif "domain" in ioc_type:
                            scope = "domain"
                        elif "url" in ioc_type:
                            scope = "url"
                        elif "hash" in ioc_type:
                            if "md5" in ioc_type:
                                scope = "hash_md5"
                            elif "sha1" in ioc_type:
                                scope = "hash_sha1"
                            elif "sha256" in ioc_type:
                                scope = "hash_sha256"
                        else:
                            # 매핑되지 않은 것은 filepath, mutex, cert 등 유추
                            scope = "filepath" if "file" in ioc_type else "domain"
                        
                        # iocs 테이블 CHECK 제약 조건에 있는 12개 값만 허용
                        valid_scopes = {'ip','domain','url','cert','jarm','ja3','hash_md5','hash_sha1','hash_sha256','email','mutex','filepath'}
                        if scope not in valid_scopes:
                            continue
                            
                        # ioc_id 생성
                        ioc_seq_query = "SELECT COUNT(*) as cnt FROM iocs"
                        ioc_seq_res = db.fetchone(ioc_seq_query)
                        ioc_id = f"IOC-{((ioc_seq_res['cnt'] if ioc_seq_res else 0) + 1):06d}"
                        
                        # first_seen 및 last_seen
                        first_seen = item.get("first_seen", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                        first_seen_date = first_seen.split(" ")[0]
                        
                        try:
                            db.execute(
                                """
                                INSERT INTO iocs (
                                    ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
                                    first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
                                    status, vetting_score
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    ioc_id,
                                    source_id,
                                    ioc_value,
                                    raw_form,
                                    scope,
                                    "malicious",
                                    first_seen_date,
                                    "feed_first_seen",
                                    first_seen_date,
                                    "initial",
                                    ingested_at,
                                    "pending",
                                    0.0
                                )
                            )
                            count += 1
                        except Exception:
                            # 중복 삽입 에러(Unique constraint)는 무시
                            continue
                    print(f"Ingested {count} indicators from ThreatFox.")
            else:
                print(f"ThreatFox request failed with status: {res.status_code}")
        except Exception as e:
            print(f"Error collecting ThreatFox: {e}")

    def collect_github_sources(self):
        # GitHub structured_ioc_sources 커밋 diff 기반 파싱
        print("Collecting from GitHub structured sources...")
        for source in self.structured_sources:
            fid = source["id"]
            stype = source["type"]
            
            if stype != "github_repo" and stype != "github_org":
                continue
                
            repo = source.get("repo")
            org = source.get("org")
            
            if stype == "github_repo" and repo:
                self.process_github_repo(fid, repo, source.get("parse"))
            elif stype == "github_org" and org:
                for r in source.get("repos", []):
                    self.process_github_repo(fid, f"{org}/{r}", "per_repo")

    def process_github_repo(self, fid: str, repo_fullname: str, parse_rule: str):
        print(f"Processing GitHub repo {repo_fullname} (rule: {parse_rule}) ...")
        # 1. 커밋 조회 (최근 1일 커밋만 조회해 대역폭 절약)
        since_time = (datetime.datetime.now() - datetime.timedelta(days=1)).isoformat()
        commits_url = f"https://api.github.com/repos/{repo_fullname}/commits"
        params = {"since": since_time}
        
        try:
            res = requests.get(commits_url, headers=self.get_github_headers(), params=params, timeout=15)
            if res.status_code == 200:
                commits = res.json()
                if not commits:
                    print(f"No new commits for {repo_fullname}")
                    return
                
                # 합성 보고서 생성
                source_id = self.generate_synthetic_report(fid, f"GitHub Repo {repo_fullname} Update", f"https://github.com/{repo_fullname}")
                
                # 최신 커밋들에서 변경된 파일 목록 조회
                ingested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                
                for commit in commits:
                    sha = commit.get("sha")
                    commit_detail_url = f"https://api.github.com/repos/{repo_fullname}/commits/{sha}"
                    detail_res = requests.get(commit_detail_url, headers=self.get_github_headers(), timeout=15)
                    
                    if detail_res.status_code == 200:
                        files = detail_res.json().get("files", [])
                        for f in files:
                            filename = f.get("filename", "")
                            raw_url = f.get("raw_url")
                            
                            # csv, rules, yara 등의 확장자 파싱
                            if filename.endswith(".csv") or filename.endswith(".txt"):
                                file_res = requests.get(raw_url, timeout=15)
                                if file_res.status_code == 200:
                                    # 파일 내용을 라인별로 파싱하여 IoC 적재
                                    self.parse_and_insert_indicators(source_id, file_res.text, filename, ingested_at)
                            elif filename.endswith(".rules") or filename.endswith(".yar") or filename.endswith(".yara"):
                                file_res = requests.get(raw_url, timeout=15)
                                if file_res.status_code == 200:
                                    # 규칙 파일은 별도 output/rules에 저장
                                    self.save_rules(source_id, Path(filename).name, file_res.text)
            else:
                print(f"GitHub commits request failed for {repo_fullname} status: {res.status_code}")
        except Exception as e:
            print(f"Error processing GitHub repo {repo_fullname}: {e}")

    def parse_and_insert_indicators(self, source_id: str, content: str, filename: str, ingested_at: str):
        # 간단한 CSV/TXT 정형 데이터 파서
        # 라인별로 정규식 매칭 등을 시도해 IP, 도메인, URL, 해시 등을 임의 적재
        lines = content.strip().split("\n")
        count = 0
        
        # 12개 유효 scope
        valid_scopes = {'ip','domain','url','cert','jarm','ja3','hash_md5','hash_sha1','hash_sha256','email','mutex','filepath'}
        
        for line in lines:
            if not line.strip() or line.startswith("#"):
                continue
            
            # 쉼표 구분일 수 있으므로 파싱
            parts = line.split(",")
            val = parts[0].strip()
            
            # 대략적인 형태별 분류
            scope = None
            if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", val):
                scope = "ip"
            elif re.match(r"^[a-fA-F0-9]{64}$", val):
                scope = "hash_sha256"
            elif re.match(r"^[a-fA-F0-9]{32}$", val):
                scope = "hash_md5"
            elif "://" in val:
                scope = "url"
            elif "." in val:
                scope = "domain"
                
            if scope and scope in valid_scopes:
                ioc_seq_query = "SELECT COUNT(*) as cnt FROM iocs"
                ioc_seq_res = db.fetchone(ioc_seq_query)
                ioc_id = f"IOC-{((ioc_seq_res['cnt'] if ioc_seq_res else 0) + 1):06d}"
                
                try:
                    db.execute(
                        """
                        INSERT INTO iocs (
                            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
                            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
                            status, vetting_score
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ioc_id,
                            source_id,
                            val,
                            val,
                            scope,
                            "malicious",
                            datetime.datetime.now().strftime("%Y-%m-%d"),
                            "feed_first_seen",
                            datetime.datetime.now().strftime("%Y-%m-%d"),
                            "initial",
                            ingested_at,
                            "pending",
                            0.0
                        )
                    )
                    count += 1
                except Exception:
                    continue
        print(f"Ingested {count} indicators from file {filename}.")

    def collect_certfr_misp(self):
        # CERT-FR MISP 다운로드 및 파싱
        print("Collecting from CERT-FR MISP...")
        certfr_conf = next((s for s in self.structured_sources if s["id"] == "certfr_ioc"), None)
        if not certfr_conf:
            return
            
        url = certfr_conf["url"]
        try:
            # CERT-FR의 /ioc/ 페이지는 curl_cffi 로 접근하여 최신 MISP JSON/CSV 경로 획득
            res = requests.get(url, impersonate="chrome120", timeout=15)
            if res.status_code == 200:
                # 간단히 페이지 HTML 상에서 csv나 json 링크를 찾음
                soup = BeautifulSoup(res.text, "html.parser")
                links = [a.get("href") for a in soup.find_all("a") if a.get("href") and (".csv" in a.get("href") or ".json" in a.get("href"))]
                
                if links:
                    target_url = links[0]
                    if not target_url.startswith("http"):
                        target_url = "https://www.cert.ssi.gouv.fr" + target_url
                        
                    print(f"Downloading CERT-FR MISP file: {target_url}")
                    misp_res = requests.get(target_url, impersonate="chrome120", timeout=30)
                    if misp_res.status_code == 200:
                        # 합성 보고서 등록
                        source_id = self.generate_synthetic_report("certfr_ioc", f"CERT-FR MISP Indicator {Path(target_url).name}", url)
                        ingested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                        
                        # 다운로드 데이터를 파싱하여 indicators 입력
                        self.parse_and_insert_indicators(source_id, misp_res.text, Path(target_url).name, ingested_at)
        except Exception as e:
            print(f"Error collecting CERT-FR MISP: {e}")

    def collect(self):
        print("Starting IoC Feed Collection...")
        self.collect_threatfox()
        self.collect_github_sources()
        self.collect_certfr_misp()
        return True

if __name__ == "__main__":
    collector = IoCFeedCollector()
    collector.collect()
