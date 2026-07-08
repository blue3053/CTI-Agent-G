import os
import re
import datetime
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db
from src.llm.client import gemini_client
from src.utils.ioc_regex import validate_ioc_format
from src.pipeline.dedup_refine import DedupRefine

class IoCExtractor:
    def __init__(self):
        self.config = settings.config
        self.prompt_path = Path("src/llm/prompts/extract.txt")
        self.lifecycle_config = self.config.get("lifecycle", {})

    def load_prompt(self, report_text: str) -> str:
        with open(self.prompt_path, "r", encoding="utf-8") as f:
            template = f.read()
        return template.replace("{{REPORT_TEXT}}", report_text)

    def defang_normalization(self, value: str) -> str:
        # hxxp://, hxxps://, [.] 등을 복원하는 defang 정규화
        normalized = value.replace("hxxps://", "https://").replace("hxxp://", "http://")
        normalized = normalized.replace("HXXP://", "http://").replace("HXXPS://", "https://")
        # 대괄호, 중괄호, 소괄호 안의 문자 대체 ([.], (.), {.})
        for brackets in [("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[@]", "@")]:
            normalized = normalized.replace(brackets[0], brackets[1])
        return normalized.strip()

    def calculate_expiry_at(self, last_seen_str: str, scope: str, context: str) -> str or None:
        # hash_md5, hash_sha1, hash_sha256는 만료 없음 (None)
        if "hash" in scope:
            return None
            
        last_seen = datetime.datetime.strptime(last_seen_str, "%Y-%m-%d")
        
        # relay_node 특수 규칙: relay_node_expiry_days = 14
        if context == "relay_node":
            days = self.lifecycle_config.get("relay_node_expiry_days", 14)
        else:
            expiry_days_map = self.lifecycle_config.get("expiry_days", {})
            days = expiry_days_map.get(scope, 30)
            
        expiry_date = last_seen + datetime.timedelta(days=days)
        return expiry_date.strftime("%Y-%m-%d")

    def parse_extracted_date(self, extracted_str: str, fallback_date: str) -> tuple:
        # 날짜가 YYYY-MM-DD 형식인지 정규식 검사
        if not extracted_str:
            return fallback_date, "report_date_fallback"
            
        match = re.search(r"(\d{4})-(\d{2})-(\d{2})", extracted_str)
        if match:
            return match.group(0), "observed_in_report"
        return fallback_date, "report_date_fallback"

    def run(self) -> int:
        print("Running IoC Extraction...")
        # 1. ioc_extract 대상 reports 조회 (html 포맷이고 ioc_extract를 아직 안 거친 보고서)
        # reports.source_id가 iocs 테이블의 source_id에 아예 없는 것들을 대상으로 수행
        query = """
            SELECT r.source_id, r.raw_text_path, r.published_date
            FROM reports r
            WHERE r.report_format = 'html'
              AND r.source_id NOT IN (SELECT DISTINCT source_id FROM iocs)
        """
        target_reports = db.fetchall(query)
        print(f"Found {len(target_reports)} reports targeting extraction.")

        total_extracted_count = 0
        valid_scopes = {'ip','domain','url','cert','jarm','ja3','hash_md5','hash_sha1','hash_sha256','email','mutex','filepath'}

        for report in target_reports:
            source_id = report["source_id"]
            raw_path = report["raw_text_path"]
            published_date = report["published_date"]

            if not raw_path or not Path(raw_path).exists():
                print(f"[Warning] Snapshot file for {source_id} not found at {raw_path}")
                continue

            with open(raw_path, "r", encoding="utf-8") as f:
                raw_text = f.read()

            # 2. LLM 호출
            prompt = self.load_prompt(raw_text)
            try:
                extracted_iocs = gemini_client.call_gemini(prompt, model_key="extract_model")
                if not isinstance(extracted_iocs, list):
                    print(f"[Warning] Extract model did not return a list for {source_id}")
                    continue
            except Exception as e:
                print(f"[Error] Failed to extract from {source_id}: {e}")
                continue

            # 3. 3단 검증 수행
            ingested_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            
            for item in extracted_iocs:
                raw_form = item.get("raw_form")
                scope = item.get("ioc_scope")
                context = item.get("context", "unknown")
                observed_date_str = item.get("observed_date")

                if not raw_form or not scope:
                    continue

                # 3.1 원문 대조 검증 (raw_form 이 원본 스냅샷 텍스트에 포함되어 있는지)
                if raw_form not in raw_text:
                    print(f"[Discarded - Hallucination] raw_form '{raw_form}' not present in raw text of {source_id}")
                    continue

                # 3.2 defang 정규화
                ioc_value = self.defang_normalization(raw_form)

                # 3.3 형식 검증 (regex)
                if not validate_ioc_format(ioc_value, scope):
                    print(f"[Discarded - Regex Mismatch] ioc_value '{ioc_value}' does not match regex for scope '{scope}'")
                    continue

                if scope not in valid_scopes:
                    continue

                # 3.4 관측 시점 결정
                first_seen, first_seen_basis = self.parse_extracted_date(observed_date_str, published_date)
                last_seen = published_date # 초기 last_seen은 보고서 공개일로 설정
                
                # 만료일 계산
                expiry_at = self.calculate_expiry_at(last_seen, scope, context)

                # ioc_id 채번
                ioc_seq_query = "SELECT COUNT(*) as cnt FROM iocs"
                ioc_seq_res = db.fetchone(ioc_seq_query)
                ioc_id = f"IOC-{((ioc_seq_res['cnt'] if ioc_seq_res else 0) + 1):06d}"

                # 중복 조회 및 재관측 전이 수행
                refine = DedupRefine()
                dedup_result = refine.process_reobservation(ioc_value, scope, last_seen, source_id)
                if dedup_result != "new":
                    # 재관측(기존 IoC 갱신)으로 처리되었으므로 새롭게 insert 하지 않고 넘어감
                    total_extracted_count += 1
                    continue

                try:
                    db.execute(
                        """
                        INSERT INTO iocs (
                            ioc_id, source_id, ioc_value, raw_form, ioc_scope, context,
                            first_seen, first_seen_basis, last_seen, last_seen_basis, ingested_at,
                            status, vetting_score, expiry_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ioc_id,
                            source_id,
                            ioc_value,
                            raw_form,
                            scope,
                            context,
                            first_seen,
                            first_seen_basis,
                            last_seen,
                            "initial",
                            ingested_at,
                            "pending",
                            0.0,
                            expiry_at
                        )
                    )
                    total_extracted_count += 1
                    print(f"Successfully extracted indicator: {ioc_id} ({ioc_value})")
                except Exception as e:
                    continue

        return total_extracted_count

if __name__ == "__main__":
    extractor = IoCExtractor()
    extractor.run()
