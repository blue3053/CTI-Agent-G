import os
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db
from src.llm.client import gemini_client
from src.utils.mitre_groups import mitre_groups

class ThreatAnalysis:
    def __init__(self):
        self.config = settings.config
        self.interest_profile = self.config.get("interest_profile", {})
        self.prompt_path = Path("src/llm/prompts/analysis.txt")

    def load_prompt(self, report_text: str) -> str:
        with open(self.prompt_path, "r", encoding="utf-8") as f:
            template = f.read()
        return template.replace("{{REPORT_TEXT}}", report_text)

    def calculate_relevance_score(self, products: list, industries: list, regions: list) -> float:
        # interest_profile: products, industries, regions
        target_products = [p.lower() for p in self.interest_profile.get("products", [])]
        target_industries = [i.lower() for i in self.interest_profile.get("industries", [])]
        target_regions = [r.lower() for r in self.interest_profile.get("regions", [])]

        score = 0.0
        # 매칭 제품당 3.0점
        for p in products:
            if p.lower() in target_products:
                score += 3.0
        # 매칭 산업당 2.0점
        for ind in industries:
            if ind.lower() in target_industries:
                score += 2.0
        # 매칭 지역당 1.0점
        for reg in regions:
            if reg.lower() in target_regions:
                score += 1.0
        return score

    def run(self) -> int:
        print("Running Threat Analysis...")
        # 1. 분석되지 않은 보고서 조회 (summary가 기본 요약이거나 campaign_actor가 미결정인 신규 보고서)
        # 또는 간단히 threat_type이 '기타'이고 campaign_actor가 없는 reports
        query = """
            SELECT source_id, raw_text_path 
            FROM reports 
            WHERE threat_type = '기타' AND campaign_actor IS NULL
        """
        target_reports = db.fetchall(query)
        print(f"Found {len(target_reports)} reports targeting analysis.")

        analyzed_count = 0
        valid_threat_types = {'취약점악용', '랜섬웨어', 'APT', '피싱', '공급망', '유출', 'DDoS', '기타'}
        valid_severities = {'Critical', 'High', 'Medium', 'Low'}

        for report in target_reports:
            source_id = report["source_id"]
            raw_path = report["raw_text_path"]

            if not raw_path or not Path(raw_path).exists():
                continue

            with open(raw_path, "r", encoding="utf-8") as f:
                raw_text = f.read()

            prompt = self.load_prompt(raw_text)
            try:
                analysis_result = gemini_client.call_gemini(prompt, model_key="analysis_model")
                if not analysis_result:
                    continue
            except Exception as e:
                print(f"[Error] Failed to analyze {source_id}: {e}")
                continue

            threat_type = analysis_result.get("threat_type", "기타")
            if threat_type not in valid_threat_types:
                threat_type = "기타"

            actor_raw = analysis_result.get("campaign_actor")
            alias_status = "mapped"
            campaign_actor = None
            
            if actor_raw:
                # MITRE canonical name으로 치환 시도
                canonical = mitre_groups.get_canonical_name(actor_raw)
                
                # STIX에 존재하지 않는 명칭인지 검사
                resolved_canonical = mitre_groups.get_canonical_name(canonical)
                mitre_info = mitre_groups.groups.get(resolved_canonical)
                
                if not mitre_info:
                    # 미매핑 명칭 (Storm-*, UAT-* 등) -> alias_status=unmapped로 보존
                    alias_status = "unmapped"
                    campaign_actor = actor_raw
                else:
                    campaign_actor = resolved_canonical

            confidence = analysis_result.get("attribution_confidence", "unknown")
            if confidence not in {"confirmed", "suspected", "unknown"}:
                confidence = "unknown"

            severity = analysis_result.get("severity", "Medium")
            if severity not in valid_severities:
                severity = "Medium"

            summary = analysis_result.get("summary", "No summary provided.")

            # relevance score 계산
            extracted_products = analysis_result.get("extracted_products", [])
            extracted_industries = analysis_result.get("extracted_industries", [])
            extracted_regions = analysis_result.get("extracted_regions", [])
            
            relevance_score = self.calculate_relevance_score(
                extracted_products, extracted_industries, extracted_regions
            )

            # DB 업데이트
            db.execute(
                """
                UPDATE reports
                SET threat_type = ?,
                    campaign_actor = ?,
                    attribution_confidence = ?,
                    severity = ?,
                    summary = ?,
                    alias_status = ?,
                    relevance_score = ?
                WHERE source_id = ?
                """,
                (
                    threat_type,
                    campaign_actor,
                    confidence,
                    severity,
                    summary,
                    alias_status,
                    relevance_score,
                    source_id
                )
            )
            analyzed_count += 1
            print(f"Successfully analyzed report {source_id}: Actor={campaign_actor} ({confidence}), Score={relevance_score}")

        return analyzed_count

if __name__ == "__main__":
    analysis = ThreatAnalysis()
    analysis.run()
