import os
import datetime
from src.utils.config_loader import settings
from src.db.dao import db

class DedupRefine:
    def __init__(self):
        self.config = settings.config
        self.lifecycle_config = self.config.get("lifecycle", {})

    def generate_campaign_id(self) -> str:
        # CAMP-{YYYY}-{seq4} 형식
        year = datetime.datetime.now().strftime("%Y")
        prefix = f"CAMP-{year}-"
        query = "SELECT COUNT(*) as cnt FROM campaigns WHERE campaign_id LIKE ?"
        res = db.fetchone(query, (f"{prefix}%",))
        seq = (res["cnt"] if res else 0) + 1
        return f"{prefix}{seq:04d}"

    def calculate_expiry_at(self, last_seen_str: str, scope: str, context: str) -> str or None:
        if "hash" in scope:
            return None
        last_seen = datetime.datetime.strptime(last_seen_str, "%Y-%m-%d")
        if context == "relay_node":
            days = self.lifecycle_config.get("relay_node_expiry_days", 14)
        else:
            expiry_days_map = self.lifecycle_config.get("expiry_days", {})
            days = expiry_days_map.get(scope, 30)
        expiry_date = last_seen + datetime.timedelta(days=days)
        return expiry_date.strftime("%Y-%m-%d")

    def run(self) -> int:
        print("Running Deduplication & Refinement...")
        # 1. campaign_id가 부여되지 않은 reports 조회
        unassigned_reports = db.fetchall(
            "SELECT source_id, summary, threat_type, campaign_actor, attack_mapping, published_date FROM reports WHERE campaign_id IS NULL"
        )
        if not unassigned_reports:
            print("No unassigned reports found.")
            return 0

        print(f"Found {len(unassigned_reports)} unassigned reports.")
        processed_count = 0

        # 임포트 설정
        from src.llm.client import gemini_client
        import math
        import json
        import re

        def cosine_similarity(v1, v2):
            dot = sum(a * b for a, b in zip(v1, v2))
            norm_a = math.sqrt(sum(a * a for a in v1))
            norm_b = math.sqrt(sum(b * b for b in v2))
            if norm_a == 0 or norm_b == 0:
                return 0.0
            return dot / (norm_a * norm_b)

        def extract_cves(report):
            cves = set()
            mapping_str = report.get("attack_mapping")
            if mapping_str:
                try:
                    mapping = json.loads(mapping_str)
                    if isinstance(mapping, list):
                        for item in mapping:
                            if isinstance(item, str) and item.upper().startswith("CVE-"):
                                cves.add(item.upper())
                except:
                    pass
            summary = report.get("summary") or ""
            for m in re.finditer(r"CVE-\d{4}-\d+", summary, re.IGNORECASE):
                cves.add(m.group(0).upper())
            return cves

        # 각 캠페인별 이미 배정된 reports의 요약본들을 캐시해 둠
        campaign_reports = {} # campaign_id -> list of reports
        all_assigned_reports = db.fetchall(
            "SELECT source_id, campaign_id, summary, threat_type, campaign_actor, attack_mapping, published_date FROM reports WHERE campaign_id IS NOT NULL"
        )
        for r in all_assigned_reports:
            cid = r["campaign_id"]
            if cid not in campaign_reports:
                campaign_reports[cid] = []
            campaign_reports[cid].append(r)

        # 기존 캠페인 정보 캐시
        campaigns_cache = {c["campaign_id"]: dict(c) for c in db.fetchall("SELECT * FROM campaigns")}

        for report in unassigned_reports:
            source_id = report["source_id"]
            summary = report["summary"] or ""
            actor = report["campaign_actor"]
            cves = extract_cves(report)

            matched_campaign_id = None

            # Step 1: CVE / 그룹 매칭 검사
            for cid, reps in campaign_reports.items():
                # 1.1 그룹 매칭
                if actor and any(r.get("campaign_actor") == actor for r in reps):
                    matched_campaign_id = cid
                    print(f"[Dedup] Actor match: Report {source_id} matches Campaign {cid} (Actor: {actor})")
                    break

                # 1.2 CVE 매칭
                if cves:
                    for r in reps:
                        r_cves = extract_cves(r)
                        if cves.intersection(r_cves):
                            matched_campaign_id = cid
                            print(f"[Dedup] CVE match: Report {source_id} matches Campaign {cid} (CVEs: {cves})")
                            break
                    if matched_campaign_id:
                        break

            # Step 2: 임베딩 유사도 및 LLM 검증
            if not matched_campaign_id and summary:
                try:
                    report_embedding = gemini_client.get_embedding(summary)
                    
                    # 모든 기존 캠페인과의 유사성 대조
                    best_cid = None
                    best_score = 0.0
                    best_rep_summary = ""

                    for cid, reps in campaign_reports.items():
                        for r in reps:
                            r_sum = r["summary"] or ""
                            if not r_sum:
                                continue
                            r_emb = gemini_client.get_embedding(r_sum)
                            score = cosine_similarity(report_embedding, r_emb)
                            if score > best_score:
                                best_score = score
                                best_cid = cid
                                best_rep_summary = r_sum

                    # 임베딩 임계치 0.8 초과 시 3차 LLM 검증 실행
                    if best_score > 0.8:
                        llm_prompt = f"""당신은 CTI(Cyber Threat Intelligence) 분석가입니다.
다음 두 보고서의 요약을 분석하여, 이들이 동일한 사이버 위협 캠페인(동일한 목적, 동일 공격자, 유사한 타겟 및 공격 기법)에 속하는지 판단해주십시오.

[보고서 1]
요약: {summary}

[보고서 2]
요약: {best_rep_summary}

결과는 반드시 JSON 형식으로만 반환해 주십시오. 스키마:
{{
  "same_campaign": true,
  "reason": "판단 이유 설명"
}}
또는
{{
  "same_campaign": false,
  "reason": "판단 이유 설명"
}}"""
                        llm_res = gemini_client.call_gemini(
                            llm_prompt,
                            model_key="analysis_model",
                            schema={
                                "type": "OBJECT",
                                "properties": {
                                    "same_campaign": {"type": "BOOLEAN"},
                                    "reason": {"type": "STRING"}
                                },
                                "required": ["same_campaign", "reason"]
                            }
                        )
                        if llm_res and llm_res.get("same_campaign") is True:
                            matched_campaign_id = best_cid
                            print(f"[Dedup] Embedding/LLM match: Report {source_id} matches Campaign {best_cid} (Similarity: {best_score:.2f})")

                except Exception as e:
                    print(f"[Warning] Embedding or LLM call failed during dedup for {source_id}: {e}")

            # Step 3: 매칭된 캠페인이 없으면 신규 캠페인 생성
            if not matched_campaign_id:
                matched_campaign_id = self.generate_campaign_id()
                campaign_name = f"{actor or 'Unknown'} Campaign {datetime.datetime.now().strftime('%Y-%m')}"
                
                # threat_actors 매핑 시도
                actor_id = None
                if actor:
                    from src.utils.mitre_groups import mitre_groups
                    canonical = mitre_groups.get_canonical_name(actor)
                    actor_id = mitre_groups.get_mitre_id(canonical) or canonical

                db.execute(
                    """
                    INSERT INTO campaigns (campaign_id, name, status, actor_id, attribution_confidence, first_seen, last_seen)
                    VALUES (?, ?, 'new', ?, 'suspected', ?, ?)
                    """,
                    (matched_campaign_id, campaign_name, actor_id, report["published_date"], report["published_date"])
                )
                print(f"[Dedup] Created new Campaign {matched_campaign_id} for Report {source_id}")
                campaigns_cache[matched_campaign_id] = {
                    "campaign_id": matched_campaign_id,
                    "name": campaign_name,
                    "status": "new",
                    "actor_id": actor_id,
                    "first_seen": report["published_date"],
                    "last_seen": report["published_date"]
                }
                campaign_reports[matched_campaign_id] = []

            # Step 4: reports에 campaign_id 업데이트 및 캐시 갱신
            db.execute("UPDATE reports SET campaign_id = ? WHERE source_id = ?", (matched_campaign_id, source_id))
            
            # 캐시 업데이트
            updated_report = dict(report)
            updated_report["campaign_id"] = matched_campaign_id
            campaign_reports[matched_campaign_id].append(updated_report)
            
            # 캠페인 first_seen / last_seen 범위 갱신
            reps_in_camp = campaign_reports[matched_campaign_id]
            dates = [r["published_date"] for r in reps_in_camp if r.get("published_date")]
            if dates:
                min_date = min(dates)
                max_date = max(dates)
                db.execute(
                    "UPDATE campaigns SET first_seen = ?, last_seen = ? WHERE campaign_id = ?",
                    (min_date, max_date, matched_campaign_id)
                )

            processed_count += 1

        return processed_count

    def process_reobservation(self, ioc_value: str, ioc_scope: str, observed_at_date: str, source_ref: str) -> str:
        """
        신규 유입된 IoC가 이미 DB에 존재하는지 대조하고 재관측 전이를 수행합니다.
        @return: 'new' | 'reobserved' | 'reobserved_expired'
        """
        query = "SELECT ioc_id, status, last_seen, expiry_at, ioc_scope, context FROM iocs WHERE ioc_value = ? AND ioc_scope = ?"
        existing = db.fetchone(query, (ioc_value, ioc_scope))
        
        if not existing:
            return "new"
            
        ioc_id = existing["ioc_id"]
        status = existing["status"]
        context = existing["context"]
        expiry_at = existing["expiry_at"]

        # 날짜 차이 계산
        observed_date = datetime.datetime.strptime(observed_at_date, "%Y-%m-%d")
        
        if status in ("approved_detect", "approved_block", "grace"):
            # 1. last_seen 갱신 및 reobservations 기록
            # basis는 reobserved_report
            new_expiry_at = self.calculate_expiry_at(observed_at_date, ioc_scope, context)
            
            db.execute(
                """
                UPDATE iocs
                SET last_seen = ?,
                    last_seen_basis = 'reobserved_report',
                    expiry_at = ?
                WHERE ioc_id = ?
                """,
                (observed_at_date, new_expiry_at, ioc_id)
            )
            
            # reobservations 기록
            db.execute(
                """
                INSERT INTO reobservations (ioc_id, observed_at, channel, source_ref, days_after_expiry)
                VALUES (?, ?, 'report', ?, NULL)
                """,
                (ioc_id, observed_at_date, source_ref)
            )
            
            print(f"[Reobserved] Active IoC {ioc_id} ({ioc_value}) updated last_seen to {observed_at_date}")
            return "reobserved"
            
        elif status == "expired":
            # 2. expired 상태였던 경우: status -> pending 전이 및 reobservations 기록
            # days_after_expiry = observed_at - expiry_at
            days_after_expiry = 0
            if expiry_at:
                try:
                    exp_date = datetime.datetime.strptime(expiry_at, "%Y-%m-%d")
                    days_after_expiry = (observed_date - exp_date).days
                except Exception:
                    pass
            
            db.execute(
                """
                UPDATE iocs
                SET status = 'pending',
                    last_seen = ?,
                    last_seen_basis = 'reobserved_report',
                    vetting_score = 0.0 -- 재평가를 위해 점수 초기화
                WHERE ioc_id = ?
                """,
                (observed_at_date, ioc_id)
            )
            
            # reobservations 기록
            db.execute(
                """
                INSERT INTO reobservations (ioc_id, observed_at, channel, source_ref, days_after_expiry)
                VALUES (?, ?, 'report', ?, ?)
                """,
                (ioc_id, observed_at_date, source_ref, days_after_expiry)
            )
            
            print(f"[Reobserved-Expired] Expired IoC {ioc_id} ({ioc_value}) moved back to pending, days_after_expiry={days_after_expiry}")
            return "reobserved_expired"
            
        return "reobserved" # rejected 등 기타 상태는 갱신만 처리

if __name__ == "__main__":
    refine = DedupRefine()
    refine.run()
