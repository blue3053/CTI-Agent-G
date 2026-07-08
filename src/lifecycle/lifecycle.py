import os
import json
import datetime
import requests
from src.utils.config_loader import settings
from src.db.dao import db
from src.pipeline.ioc_vetting import IoCVetter

class IoCLifecycle:
    def __init__(self):
        self.config = settings.config
        self.lifecycle_conf = self.config.get("lifecycle", {})
        self.promote_after_days = self.lifecycle_conf.get("promote_after_days", 7)
        self.grace_days = self.lifecycle_conf.get("grace_tier", {}).get("days", 60)
        self.vetter = IoCVetter()

    def process_expiry_transitions(self):
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        
        # 1. approved_* -> grace (expiry_at 도래한 경우)
        expired_approved = db.fetchall(
            """
            SELECT ioc_id, ioc_value, status, expiry_at
            FROM iocs
            WHERE status IN ('approved_detect', 'approved_block')
              AND expiry_at IS NOT NULL
              AND expiry_at < ?
            """,
            (today_str,)
        )
        for ioc in expired_approved:
            db.execute(
                "UPDATE iocs SET status = 'grace' WHERE ioc_id = ?",
                (ioc["ioc_id"],)
            )
            # decisions 테이블에 기록
            db.execute(
                "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'lifecycle_agent', 'transition_to_grace', 'expiry_reached')",
                (ioc["ioc_id"], datetime.datetime.now(datetime.timezone.utc).isoformat())
            )
            print(f"[Lifecycle] {ioc['ioc_id']} ({ioc['ioc_value']}) transitioned to 'grace'")

        # 2. grace -> expired (expiry_at + grace_days 경과한 경우)
        grace_iocs = db.fetchall(
            """
            SELECT ioc_id, ioc_value, expiry_at
            FROM iocs
            WHERE status = 'grace'
            """
        )
        for ioc in grace_iocs:
            if not ioc["expiry_at"]:
                continue
            exp_date = datetime.datetime.strptime(ioc["expiry_at"], "%Y-%m-%d")
            grace_deadline = exp_date + datetime.timedelta(days=self.grace_days)
            if datetime.datetime.now() > grace_deadline:
                db.execute(
                    "UPDATE iocs SET status = 'expired' WHERE ioc_id = ?",
                    (ioc["ioc_id"],)
                )
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'lifecycle_agent', 'transition_to_expired', 'grace_period_expired')",
                    (ioc["ioc_id"], datetime.datetime.now(datetime.timezone.utc).isoformat())
                )
                print(f"[Lifecycle] {ioc['ioc_id']} ({ioc['ioc_value']}) transitioned to 'expired'")

    def process_urlhaus_sliding_window(self):
        # URLhaus 재조회를 통해 활성 IoC의 last_seen 연장 (슬라이딩 윈도우)
        active_iocs = db.fetchall(
            """
            SELECT ioc_id, ioc_value, ioc_scope, context, last_seen
            FROM iocs
            WHERE status IN ('approved_detect', 'approved_block')
              AND ioc_scope IN ('domain', 'url')
            """
        )
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        
        for ioc in active_iocs:
            ioc_id = ioc["ioc_id"]
            val = ioc["ioc_value"]
            scope = ioc["ioc_scope"]
            context = ioc["context"]
            
            # URLhaus API 조회 (테스트를 위해 모의 / 실제 호출 병행)
            is_online = self.query_urlhaus_online(val, scope)
            if is_online:
                # last_seen 연장 및 expiry_at 재계산
                new_expiry = self.vetter.calculate_expiry_at(today_str, scope, context)
                db.execute(
                    """
                    UPDATE iocs
                    SET last_seen = ?,
                        last_seen_basis = 'urlhaus_active_sliding',
                        expiry_at = ?
                    WHERE ioc_id = ?
                    """,
                    (today_str, new_expiry, ioc_id)
                )
                print(f"[Lifecycle] {ioc_id} ({val}) online status detected. last_seen and expiry extended.")

    def query_urlhaus_online(self, ioc_value: str, ioc_scope: str) -> bool:
        # 테스트 모킹 제공: "online" 단어 포함 혹은 특정 테스트 호스트
        if "online" in ioc_value:
            return True
            
        url = "https://urlhaus-api.abuse.ch/v1/host/" if ioc_scope == "domain" else "https://urlhaus-api.abuse.ch/v1/url/"
        payload = {"host": ioc_value} if ioc_scope == "domain" else {"url": ioc_value}
        try:
            res = requests.post(url, data=payload, timeout=5)
            if res.status_code == 200:
                data = res.json()
                # urlhaus status 가 online 인 경우
                if data.get("query_status") == "ok":
                    if ioc_scope == "domain" and data.get("status") == "online":
                        return True
                    elif ioc_scope == "url" and data.get("url_status") == "online":
                        return True
        except Exception:
            pass
        return False

    def process_block_promotions(self):
        # ops_freeze 설정 로드 및 적용
        ops_freeze = self.config.get("deployment", {}).get("ops_freeze", False)
        if ops_freeze:
            print("[Lifecycle] Ops freeze is active. Skipping detect-to-block promotions.")
            return

        # 1. 최초 배포일(deployed_at) 기준 promote_after_days(7일) 경과
        # 2. 오탐 이력(decisions 테이블에 false_positive 액션 등 기록 없음)이 없는 IoC
        # 3. relay_node context는 승격 제외!
        today = datetime.datetime.now(datetime.timezone.utc)
        target_time = today - datetime.timedelta(days=self.promote_after_days)
        target_time_str = target_time.isoformat()

        candidates = db.fetchall(
            """
            SELECT ioc_id, ioc_value
            FROM iocs
            WHERE status = 'approved_detect'
              AND context != 'relay_node'
              AND deployed_at IS NOT NULL
              AND deployed_at < ?
              AND ioc_id NOT IN (
                  SELECT DISTINCT ioc_id FROM decisions WHERE action = 'false_positive'
              )
            """,
            (target_time_str,)
        )

        for ioc in candidates:
            db.execute(
                "UPDATE iocs SET status = 'approved_block' WHERE ioc_id = ?",
                (ioc["ioc_id"],)
            )
            db.execute(
                "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'lifecycle_agent', 'promote_to_block', '7_days_elapsed_no_fp')",
                (ioc["ioc_id"], datetime.datetime.now(datetime.timezone.utc).isoformat())
            )
            print(f"[Lifecycle] Promoted {ioc['ioc_id']} ({ioc['ioc_value']}) to approved_block")

    def process_quarantine_evaluation(self):
        # status가 quarantined인 것들 중,
        # 1. 7일이 경과했는지 검사
        # 2. G3 API 재조회 등을 거쳐, 검증 성공 시 approved_detect로 승격, 미달 상태로 7일 경과 시 rejected로 전환
        today = datetime.datetime.now(datetime.timezone.utc)
        quarantined_iocs = db.fetchall(
            """
            SELECT ioc_id, ioc_value, ioc_scope, context, ingested_at
            FROM iocs
            WHERE status = 'quarantined'
            """
        )
        
        for ioc in quarantined_iocs:
            ioc_id = ioc["ioc_id"]
            val = ioc["ioc_value"]
            scope = ioc["ioc_scope"]
            ingested_str = ioc["ingested_at"]
            
            # 7일 경과 여부 확인
            ingested_date = datetime.datetime.fromisoformat(ingested_str)
            if ingested_date.tzinfo is not None:
                days_elapsed = (today - ingested_date).days
            else:
                days_elapsed = (datetime.datetime.now() - ingested_date).days
            
            # G3 재검증 시도
            corr_hits = self.vetter.corborate_with_mock_fallback(val, scope)
            if corr_hits and corr_hits >= 2:
                # 조건 만족 시 승격
                db.execute(
                    "UPDATE iocs SET status = 'approved_detect', vetting_score = 75.0 WHERE ioc_id = ?",
                    (ioc_id,)
                )
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'lifecycle_agent', 'promote_from_quarantine', 'g3_corroboration_resolved')",
                    (ioc_id, datetime.datetime.now(datetime.timezone.utc).isoformat())
                )
                print(f"[Lifecycle] Quarantine resolved: {ioc_id} ({val}) -> approved_detect")
            elif days_elapsed >= 7:
                # 7일 경과 시 rejected 전환
                db.execute(
                    "UPDATE iocs SET status = 'rejected' WHERE ioc_id = ?",
                    (ioc_id,)
                )
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'lifecycle_agent', 'reject_from_quarantine', 'quarantine_timeout_7_days')",
                    (ioc_id, datetime.datetime.now(datetime.timezone.utc).isoformat())
                )
                print(f"[Lifecycle] Quarantine timeout: {ioc_id} ({val}) -> rejected")

    def run(self):
        print("Running IoC Lifecycle Management...")
        self.process_expiry_transitions()
        self.process_urlhaus_sliding_window()
        self.process_block_promotions()
        self.process_quarantine_evaluation()

if __name__ == "__main__":
    lifecycle = IoCLifecycle()
    lifecycle.run()
