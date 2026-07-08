import os
import sys
import datetime
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db
from src.collectors.feed_collector import FeedCollector
from src.collectors.search_collector import SearchCollector
from src.collectors.ioc_feed_collector import IoCFeedCollector
from src.pipeline.ioc_extract import IoCExtractor
from src.pipeline.analysis import ThreatAnalysis
from src.pipeline.ioc_vetting import IoCVetter
from src.pipeline.register_builder import RegisterBuilder
from src.lifecycle.lifecycle import IoCLifecycle
from src.utils.reports_generator import ReportsGenerator
from src.pipeline.dedup_refine import DedupRefine
from src.pipeline.qa_gate import QAGate

class CTIOrchestrator:
    def __init__(self):
        self.config = settings.config
        self.log_path = Path("logs/coordinator.log")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.vetter = IoCVetter()

    def log(self, message: str, level="INFO"):
        time_str = datetime.datetime.now().isoformat()
        log_line = f"[{time_str}] [{level}] {message}"
        print(log_line)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(log_line + "\n")

    def run_qa_gate(self) -> tuple:
        """
        QA Gate: 배포 직전 최종 무결성 및 오탐 검사
        @return: (is_passed: bool, reason: str)
        """
        self.log("Running QA Gate Integrity Checks...")

        # 1. approved 상태 지표 중 allowlist 매칭된 지표(누출)가 있는지 전수 대조
        approved_iocs = db.fetchall(
            "SELECT ioc_id, ioc_value, ioc_scope FROM iocs WHERE status LIKE 'approved_%'"
        )
        for ioc in approved_iocs:
            match = self.vetter.match_allowlist(ioc["ioc_value"], ioc["ioc_scope"])
            if match:
                err_msg = f"Allowlist Leak Detected! Approved indicator {ioc['ioc_id']} ({ioc['ioc_value']}) matches allowlist: {match}"
                self.log(err_msg, "CRITICAL")
                return False, f"allowlist_leak:{ioc['ioc_value']}"

        # 2. 지표 급증(Volume Anomaly) 검사
        # 오늘 승인된 수량
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        today_approved = db.fetchone(
            "SELECT COUNT(*) as cnt FROM iocs WHERE status LIKE 'approved_%' AND deployed_at LIKE ?",
            (f"{today_str}%",)
        )["cnt"]

        # 과거 7일간 일평균 승인 수량 계산
        past_7_days = []
        for i in range(1, 8):
            d_str = (datetime.datetime.now() - datetime.timedelta(days=i)).strftime("%Y-%m-%d")
            cnt = db.fetchone(
                "SELECT COUNT(*) as cnt FROM iocs WHERE status LIKE 'approved_%' AND deployed_at LIKE ?",
                (f"{d_str}%",)
            )["cnt"]
            past_7_days.append(cnt)
        
        avg_past = sum(past_7_days) / len(past_7_days) if past_7_days else 0.0

        self.log(f"Volume Check - Today Approved: {today_approved}, Past 7-day Avg: {avg_past:.2f}")
        
        # 오늘 승인이 10개 이상이고 과거 평균의 200%(2배)를 초과하는 경우 경보
        if today_approved >= 10 and today_approved > (2.0 * avg_past):
            warn_msg = f"Volume Anomaly Spike Detected! Today: {today_approved} approved, 7-day Avg: {avg_past:.2f}"
            self.log(warn_msg, "WARNING")
            # 경고가 떠도 배포 자체는 진행하되, QA Gate status는 true이나 warning 태그 동봉
            # 단, 설계서에 따라 "비정상 지표 급증 시 번들 출력을 홀딩"하려 한다면 FAIL을 리턴해야 함
            # 여기서는 배포를 홀딩하기 위해 False 리턴하도록 보수적 결정(D6 배포 차단)
            return False, "volume_anomaly_spike"

        # 3. QAGate 객체 호출 및 정밀 검증
        qa_gate_passed, failed_iocs, qa_logs = QAGate().verify()
        for log_msg in qa_logs:
            self.log(log_msg, "WARNING" if qa_gate_passed else "ERROR")

        if failed_iocs:
            self.log(f"QA Gate found {len(failed_iocs)} failed indicators. Excluding them by setting status to rejected...", "WARNING")
            for item in failed_iocs:
                ioc_id = item["ioc_id"]
                val = item["ioc_value"]
                reason = item["reason"]
                
                db.execute(
                    "UPDATE iocs SET status = 'rejected', decision_reason = ? WHERE ioc_id = ?",
                    (f"qa_gate_failed:{reason}", ioc_id)
                )
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'qa_gate', 'reject', ?)",
                    (ioc_id, datetime.datetime.now(datetime.timezone.utc).isoformat(), f"qa_gate_failed:{reason}")
                )
                self.log(f"Excluded {ioc_id} ({val}) from deployment package due to {reason}", "INFO")

        self.log("QA Gate: PASS")
        return True, "pass"

    def run_pipeline(self) -> bool:
        self.log("==================================================")
        print("          AntiGravity CTI Pipeline Run Started    ")
        self.log("==================================================")

        today_str = datetime.datetime.now().strftime("%Y-%m-%d")

        try:
            # Step 1: 수집 엔진 구동
            self.log("Step 1: Running Threat Collectors Ingestion...")
            FeedCollector().collect()
            SearchCollector().collect()
            IoCFeedCollector().collect_threatfox()

            # Step 1.5: 중복 제거 및 사건 클러스터링
            self.log("Step 1.5: Running Deduplication, Refinement & Clustering...")
            DedupRefine().run()

            # Step 2: IoC 추출 (3-Way check)
            self.log("Step 2: Running IoC Extraction (3-Way Check)...")
            IoCExtractor().run()

            # Step 3: 위협 프로파일링 및 연관도 분석
            self.log("Step 3: Running Threat Analysis & Relevance Scoring...")
            ThreatAnalysis().run()

            # Step 4: Vetting 게이트 심사
            self.log("Step 4: Running Vetting Safety Gates...")
            IoCVetter().run_vetting()

            # Step 5: QA Gate 무결성 체크
            is_passed, qa_reason = self.run_qa_gate()
            if not is_passed:
                self.log(f"[Hold] QA Gate Failed ({qa_reason}). Halting register and bundle package creation.", "ERROR")
                # 실패 이력을 decisions 에 기록하여 추적성 제공
                return False

            # Step 6: 대장 및 STIX 배포 번들 생성 (QA Gate 통과 시에만)
            self.log("Step 6: Building Excel Register & STIX 2.1 Bundles...")
            RegisterBuilder().run()

            # Step 7: 수명 주기 관리
            self.log("Step 7: Executing Aging Transitions & Expirations...")
            IoCLifecycle().run()

            # Step 8: Markdown 보고서 생성
            self.log("Step 8: Generating Markdown Threat Reports...")
            ReportsGenerator().generate_daily_report(today_str)
            ReportsGenerator().generate_weekly_report(today_str)

            self.log("==================================================")
            print("          AntiGravity CTI Pipeline Run Completed Successfully")
            self.log("==================================================")
            return True

        except Exception as e:
            self.log(f"CTI Orchestrator execution encountered critical exception: {e}", "CRITICAL")
            import traceback
            self.log(traceback.format_exc(), "CRITICAL")
            return False

if __name__ == "__main__":
    orchestrator = CTIOrchestrator()
    orchestrator.run_pipeline()
