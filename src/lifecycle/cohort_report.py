import datetime
from collections import defaultdict
from pathlib import Path
from src.db.dao import db

class CohortReportGenerator:
    def __init__(self):
        pass

    def generate(self) -> str:
        print("Generating Cohort Report...")
        
        # 1. expired 지표들 조회
        expired_iocs = db.fetchall(
            """
            SELECT ioc_id, ioc_scope, expiry_at
            FROM iocs
            WHERE status = 'expired' AND expiry_at IS NOT NULL
            """
        )
        
        if not expired_iocs:
            report_text = "# Cohort Expiration Analysis Report\n\nNo expired indicators found in the database."
            self.write_report(report_text)
            return report_text

        # 2. 코호트 그룹핑: (expiry_month, scope) -> list of ioc_ids
        cohorts = defaultdict(list)
        ioc_expiry_map = {}
        for ioc in expired_iocs:
            ioc_id = ioc["ioc_id"]
            scope = ioc["ioc_scope"]
            expiry_at = ioc["expiry_at"] # YYYY-MM-DD
            try:
                dt = datetime.datetime.strptime(expiry_at, "%Y-%m-%d")
                month_str = dt.strftime("%Y-%m")
                cohorts[(month_str, scope)].append(ioc_id)
                ioc_expiry_map[ioc_id] = dt
            except Exception:
                continue

        # 3. 각 코호트별 분석 수행
        report_lines = [
            "# Cohort Expiration Analysis Report",
            f"Generated at: {datetime.datetime.now().isoformat()}",
            "",
            "| Cohort Month | Scope | Size | Reobserved (90d) | Reobservation Rate | Median Days to Reobs | Recommendation |",
            "|---|---|---|---|---|---|---|",
        ]

        # 이전 월들의 통계를 캐시해둠 (3개월 연속 < 1% 규칙 검증용)
        scope_month_rates = defaultdict(dict)

        # 정렬된 코호트 키들
        sorted_keys = sorted(cohorts.keys(), key=lambda x: (x[1], x[0]))

        for month_str, scope in sorted_keys:
            ioc_ids = cohorts[(month_str, scope)]
            size = len(ioc_ids)
            
            reobserved_count = 0
            days_to_reobs_list = []

            for ioc_id in ioc_ids:
                # 90일 내의 재관측 이력 조회 (days_after_expiry 가 0에서 90 사이인 것)
                reobs = db.fetchall(
                    "SELECT days_after_expiry FROM reobservations WHERE ioc_id = ? AND days_after_expiry BETWEEN 0 AND 90",
                    (ioc_id,)
                )
                if reobs:
                    reobserved_count += 1
                    for r in reobs:
                        if r["days_after_expiry"] is not None:
                            days_to_reobs_list.append(r["days_after_expiry"])

            reobs_rate = (reobserved_count / size * 100) if size > 0 else 0.0
            scope_month_rates[scope][month_str] = reobs_rate
            
            # median 계산
            median_days = 0.0
            if days_to_reobs_list:
                sorted_days = sorted(days_to_reobs_list)
                n = len(sorted_days)
                if n % 2 == 1:
                    median_days = float(sorted_days[n // 2])
                else:
                    median_days = (sorted_days[n // 2 - 1] + sorted_days[n // 2]) / 2.0

            # 권고 판정 규칙
            recommendation = ""
            if size < 30:
                recommendation = "표본 부족, 분기 집계로 이월"
            else:
                if reobs_rate > 5.0:
                    recommendation = "상향 검토 (수명 연장 권고)"
                elif reobs_rate < 1.0:
                    # 3개월 연속 < 1% 검사
                    try:
                        cur_dt = datetime.datetime.strptime(month_str + "-01", "%Y-%m-%d")
                        # 1개월 전
                        prev1_dt = cur_dt - datetime.timedelta(days=15)
                        prev1_str = prev1_dt.strftime("%Y-%m")
                        # 2개월 전
                        prev2_dt = prev1_dt - datetime.timedelta(days=32)
                        prev2_str = prev2_dt.strftime("%Y-%m")
                        
                        rate1 = scope_month_rates[scope].get(prev1_str)
                        rate2 = scope_month_rates[scope].get(prev2_str)
                        
                        if rate1 is not None and rate1 < 1.0 and rate2 is not None and rate2 < 1.0:
                            recommendation = "단축 검토 (3개월 연속 <1% 임계치 미달)"
                        else:
                            recommendation = "단축 검토 (유지 관찰)"
                    except Exception:
                        recommendation = "단축 검토 (유지 관찰)"
                else:
                    recommendation = "적정 수준 유지"

            report_lines.append(
                f"| {month_str} | {scope} | {size} | {reobserved_count} | {reobs_rate:.2f}% | {median_days:.1f} | {recommendation} |"
            )

        report_text = "\n".join(report_lines)
        self.write_report(report_text)
        return report_text

    def write_report(self, text: str):
        output_dir = Path("output")
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "cohort_recommendations.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"[Cohort Report] Report written to {report_path}")
