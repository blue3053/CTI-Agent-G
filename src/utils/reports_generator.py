import os
import datetime
from pathlib import Path
from src.db.dao import db

class ReportsGenerator:
    def __init__(self):
        self.output_dir = Path("output")

    def generate_daily_report(self, date_str: str) -> str:
        # 1. 당일(date_str) 수집된 보고서 통계
        rep_query = "SELECT COUNT(*) as cnt FROM reports WHERE ingested_at LIKE ?"
        rep_cnt = db.fetchone(rep_query, (f"{date_str}%",))["cnt"]

        # 2. 당일 수집된 지표 구분(scope)별 통계
        scope_query = """
            SELECT ioc_scope, COUNT(*) as cnt 
            FROM iocs 
            WHERE ingested_at LIKE ? 
            GROUP BY ioc_scope
        """
        scopes = db.fetchall(scope_query, (f"{date_str}%",))

        # 3. 당일 Vetting 상태 분포
        status_query = """
            SELECT status, COUNT(*) as cnt 
            FROM iocs 
            WHERE ingested_at LIKE ? 
            GROUP BY status
        """
        statuses = db.fetchall(status_query, (f"{date_str}%",))

        # 4. 당일 주요 위협 보고서 정보
        threats_query = """
            SELECT source_id, report_title, publisher, threat_type, campaign_actor, severity, relevance_score
            FROM reports
            WHERE ingested_at LIKE ? AND (severity = 'Critical' OR severity = 'High')
            ORDER BY relevance_score DESC LIMIT 5
        """
        threats = db.fetchall(threats_query, (f"{date_str}%",))

        # 토큰 비용 시뮬레이션 계산 (호출당 가상 비용 산정)
        # 입출력 평균 토큰: Input 1200, Output 800
        # Gemini 1.5 Flash 단가 기준: Input $0.075 / million, Output $0.30 / million
        llm_calls_cnt = rep_cnt * 2 # 보고서당 analysis + extract 2회 호출
        est_input_tokens = llm_calls_cnt * 1200
        est_output_tokens = llm_calls_cnt * 800
        est_cost = (est_input_tokens * 0.000000075) + (est_output_tokens * 0.00000030)

        # Markdown 보고서 본문 작성
        md = []
        md.append(f"# Cyber Threat Intelligence Daily Report ({date_str})")
        md.append(f"\nReport Generated at: {datetime.datetime.now().isoformat()}\n")
        md.append("## 1. 수집 개요")
        md.append(f"- **당일 신규 CTI 보고서 수집 건수**: {rep_cnt}건")
        
        md.append("\n### 지표 구분별 수집 현황")
        if scopes:
            md.append("| 지표 구분 | 수량 |")
            md.append("| --- | --- |")
            for s in scopes:
                md.append(f"| {s['ioc_scope'].upper()} | {s['cnt']}개 |")
        else:
            md.append("- 당일 수집된 신규 지표가 없습니다.")

        md.append("\n## 2. Vetting 심사 상태 분포")
        if statuses:
            md.append("| 심사 상태 | 수량 |")
            md.append("| --- | --- |")
            for st in statuses:
                md.append(f"| {st['status'].upper()} | {st['cnt']}개 |")
        else:
            md.append("- 당일 심사된 지표가 없습니다.")

        md.append("\n## 3. 주요 위험 위협 정보 (Critical/High)")
        if threats:
            md.append("| 보고서 ID | 제목 | 위협 유형 | 행위자 | 심각도 | 연관도 |")
            md.append("| --- | --- | --- | --- | --- | --- |")
            for t in threats:
                actor = t['campaign_actor'] or 'unknown'
                md.append(f"| {t['source_id']} | {t['report_title']} | {t['threat_type']} | {actor} | {t['severity']} | {t['relevance_score']:.1f} |")
        else:
            md.append("- 당일 수집된 Critical/High 레벨 위협이 없습니다.")

        md.append("\n## 4. 토큰 사용량 & API 비용 추정")
        md.append(f"- **총 Gemini API 호출 횟수**: {llm_calls_cnt}회")
        md.append(f"- **예상 입력 토큰**: {est_input_tokens:,} tokens")
        md.append(f"- **예상 출력 토큰**: {est_output_tokens:,} tokens")
        md.append(f"- **예상 일일 API 비용**: ${est_cost:.6f} USD")

        # 파일 저장
        target_dir = self.output_dir / date_str
        target_dir.mkdir(parents=True, exist_ok=True)
        report_path = target_dir / "daily_report.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md))
        
        print(f"[Report] Generated daily report: {report_path}")
        return "\n".join(md)

    def generate_weekly_report(self, date_str: str) -> str:
        # 지난 7일 동안의 범위 계산
        today = datetime.datetime.strptime(date_str, "%Y-%m-%d")
        seven_days_ago = (today - datetime.timedelta(days=7)).strftime("%Y-%m-%d")

        # 1. 7일간 보고서 수
        rep_query = "SELECT COUNT(*) as cnt FROM reports WHERE ingested_at >= ?"
        rep_cnt = db.fetchone(rep_query, (seven_days_ago,))["cnt"]

        # 2. 7일간 지표 수
        ioc_query = "SELECT COUNT(*) as cnt FROM iocs WHERE ingested_at >= ?"
        ioc_cnt = db.fetchone(ioc_query, (seven_days_ago,))["cnt"]

        # 3. 주요 위협 액터 랭킹 Top 3
        actor_query = """
            SELECT campaign_actor, COUNT(*) as cnt
            FROM reports
            WHERE ingested_at >= ? AND campaign_actor IS NOT NULL
            GROUP BY campaign_actor
            ORDER BY cnt DESC LIMIT 3
        """
        actors = db.fetchall(actor_query, (seven_days_ago,))

        # 토큰 비용 추정
        llm_calls_cnt = rep_cnt * 2
        est_input_tokens = llm_calls_cnt * 1200
        est_output_tokens = llm_calls_cnt * 800
        est_cost = (est_input_tokens * 0.000000075) + (est_output_tokens * 0.00000030)

        md = []
        md.append(f"# Cyber Threat Intelligence Weekly Summary Report")
        md.append(f"\nGenerated at: {datetime.datetime.now().isoformat()}")
        md.append(f"Period: {seven_days_ago} ~ {date_str}\n")
        
        md.append("## 1. 주간 수집 통계")
        md.append(f"- **주간 누적 CTI 보고서 수집**: {rep_cnt}건")
        md.append(f"- **주간 누적 추출 위협 지표(IoCs)**: {ioc_cnt}개")

        md.append("\n## 2. 주간 주요 위협 행위자 관측 순위 (Top-3)")
        if actors:
            md.append("| 순위 | 행위자 명 | 관측 보고서 수 |")
            md.append("| --- | --- | --- |")
            for idx, a in enumerate(actors, 1):
                md.append(f"| {idx}위 | {a['campaign_actor']} | {a['cnt']}건 |")
        else:
            md.append("- 주간 주요 위협 행위자 관측 내역이 없습니다.")

        md.append("\n## 3. 주간 누적 API 비용 통계")
        md.append(f"- **Gemini API 호출**: {llm_calls_cnt}회")
        md.append(f"- **누적 입력 토큰**: {est_input_tokens:,} tokens")
        md.append(f"- **누적 출력 토큰**: {est_output_tokens:,} tokens")
        md.append(f"- **예상 주간 누적 비용**: ${est_cost:.6f} USD")

        target_dir = self.output_dir / date_str
        target_dir.mkdir(parents=True, exist_ok=True)
        report_path = target_dir / "weekly_report.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md))

        print(f"[Report] Generated weekly report: {report_path}")
        return "\n".join(md)

if __name__ == "__main__":
    gen = ReportsGenerator()
    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    gen.generate_daily_report(today_str)
    gen.generate_weekly_report(today_str)
