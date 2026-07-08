import datetime
from src.db.dao import db
from src.pipeline.ioc_vetting import IoCVetter

def run_backtest():
    print("==================================================")
    print("       CTI Gating Engine Backtesting Simulation   ")
    print("==================================================")
    
    # 1. 최근 14일간 수집된 IoC 조회
    two_weeks_ago = (datetime.datetime.now() - datetime.timedelta(days=14)).isoformat()
    
    query = """
        SELECT i.ioc_id, i.ioc_value, i.ioc_scope, i.status, i.vetting_score
        FROM iocs i
        WHERE i.ingested_at >= ?
    """
    targets = db.fetchall(query, (two_weeks_ago,))
    total = len(targets)
    
    print(f"Analyzing {total} indicators collected in the past 14 days...\n")
    
    if total == 0:
        print("[Notice] No indicators found in the past 14 days database snapshot.")
        return

    # 2. 상태별 분포 계산
    status_counts = {}
    for t in targets:
        st = t["status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    print("--- Distribution Results ---")
    for st, cnt in status_counts.items():
        percentage = (cnt / total) * 100
        print(f" - {st.upper():<20} : {cnt:>4} ({percentage:6.2f}%)")
        
    approved_cnt = status_counts.get("approved_detect", 0) + status_counts.get("approved_block", 0)
    approval_rate = (approved_cnt / total) * 100
    print(f"\nOverall Gating Approval Rate: {approval_rate:.2f}%")
    print("==================================================")

if __name__ == "__main__":
    run_backtest()
