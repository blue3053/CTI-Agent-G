import argparse
import datetime
from pathlib import Path
from src.db.dao import db

def parse_args():
    parser = argparse.ArgumentParser(description="CTI Emergency IoC Recall Tool")
    parser.add_argument("--ioc", help="Recall a single IoC by ioc_id")
    parser.add_argument("--cascade-source", help="Recall all IoCs associated with a source_id")
    return parser.parse_args()

def write_recall_commands(recalled_iocs: list):
    date_str = datetime.datetime.now().strftime("%Y-%m-%d")
    output_dir = Path("output") / date_str
    output_dir.mkdir(parents=True, exist_ok=True)
    
    cmd_file = output_dir / f"recall_commands_{date_str}.txt"
    with open(cmd_file, "w", encoding="utf-8") as f:
        for ioc in recalled_iocs:
            # 방화벽이나 보안장비 전달용 명령 형식 예시
            f.write(f"delete {ioc['ioc_scope']} {ioc['ioc_value']}\n")
            
    print(f"[Recall] Written emergency delete commands to {cmd_file}")

def run_recall():
    args = parse_args()
    if not args.ioc and not args.cascade_source:
        print("[Error] Either --ioc or --cascade-source must be provided.")
        return

    recalled_iocs = []

    if args.ioc:
        # 단일 IoC 회수
        ioc_id = args.ioc
        ioc = db.fetchone("SELECT ioc_id, ioc_value, ioc_scope FROM iocs WHERE ioc_id = ?", (ioc_id,))
        if not ioc:
            print(f"[Error] IoC {ioc_id} not found in database.")
            return
            
        db.execute("UPDATE iocs SET status = 'recalled' WHERE ioc_id = ?", (ioc_id,))
        db.execute(
            "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'recall_cli', 'recall_single', 'emergency_recall')",
            (ioc_id, datetime.datetime.now(datetime.timezone.utc).isoformat())
        )
        recalled_iocs.append(ioc)
        print(f"[Recall] Emergency recalled single IoC: {ioc_id} ({ioc['ioc_value']})")

    elif args.cascade_source:
        # source_id 기준 전체 회수
        source_id = args.cascade_source
        iocs = db.fetchall("SELECT ioc_id, ioc_value, ioc_scope FROM iocs WHERE source_id = ?", (source_id,))
        if not iocs:
            print(f"[Warning] No IoCs found associated with source_id {source_id}")
            return
            
        for ioc in iocs:
            db.execute("UPDATE iocs SET status = 'recalled' WHERE ioc_id = ?", (ioc["ioc_id"],))
            db.execute(
                "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'recall_cli', 'recall_cascade', 'cascade_source_recall')",
                (ioc["ioc_id"], datetime.datetime.now(datetime.timezone.utc).isoformat())
            )
            recalled_iocs.append(ioc)
            print(f"[Recall] Emergency recalled cascaded IoC: {ioc['ioc_id']} ({ioc['ioc_value']})")

    if recalled_iocs:
        write_recall_commands(recalled_iocs)

if __name__ == "__main__":
    run_recall()
