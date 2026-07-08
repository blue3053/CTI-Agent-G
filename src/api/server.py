import os
import json
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys
from pathlib import Path

# CWD를 프로젝트 루트로 강제 설정하여 임포트 경로 정합성 확보
sys.path.insert(0, str(Path(__file__).parent.parent.parent.absolute()))

from src.db.dao import db

PORT = 8000
STATIC_DIR = Path(__file__).parent / "static"

class CTIDashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # 터미널 가독성을 위해 불필요한 HTTP 로그 출력 억제
        pass

    def do_GET(self):
        # 1. 정적 파일 서빙
        if self.path == "/" or self.path == "/index.html":
            self.serve_file(STATIC_DIR / "index.html", "text/html")
        elif self.path == "/styles.css":
            self.serve_file(STATIC_DIR / "styles.css", "text/css")
        elif self.path == "/app.js":
            self.serve_file(STATIC_DIR / "app.js", "application/javascript")
            
        # 2. REST API 엔드포인트 서빙
        elif self.path == "/api/dashboard":
            self.serve_dashboard_api()
        elif self.path == "/api/iocs":
            self.serve_iocs_api()
        elif self.path == "/api/reports":
            self.serve_reports_api()
        else:
            self.send_error(404, "File Not Found")

    def do_POST(self):
        if self.path == "/api/iocs/recall":
            content_length = int(self.headers.get("Content-Length", 0))
            post_data = self.rfile.read(content_length)
            
            try:
                payload = json.loads(post_data.decode("utf-8"))
                recall_type = payload.get("type")
                target = payload.get("target")
                
                if not recall_type or not target:
                    self.send_json({"status": "error", "message": "Missing arguments"}, 400)
                    return
                
                updated_count = self.execute_recall(recall_type, target)
                
                self.send_json({
                    "status": "success",
                    "message": f"Successfully recalled {updated_count} indicators related to {target}."
                })
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 500)
        else:
            self.send_error(404, "Endpoint Not Found")

    def serve_file(self, file_path: Path, content_type: str):
        if not file_path.exists():
            self.send_error(404, f"File {file_path.name} not found")
            return
        
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        
        with open(file_path, "rb") as f:
            self.wfile.write(f.read())

    def send_json(self, data: dict, status_code=200):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def serve_dashboard_api(self):
        reports_cnt = db.fetchone("SELECT COUNT(*) as cnt FROM reports")["cnt"]
        approved_cnt = db.fetchone("SELECT COUNT(*) as cnt FROM iocs WHERE status IN ('approved_detect', 'approved_block')")["cnt"]
        quarantined_cnt = db.fetchone("SELECT COUNT(*) as cnt FROM iocs WHERE status = 'quarantined'")["cnt"]
        rejected_cnt = db.fetchone("SELECT COUNT(*) as cnt FROM iocs WHERE status IN ('rejected', 'expired')")["cnt"]
        
        self.send_json({
            "reports_count": reports_cnt,
            "approved_count": approved_cnt,
            "quarantined_count": quarantined_cnt,
            "rejected_count": rejected_cnt
        })

    def serve_iocs_api(self):
        # 최근 수집된 순서대로 iocs 목록 조회
        iocs = db.fetchall("SELECT ioc_id, ioc_value, raw_form, ioc_scope, context, vetting_score, status, expiry_at FROM iocs ORDER BY ioc_id DESC")
        self.send_json(iocs)

    def serve_reports_api(self):
        reports = db.fetchall("SELECT source_id, report_title, publisher, threat_type, campaign_actor, severity, relevance_score FROM reports ORDER BY source_id DESC")
        self.send_json(reports)

    def execute_recall(self, recall_type: str, target: str) -> int:
        updated_count = 0
        decided_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        
        if recall_type == "ioc":
            # 단일 IoC 회수
            ioc = db.fetchone("SELECT ioc_id, ioc_value, ioc_scope FROM iocs WHERE ioc_id = ?", (target,))
            if ioc:
                db.execute("UPDATE iocs SET status = 'recalled' WHERE ioc_id = ?", (target,))
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'dashboard_api', 'recall_single', 'web_recall')",
                    (target, decided_at)
                )
                updated_count = 1
                self.write_recall_command(ioc)
        elif recall_type == "source":
            # source_id 연쇄 회수
            iocs = db.fetchall("SELECT ioc_id, ioc_value, ioc_scope FROM iocs WHERE source_id = ?", (target,))
            for ioc in iocs:
                db.execute("UPDATE iocs SET status = 'recalled' WHERE ioc_id = ?", (ioc["ioc_id"],))
                db.execute(
                    "INSERT INTO decisions (ioc_id, decided_at, actor, action, reason) VALUES (?, ?, 'dashboard_api', 'recall_cascade', 'web_recall_cascade')",
                    (ioc["ioc_id"], decided_at)
                )
                updated_count += 1
                self.write_recall_command(ioc)
                
        return updated_count

    def write_recall_command(self, ioc: dict):
        # 긴급 회수 명령 Manifest 생성
        date_str = datetime.datetime.now().strftime("%Y-%m-%d")
        output_dir = Path("output") / date_str
        output_dir.mkdir(parents=True, exist_ok=True)
        
        cmd_file = output_dir / f"recall_commands_{date_str}.txt"
        with open(cmd_file, "a", encoding="utf-8") as f:
            f.write(f"delete {ioc['ioc_scope']} {ioc['ioc_value']}\n")

def start_server():
    server_address = ("", PORT)
    httpd = HTTPServer(server_address, CTIDashboardHandler)
    print(f"[Dashboard Server] Started local serving web dashboard at http://localhost:{PORT}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[Dashboard Server] Stopping dashboard server...")
        httpd.server_close()

if __name__ == "__main__":
    start_server()
