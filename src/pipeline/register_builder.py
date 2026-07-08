import os
import csv
import json
import uuid
import datetime
from pathlib import Path
from openpyxl import Workbook
from src.utils.config_loader import settings
from src.db.dao import db

class RegisterBuilder:
    def __init__(self):
        self.config = settings.config
        self.output_dir = Path("output")

    def build_register_excel(self, date_str: str, all_rows: list, daily_rows: list):
        target_dir = self.output_dir / date_str
        target_dir.mkdir(parents=True, exist_ok=True)
        xlsx_path = target_dir / "ioc_register.xlsx"

        wb = Workbook()
        # 1. 전체 누적 시트
        ws_all = wb.active
        ws_all.title = "전체 누적"
        
        headers = [
            "source_id", "threat_type", "campaign_actor", "report_title", "publisher",
            "published_date", "source_url", "report_format", "summary",
            "ioc_id", "ioc_value", "ioc_scope", "context",
            "first_seen", "first_seen_basis", "last_seen", "last_seen_basis",
            "expiry_at", "status", "vetting_score", "decision_reason", "corroboration"
        ]
        ws_all.append(headers)
        for r in all_rows:
            ws_all.append([r.get(h) for h in headers])

        # 2. 당일 신규 시트
        ws_daily = wb.create_sheet(title="당일 신규")
        ws_daily.append(headers)
        for r in daily_rows:
            ws_daily.append([r.get(h) for h in headers])

        wb.save(xlsx_path)
        print(f"Saved Excel register to {xlsx_path}")

    def build_approved_package(self, date_str: str, approved_iocs: list):
        target_dir = self.output_dir / date_str
        target_dir.mkdir(parents=True, exist_ok=True)
        
        csv_path = target_dir / f"ioc_approved_{date_str}.csv"
        stix_path = target_dir / f"ioc_bundle_{date_str}.stix2.json"

        # 1. CSV approved 패키지 작성
        csv_headers = [
            "ioc_value", "ioc_scope", "context", "vetting_score", 
            "campaign_id", "campaign_actor", "first_seen", "last_seen", 
            "expiry_at", "mode", "source_url"
        ]
        
        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(csv_headers)
            for ioc in approved_iocs:
                # mode 결정: approved_block 이면 'block', 아니면 'detect'
                mode = "block" if ioc["status"] == "approved_block" else "detect"
                writer.writerow([
                    ioc["ioc_value"],
                    ioc["ioc_scope"],
                    ioc["context"],
                    ioc["vetting_score"],
                    ioc.get("campaign_id", ""),
                    ioc.get("campaign_actor", ""),
                    ioc["first_seen"],
                    ioc["last_seen"],
                    ioc.get("expiry_at", ""),
                    mode,
                    ioc.get("source_url", "")
                ])
        print(f"Saved CSV approved package to {csv_path}")

        # 2. STIX 2.1 JSON Bundle 작성
        stix_objects = []
        
        # Identity 개체 (발행자)
        identity_id = f"identity--{uuid.uuid4()}"
        stix_objects.append({
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "name": "CTI Auto Ingestion System",
            "identity_class": "organization"
        })

        for ioc in approved_iocs:
            scope = ioc["ioc_scope"]
            val = ioc["ioc_value"]
            
            # STIX 2.1 pattern mapping
            pattern = ""
            if scope == "ip":
                # IPv4 vs IPv6 유치
                if ":" in val:
                    pattern = f"[ipv6-addr:value = '{val}']"
                else:
                    pattern = f"[ipv4-addr:value = '{val}']"
            elif scope == "domain":
                pattern = f"[domain-name:value = '{val}']"
            elif scope == "url":
                pattern = f"[url:value = '{val}']"
            elif scope == "email":
                pattern = f"[email-addr:value = '{val}']"
            elif "hash" in scope:
                h_type = scope.split("_")[-1]
                pattern = f"[file:hashes.'{h_type.upper()}' = '{val}']"
            else:
                pattern = f"[x-custom-ioc:value = '{val}']"

            indicator_id = f"indicator--{uuid.uuid4()}"
            created_time = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            
            stix_objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created_by_ref": identity_id,
                "created": created_time,
                "modified": created_time,
                "name": f"Indicator for {val}",
                "description": f"Vetted CTI indicator, score: {ioc['vetting_score']}",
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": ioc["first_seen"] + "T00:00:00Z"
            })

        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": stix_objects
        }

        with open(stix_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        print(f"Saved STIX 2.1 bundle package to {stix_path}")

    def run(self) -> bool:
        print("Building Register & Packages...")
        today_str = datetime.datetime.now().strftime("%Y-%m-%d")
        
        # 1. ioc_register 뷰로부터 전체 로우 조회
        all_rows = db.fetchall("SELECT * FROM ioc_register")
        
        # 2. 당일 수집된 로우 필터링 (ingested_at이 오늘 날짜인 것)
        daily_rows = [r for r in all_rows if today_str in r.get("ingested_at", "")]

        # 3. Excel 레지스터 빌드
        self.build_register_excel(today_str, all_rows, daily_rows)

        # 4. approved 패키지 추출 (status가 approved_detect, approved_block 인 건만 추출)
        # 패키지에 pending, quarantined, rejected가 들어가서는 안 됨
        approved_rows = db.fetchall(
            """
            SELECT ioc_value, ioc_scope, context, vetting_score, 
                   first_seen, last_seen, expiry_at, status, source_url, campaign_actor
            FROM ioc_register
            WHERE status IN ('approved_detect', 'approved_block')
            """
        )
        self.build_approved_package(today_str, approved_rows)
        return True

if __name__ == "__main__":
    builder = RegisterBuilder()
    builder.run()
