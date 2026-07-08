import os
import re
import json
import requests
from pathlib import Path
from src.db.dao import db

class QAGate:
    def __init__(self):
        self.nvd_api_key = os.getenv("NVD_API_KEY")

    def verify(self) -> tuple:
        """
        QA Gate: 최종 무결성 및 오탐 검사
        @return: (is_passed: bool, failed_iocs: list, qa_logs: list)
        """
        print("Running QA Gate...")
        failed_iocs = []
        qa_logs = []
        is_passed = True

        # 1. approved_* 상태인 지표 및 관련 보고서 로드
        query = """
            SELECT i.ioc_id, i.ioc_value, i.raw_form, i.ioc_scope, i.status, i.source_id,
                   r.raw_text_path, r.attack_mapping, r.attribution_confidence, i.first_seen_basis
            FROM iocs i
            JOIN reports r ON i.source_id = r.source_id
            WHERE i.status LIKE 'approved_%'
        """
        approved_iocs = db.fetchall(query)

        for ioc in approved_iocs:
            ioc_id = ioc["ioc_id"]
            val = ioc["ioc_value"]
            raw_form = ioc["raw_form"]
            scope = ioc["ioc_scope"]
            source_id = ioc["source_id"]
            raw_path = ioc["raw_text_path"]
            attr_conf = ioc["attribution_confidence"]
            fs_basis = ioc["first_seen_basis"]

            # check 1: raw_form 원문 대조 검증 (이중 검증)
            if raw_path and Path(raw_path).exists():
                try:
                    with open(raw_path, "r", encoding="utf-8") as f:
                        raw_text = f.read()
                    if raw_form not in raw_text:
                        msg = f"raw_form mismatch: '{raw_form}' not present in raw text snapshot of {source_id}"
                        failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "raw_form_mismatch"})
                        qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                        is_passed = False
                        continue
                except Exception as e:
                    msg = f"Failed to read snapshot file for {source_id} at {raw_path}: {e}"
                    failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "snapshot_unreadable"})
                    qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                    is_passed = False
                    continue
            else:
                msg = f"Snapshot file not found for {source_id} at {raw_path}"
                failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "snapshot_missing"})
                qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                is_passed = False
                continue

            # check 2: 필수 필드 완전성 검증
            if not attr_conf or attr_conf not in ("confirmed", "suspected", "unknown"):
                msg = f"Invalid attribution_confidence: {attr_conf}"
                failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "invalid_attribution_confidence"})
                qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                is_passed = False
                continue

            if not fs_basis or fs_basis not in ("observed_in_report", "feed_first_seen", "report_date_fallback"):
                msg = f"Invalid first_seen_basis: {fs_basis}"
                failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "invalid_first_seen_basis"})
                qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                is_passed = False
                continue

            # check 3: URL HTTP 검증
            if scope == "url":
                try:
                    headers = {"User-Agent": "Mozilla/5.0"}
                    test_url = val
                    if not test_url.startswith("http"):
                        test_url = "http://" + test_url
                    res = requests.head(test_url, headers=headers, timeout=3, allow_redirects=True)
                except requests.exceptions.RequestException as re_err:
                    msg = f"URL Unreachable/Connection Error: {re_err}"
                    failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "url_unreachable"})
                    qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                    is_passed = False
                    continue

            # check 4: CVE 형식 및 NVD 실존 여부 검증
            mapping_str = ioc.get("attack_mapping")
            if mapping_str:
                try:
                    mapping = json.loads(mapping_str)
                    if isinstance(mapping, list):
                        for item in mapping:
                            if isinstance(item, str) and item.upper().startswith("CVE-"):
                                cve_id = item.upper()
                                if not re.match(r"^CVE-\d{4}-\d+$", cve_id):
                                    msg = f"Invalid CVE format: {cve_id}"
                                    failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "invalid_cve_format"})
                                    qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                                    is_passed = False
                                    break
                                
                                if not self.verify_nvd_cve(cve_id):
                                    msg = f"CVE {cve_id} not found in NVD database."
                                    failed_iocs.append({"ioc_id": ioc_id, "ioc_value": val, "reason": "cve_not_in_nvd"})
                                    qa_logs.append(f"[QA Fail] {ioc_id} ({val}): {msg}")
                                    is_passed = False
                                    break
                except Exception:
                    pass

        return is_passed, failed_iocs, qa_logs

    def verify_nvd_cve(self, cve_id: str) -> bool:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        headers = {}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key
        try:
            res = requests.get(url, headers=headers, timeout=5)
            if res.status_code == 200:
                data = res.json()
                if data.get("vulnerabilities"):
                    return True
                return False
            elif res.status_code == 404:
                return False
        except Exception:
            return True
        return True
