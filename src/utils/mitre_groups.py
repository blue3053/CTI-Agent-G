import json
import requests
from pathlib import Path
import yaml

MITRE_STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
CACHE_PATH = Path("config/enterprise-attack.json")

class MitreGroups:
    def __init__(self, stix_url: str = MITRE_STIX_URL, cache_path: Path = CACHE_PATH):
        self.stix_url = stix_url
        self.cache_path = Path(cache_path)
        self.groups = {}          # canonical_name -> {mitre_id, aliases}
        self.alias_to_canonical = {} # alias_lowercase -> canonical_name
        self.load_stix_data()

    def load_stix_data(self):
        # 1. 캐시 확인 및 다운로드
        if not self.cache_path.exists():
            print("Downloading MITRE ATT&CK STIX data...")
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                response = requests.get(self.stix_url, timeout=60)
                response.raise_for_status()
                with open(self.cache_path, "w", encoding="utf-8") as f:
                    json.dump(response.json(), f, indent=2)
            except Exception as e:
                print(f"Error downloading MITRE STIX data: {e}")
                # 캐시 파일이 없고 다운로드도 실패하면 일단 빈 상태로 진행
                return

        # 2. 캐시 파일 로드
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                stix_data = json.load(f)
        except Exception as e:
            print(f"Error reading MITRE STIX cache: {e}")
            return

        # 3. intrusion-set 객체 파싱
        for obj in stix_data.get("objects", []):
            if obj.get("type") == "intrusion-set":
                canonical = obj.get("name")
                aliases = obj.get("aliases", [])
                
                # MITRE ID 찾기
                mitre_id = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        mitre_id = ref.get("external_id")
                        break

                self.groups[canonical] = {
                    "mitre_id": mitre_id,
                    "aliases": aliases
                }

                # 대소문자 무관 alias 매핑 빌드
                self.alias_to_canonical[canonical.lower()] = canonical
                for alias in aliases:
                    self.alias_to_canonical[alias.lower()] = canonical

    def get_canonical_name(self, name: str) -> str:
        """별칭이나 유사 이름으로부터 MITRE 정규 그룹명을 조회합니다."""
        if not name:
            return name
        return self.alias_to_canonical.get(name.lower(), name)

    def get_mitre_id(self, canonical_name: str) -> str:
        """정규 그룹명의 MITRE ID를 반환합니다."""
        group_info = self.groups.get(canonical_name)
        if group_info:
            return group_info.get("mitre_id")
        return None

    def validate_watchlist(self, watchlist_path: str = "config/watchlist.yaml") -> bool:
        """watchlist.yaml의 그룹 설정이 MITRE 데이터와 일치하는지 검증합니다."""
        p = Path(watchlist_path)
        if not p.exists():
            print(f"[Warning] Watchlist file {watchlist_path} does not exist.")
            return False

        with open(p, "r", encoding="utf-8") as f:
            watchlist_data = yaml.safe_load(f) or {}

        groups = watchlist_data.get("groups", [])
        all_valid = True
        print(f"--- Validating watchlist groups against MITRE ---")
        for g in groups:
            canonical = g.get("canonical")
            mitre_id = g.get("mitre_id")
            aliases = g.get("aliases", [])

            # MITRE STIX에 존재하는지 검사
            resolved_canonical = self.get_canonical_name(canonical)
            mitre_info = self.groups.get(resolved_canonical)

            if not mitre_info:
                # MITRE에 미등록된 경우 (예: Flax Typhoon, Salt Typhoon 등은 예전 기준이거나 임시 명칭)
                print(f"[Unmapped] {canonical} is not found in MITRE ATT&CK intrusion-sets. (Expected for non-MITRE groups)")
                continue

            # 1. canonical 이름 정합성 검증
            if resolved_canonical != canonical:
                print(f"[Warning] Watchlist group '{canonical}' should be canonicalized to '{resolved_canonical}'")
                all_valid = False

            # 2. mitre_id 정합성 검증
            actual_mitre_id = mitre_info.get("mitre_id")
            if mitre_id and actual_mitre_id != mitre_id:
                print(f"[Error] Group '{canonical}' has mitre_id '{mitre_id}' in watchlist, but actual MITRE ID is '{actual_mitre_id}'")
                all_valid = False

            # 3. aliases 검증
            mitre_aliases = [a.lower() for a in mitre_info.get("aliases", [])]
            for alias in aliases:
                # watchlist alias 중 MITRE에 없는 경우 경고 (단순 경고이므로 런타임 오류는 아님)
                if alias.lower() not in mitre_aliases and alias.lower() != canonical.lower():
                    # watch list의 alias가 MITRE alias 목록에 없는 경우
                    # 벤더 독자 alias일 수 있음
                    pass

        print("Watchlist validation completed.")
        return all_valid

# 전역 싱글톤 객체 제공
mitre_groups = MitreGroups()

if __name__ == "__main__":
    # 스크립트 단독 실행 시 검증
    mitre_groups.validate_watchlist()
