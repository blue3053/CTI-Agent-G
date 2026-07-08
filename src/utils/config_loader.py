import os
import yaml
from pathlib import Path
from dotenv import load_dotenv

# 로컬 .env 로드
load_dotenv()

class ConfigLoader:
    def __init__(self, config_dir: str = "config"):
        self.config_dir = Path(config_dir)
        self.config = {}
        self.watchlist = {}
        self.load_all()

    def load_all(self):
        # 1. main config.yaml 로드
        config_path = self.config_dir / "config.yaml"
        if config_path.exists():
            with open(config_path, "r", encoding="utf-8") as f:
                self.config = yaml.safe_load(f) or {}
        else:
            raise FileNotFoundError(f"config.yaml not found at {config_path}")

        # 2. interest_profile.yaml 병합
        profile_path = self.config_dir / "interest_profile.yaml"
        if profile_path.exists():
            with open(profile_path, "r", encoding="utf-8") as f:
                profile_data = yaml.safe_load(f) or {}
                if "interest_profile" in profile_data:
                    self.config["interest_profile"] = profile_data["interest_profile"]
        
        # 3. watchlist.yaml 로드
        watchlist_path = self.config_dir / "watchlist.yaml"
        if watchlist_path.exists():
            with open(watchlist_path, "r", encoding="utf-8") as f:
                self.watchlist = yaml.safe_load(f) or {}
        else:
            raise FileNotFoundError(f"watchlist.yaml not found at {watchlist_path}")

        # 4. secrets 검증
        required_secrets = self.config.get("secrets", {}).get("env_vars", [])
        self.secrets = {}
        for secret in required_secrets:
            val = os.getenv(secret)
            if not val:
                # Warning or raise error depending on policy.
                # GITHUB_TOKEN & NVD_API_KEY are recommended, others are critical for API calls
                print(f"[Warning] Environment variable {secret} is missing.")
            self.secrets[secret] = val

    def get(self, key, default=None):
        return self.config.get(key, default)

    def get_watchlist(self):
        return self.watchlist

# 싱글톤 인스턴스 제공
settings = ConfigLoader()
