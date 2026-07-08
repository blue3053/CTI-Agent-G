import os
import re
import zipfile
import io
import json
import requests
from pathlib import Path

# 출력 경로 설정
ALLOWLIST_DIR = Path("config/allowlist")
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_URL = "https://www.gstatic.com/ipranges/cloud.json"
CF_IPV4_URL = "https://www.cloudflare.com/ips-v4"
CF_IPV6_URL = "https://www.cloudflare.com/ips-v6"
AZURE_PAGE_URL = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"

def update_tranco():
    print("Updating Tranco top domains...")
    try:
        response = requests.get(TRANCO_URL, timeout=30)
        response.raise_for_status()
        
        # Zip 파일 해제
        with zipfile.ZipFile(io.BytesIO(response.content)) as z:
            # zip 파일 내의 첫 번째 csv 파일 찾기
            csv_name = [name for name in z.namelist() if name.endswith(".csv")][0]
            with z.open(csv_name) as f:
                content = f.read().decode("utf-8")
                
        # csv 파싱: 각 라인은 "순위,도메인" 형태
        domains = []
        for line in content.strip().split("\n"):
            parts = line.split(",")
            if len(parts) >= 2:
                domain = parts[1].strip()
                domains.append(domain)
                if len(domains) >= 10000:
                    break
                    
        # 파일 저장
        output_path = ALLOWLIST_DIR / "tranco_top.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as out:
            out.write("\n".join(domains) + "\n")
        print(f"Successfully saved {len(domains)} Tranco domains to {output_path}")
    except Exception as e:
        print(f"Error updating Tranco: {e}")

def get_azure_url():
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        res = requests.get(AZURE_PAGE_URL, headers=headers, timeout=20)
        res.raise_for_status()
        html = res.text
        # ServiceTags_Public_YYYYMMDD.json 패턴 검색
        urls = re.findall(r'https://download\.microsoft\.com/download/[^\s"\'<>]+?ServiceTags_Public_[0-9]+\.json', html)
        if urls:
            return urls[0]
    except Exception as e:
        print(f"Failed to parse Azure download page: {e}")
    # Fallback: community github mirror
    return "https://raw.githubusercontent.com/maciejporebski/azure-ips/main/ServiceTags_Public_Active.json"

def update_cloud_ranges():
    print("Updating Cloud IP ranges...")
    cloud_ranges = {
        "aws": [],
        "gcp": [],
        "cloudflare": [],
        "azure": []
    }
    
    # 1. AWS
    try:
        res = requests.get(AWS_URL, timeout=20)
        res.raise_for_status()
        data = res.json()
        for prefix in data.get("prefixes", []):
            if "ip_prefix" in prefix:
                cloud_ranges["aws"].append(prefix["ip_prefix"])
        for prefix in data.get("ipv6_prefixes", []):
            if "ipv6_prefix" in prefix:
                cloud_ranges["aws"].append(prefix["ipv6_prefix"])
        print(f"Loaded {len(cloud_ranges['aws'])} AWS prefixes")
    except Exception as e:
        print(f"Error loading AWS ranges: {e}")

    # 2. GCP
    try:
        res = requests.get(GCP_URL, timeout=20)
        res.raise_for_status()
        data = res.json()
        for prefix in data.get("prefixes", []):
            if "ipv4Prefix" in prefix:
                cloud_ranges["gcp"].append(prefix["ipv4Prefix"])
            if "ipv6Prefix" in prefix:
                cloud_ranges["gcp"].append(prefix["ipv6Prefix"])
        print(f"Loaded {len(cloud_ranges['gcp'])} GCP prefixes")
    except Exception as e:
        print(f"Error loading GCP ranges: {e}")

    # 3. Cloudflare
    try:
        res4 = requests.get(CF_IPV4_URL, timeout=20)
        res4.raise_for_status()
        cf_ips = [line.strip() for line in res4.text.strip().split("\n") if line.strip()]
        
        res6 = requests.get(CF_IPV6_URL, timeout=20)
        res6.raise_for_status()
        cf_ips.extend([line.strip() for line in res6.text.strip().split("\n") if line.strip()])
        
        cloud_ranges["cloudflare"] = cf_ips
        print(f"Loaded {len(cloud_ranges['cloudflare'])} Cloudflare prefixes")
    except Exception as e:
        print(f"Error loading Cloudflare ranges: {e}")

    # 4. Azure
    azure_url = get_azure_url()
    print(f"Azure JSON URL: {azure_url}")
    try:
        res = requests.get(azure_url, timeout=30)
        res.raise_for_status()
        data = res.json()
        for val in data.get("values", []):
            properties = val.get("properties", {})
            for prefix in properties.get("addressPrefixes", []):
                cloud_ranges["azure"].append(prefix)
        print(f"Loaded {len(cloud_ranges['azure'])} Azure prefixes")
    except Exception as e:
        print(f"Error loading Azure ranges: {e}")

    # 파일 저장
    output_path = ALLOWLIST_DIR / "cloud_ranges.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as out:
        json.dump(cloud_ranges, out, indent=2)
    print(f"Successfully saved all cloud ranges to {output_path}")

if __name__ == "__main__":
    update_tranco()
    update_cloud_ranges()
