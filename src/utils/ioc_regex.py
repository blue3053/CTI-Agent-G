import re

# scope별 정규식 사전 (간단한 형태)
IOC_PATTERNS = {
    "ip": r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
    "domain": r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
    "url": r"^https?://[^\s/$.?#].[^\s]*$",
    "hash_md5": r"^[a-fA-F0-9]{32}$",
    "hash_sha1": r"^[a-fA-F0-9]{40}$",
    "hash_sha256": r"^[a-fA-F0-9]{64}$",
    "email": r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
}

def validate_ioc_format(value: str, scope: str) -> bool:
    pattern = IOC_PATTERNS.get(scope)
    if not pattern:
        # 나머지 scope는 일단 참으로 반환 (cert, jarm, ja3, mutex, filepath 등)
        return True
    return bool(re.match(pattern, value))
