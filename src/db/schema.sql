-- 소스 대장 (사용자 지정 컬럼 순서 준수: D8)
CREATE TABLE IF NOT EXISTS reports (
  source_id      TEXT PRIMARY KEY,          -- 예: ASEC-20260402-001 ({소스ID대문자}-{YYYYMMDD}-{seq})
  threat_type    TEXT NOT NULL,             -- 취약점악용|랜섬웨어|APT|피싱|공급망|유출|DDoS|기타
  campaign_actor TEXT,                      -- "Kimsuky (confirmed)" 형식: 이름 (confidence)
  report_title   TEXT NOT NULL,
  publisher      TEXT NOT NULL,             -- 공개기관/벤더
  published_date TEXT NOT NULL,             -- YYYY-MM-DD
  source_url     TEXT NOT NULL,
  report_format  TEXT NOT NULL,             -- html|pdf|json|stix
  summary        TEXT NOT NULL,             -- 2~3문장
  -- 시스템 필드
  campaign_id    TEXT,                      -- campaigns FK
  severity       TEXT,                      -- Critical|High|Medium|Low
  attack_mapping TEXT,                      -- JSON: ["T1566.001", ...]
  attribution_confidence TEXT CHECK(attribution_confidence IN ('confirmed','suspected','unknown')),
  alias_status   TEXT DEFAULT 'mapped',     -- mapped|unmapped (D4)
  relevance_score REAL,
  raw_text_path  TEXT,                      -- 원문 스냅샷 저장 경로 (IoC 대조용, 필수 보존)
  ingested_at    TEXT NOT NULL              -- ISO8601, 수집 시각 (D9)
);

-- IoC 대장 (D8, D9, D10, D11)
CREATE TABLE IF NOT EXISTS iocs (
  ioc_id         TEXT PRIMARY KEY,          -- IOC-{seq}
  source_id      TEXT NOT NULL REFERENCES reports(source_id),
  ioc_value      TEXT NOT NULL,             -- 정규화값 (defang 해제). 원형은 raw_form에
  raw_form       TEXT NOT NULL,             -- 원문 등장 원형 (hxxp://, [.] 포함) — 원문 대조 검증의 기준
  ioc_scope      TEXT NOT NULL CHECK(ioc_scope IN
                   ('ip','domain','url','cert','jarm','ja3','hash_md5','hash_sha1','hash_sha256','email','mutex','filepath')),
  context        TEXT NOT NULL CHECK(context IN ('malicious','victim','legitimate_infra','relay_node','unknown')),
  -- 시점 4종 (D9) — 날짜와 근거를 별도 컬럼으로 분리
  first_seen           TEXT NOT NULL,       -- YYYY-MM-DD
  first_seen_basis     TEXT NOT NULL CHECK(first_seen_basis IN
                         ('observed_in_report',   -- 본문에 관측 시점 명시 (LLM 추출)
                          'feed_first_seen',      -- IoC 피드 제공값
                          'report_date_fallback')),-- 공개일 폴백 (늦은 상한 추정)
  last_seen            TEXT NOT NULL,
  last_seen_basis      TEXT NOT NULL,       -- reobserved_report|feed_update|urlhaus_online|device_hit|initial
  ingested_at          TEXT NOT NULL,
  -- 판정 (D5)
  vetting_score  REAL,
  gate_results   TEXT,                      -- JSON: G1~G5 상세 (판정 재구성 가능해야 함)
  corroboration  TEXT,                      -- JSON: {threatfox: {...}, otx: {...}, checked_at}
  decision_reason TEXT,
  status         TEXT NOT NULL DEFAULT 'pending' CHECK(status IN
                   ('pending','approved_detect','approved_block','quarantined','rejected','expired','grace','recalled')),
  -- 배포·수명 (D6, D10)
  deployed_at    TEXT, promoted_at TEXT,
  expiry_at      TEXT,                      -- last_seen + expiry_days[scope]. hash는 NULL (D10)
  user_override  TEXT,                      -- JSON: {action, at, reason} 수동 번복 이력
  UNIQUE(ioc_value, ioc_scope)
);

CREATE TABLE IF NOT EXISTS campaigns (
  campaign_id TEXT PRIMARY KEY, name TEXT, status TEXT CHECK(status IN ('new','active','closing','closed')),
  actor_id TEXT, attribution_confidence TEXT,
  first_seen TEXT, last_seen TEXT            -- 소속 사건·IoC의 min/max 집계값
);

CREATE TABLE IF NOT EXISTS threat_actors (
  actor_id TEXT PRIMARY KEY, canonical_name TEXT, mitre_id TEXT,
  entity_type TEXT NOT NULL DEFAULT 'actor' CHECK(entity_type IN ('actor','covert_network')),  -- v4.2: ORB/봇넷은 그룹이 아닌 인프라 개체
  linked_actor_ids TEXT,                     -- JSON: covert_network가 서비스하는 그룹들 (예: KV-Botnet → Volt Typhoon)
  priority INTEGER DEFAULT 2,               -- watchlist 우선순위 (1 최상)
  aliases TEXT, watchlist INTEGER DEFAULT 0, alias_status TEXT DEFAULT 'mapped', profile_summary TEXT
);

-- 재관측 이력 (D11, D12)
CREATE TABLE IF NOT EXISTS reobservations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_id TEXT NOT NULL REFERENCES iocs(ioc_id),
  observed_at TEXT NOT NULL,
  channel TEXT NOT NULL CHECK(channel IN ('report','feed','urlhaus','device')),
  source_ref TEXT,                           -- source_id 또는 피드 레코드 참조
  days_after_expiry INTEGER                  -- observed_at - expiry_at (만료 상태였을 때만, 아니면 NULL)
);

-- 자동 판정·수동 번복 감사 이력
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_id TEXT NOT NULL, decided_at TEXT NOT NULL,
  actor TEXT NOT NULL,                       -- 'vetting_agent' | 'user'
  action TEXT NOT NULL,                      -- approve_detect|promote_block|quarantine|reject|recall|expire|reactivate_review
  reason TEXT
);

-- 관리대장 = 조인 뷰 (D8). 사용자 지정 컬럼 + 시점 근거 분리 형식
DROP VIEW IF EXISTS ioc_register;
CREATE VIEW ioc_register AS
SELECT r.source_id, r.threat_type, r.campaign_actor, r.report_title, r.publisher,
       r.published_date, r.source_url, r.report_format, r.summary,
       i.ioc_id, i.ioc_value, i.ioc_scope, i.context,
       i.first_seen, i.first_seen_basis, i.last_seen, i.last_seen_basis,
       i.expiry_at, i.status, i.vetting_score, i.decision_reason, i.corroboration
FROM iocs i JOIN reports r ON i.source_id = r.source_id;
