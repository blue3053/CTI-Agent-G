# CTI 멀티에이전트 시스템 설계서 v4 (구현 명세)

개정일: 2026-07-06
용도: 본 문서는 Antigravity가 구현 시 직접 참조하는 프로젝트 명세다. 아키텍처·데이터 모델·설정·판정 로직·태스크를 구현 수준으로 정의한다.
버전 이력: v1(기본 설계) → v2(계층 구조·HITL) → v3(자동 Vetting·관리대장) → v4(Tier-2 분리, 조인 대장, 시점 정의, 수명 피드백 루프, 구현 명세화) → v4.1(Tier-1 소스 1차 보강, structured_ioc_sources 신설) → **v4.2(중국 연계 우선순위: watchlist priority 체계, covert_networks 개체 도입, relay_node context·특수 Vetting/수명 규칙, Lumen BLL 소스 추가)**

---

## 0. 확정 결정사항 (변경 시 본 절부터 개정)

| # | 결정 | 내용 |
|---|---|---|
| D1 | 범위 | **Tier-1 CTI 보고서 전용.** Tier-2 뉴스('사이버위협 일일동향')는 별도 프로젝트로 분리, 본 시스템에서 완전 제외 |
| D2 | 보고서 계층 | 데일리 = 캠페인 중심 / 주간 = 그룹 중심 (DB 재집계, 신규 수집 없음) |
| D3 | 워치리스트 | 수집 필터가 아닌 **우선순위 가중치**. 수집·분석 범위는 전체 유지 |
| D4 | 그룹 정규화 | MITRE ATT&CK Groups 단독 사용. 미매핑 명칭(Storm-*, UAT-*, Larva-* 등)은 `alias_status=unmapped`로 원명 보존, 강제 매핑 금지 |
| D5 | IoC 승인 | 사용자 사전 승인(HITL) 없음. **IoC Vetting Agent 자동 판정** + 사후 검토 체계 |
| D6 | 배포 정책 | 자동 승인 IoC는 **탐지(alert-only) 모드 우선 배포** → 유예기간 무오탐 시 차단 승격. 승인 없는 배포·pending 상태 배포 절대 금지 |
| D7 | IoC 피드 3용도 | ① 직접 수집(ThreatFox/MalwareBazaar/OTX) ② 교차검증 레퍼런스(Vetting G3) ③ 수명 관리(URLhaus 상태 재조회) |
| D8 | 데이터 모델 | reports(소스 대장) 1:N iocs(IoC 대장), source_id 조인. 관리대장은 조인 뷰 |
| D9 | 시점 정의 | first_seen(위협 최초 관측) / last_seen(최근 활동 확인) / ingested_at(시스템 수집 시각) / published_date(보고서 공개일) 4종 분리. 혼용 금지 |
| D10 | 만료 기준 | `expiry_at = last_seen + scope별 정책기간` (first_seen 기준 금지). 슬라이딩 윈도우 동작 |
| D11 | 만료 처리 | expired는 배포 목록 제거일 뿐 **레코드 영구 보존** (삭제 금지). 재관측 측정의 전제 |
| D12 | 수명 피드백 | 월별 만료 코호트 기준 재관측률 측정, 조정 권고는 시스템이 표시하되 **파라미터 변경은 사람이 수행** (자동 조정 금지) |
| D13 | 재활성 | 만료 IoC 재관측 시 자동 복귀 금지 — Vetting 전 게이트 재통과 필수 |

---

## 1. 시스템 개요

매일 06:00(KST) Tier-1 CTI 보고서를 수집·분석하여 ① 데일리 캠페인 브리핑, ② 검증된 IoC 배포 패키지(CSV/STIX 2.1), ③ IoC 관리대장을 생성한다. 매주 월요일 07:00 DB 재집계로 주간 위협 그룹 동향 리포트를 생성한다.

### 1.1 KPI
| 지표 | 목표 | 측정 방법 |
|---|---|---|
| 파이프라인 성공률 | ≥ 99% | 실행 로그 |
| IoC 추출 무결성 | 원문 문자열 대조 100% 일치 | QA 전수 검사 |
| 정상 인프라 REJECT율 | 100% | 백테스트 (allowlist 주입 테스트) |
| 배포 IoC 오탐 | 0건 지향 | 오탐 신고 → recall 이력 |
| 데일리 읽기 시간 | ≤ 10분 | 항목 수 상한으로 통제 |

---

## 2. 아키텍처

```
[cron/APScheduler]
   daily 06:00 ──┐            weekly Mon 07:00 ──┐
                 ▼                                ▼
        ┌─ Coordinator ─┐                 ┌─ Coordinator ─┐
        │  (daily flow)  │                 │ (weekly flow) │
        └───────┬────────┘                 └──────┬────────┘
                │                                  │ (DB 재집계만)
   ┌────[병렬 수집]────┐                           ▼
   ▼        ▼          ▼                    weekly_report.py
 feed_    search_    ioc_feed_                    │
 collector collector  collector                   ▼
 (RSS/API) (검색API)  (ThreatFox/OTX/MB)    주간 그룹 리포트
   └────────┴──────────┘
            ▼
      dedup_refine.py  (사건 클러스터링·캠페인 연속성·재관측 감지)
            │
      ┌─────┴─────┐
      ▼            ▼
  analysis.py   ioc_extract.py  (값+관측시점 추출, 3단 검증)
      │            ▼
      │        ioc_vetting.py   (G1~G5 게이트 → approve/quarantine/reject)
      │            ▼
      ▼        register_builder.py (관리대장 갱신 + 배포 패키지)
  daily_report.py
      │            │
      └────┬───────┘
           ▼
        qa_gate.py  (URL·CVE·IoC 무결성·필드 완전성)
           │
   ┌───────┼──────────────┐
   ▼       ▼               ▼
 브리핑   approved 패키지   관리대장(조인 뷰)
 (md)    (csv + stix2)     (csv/xlsx + sqlite view)

[일 1회 별도 잡] lifecycle.py — URLhaus 재조회, expiry 처리, 그레이스 티어 관리
[월 1회 별도 잡] cohort_report.py — 재관측 코호트 집계, 조정 권고 생성
```

---

## 3. 리포지토리 구조

```
cti-agent/
├── ANTIGRAVITY.md             # 본 설계서 요약 + 코딩 규약 (Antigravity 참조용)
├── config/
│   ├── config.yaml            # 소스, 스케줄, 임계값, 수명 정책
│   ├── watchlist.yaml         # 관심 그룹 + 별칭
│   └── allowlist/
│       ├── own_assets.txt     # 자사 자산 (최우선, 수동 관리)
│       ├── tranco_top.txt     # Tranco 상위 도메인 (주기 갱신 스크립트)
│       └── cloud_ranges.json  # AWS/Azure/GCP/Cloudflare 공개 대역 (주기 갱신)
├── src/
│   ├── coordinator.py         # 파이프라인 오케스트레이션, 재시도, 부분 실패
│   ├── collectors/
│   │   ├── feed_collector.py
│   │   ├── search_collector.py
│   │   └── ioc_feed_collector.py
│   ├── pipeline/
│   │   ├── dedup_refine.py
│   │   ├── analysis.py
│   │   ├── ioc_extract.py
│   │   ├── ioc_vetting.py
│   │   ├── register_builder.py
│   │   ├── daily_report.py
│   │   ├── weekly_report.py
│   │   └── qa_gate.py
│   ├── lifecycle/
│   │   ├── lifecycle.py       # expiry, 그레이스 티어, URLhaus 재조회
│   │   └── cohort_report.py   # 재관측률 코호트 집계
│   ├── llm/
│   │   ├── client.py          # Gemini API 래퍼 (모델 차등, structured output)
│   │   └── prompts/           # 에이전트별 프롬프트 (버전 관리 대상)
│   ├── db/
│   │   ├── schema.sql
│   │   └── dao.py
│   └── utils/
│       ├── ioc_regex.py       # scope별 정규식 + defang 정규화
│       └── mitre_groups.py    # ATT&CK Groups 로드·별칭 조회
├── output/                    # 일자별 산출물 (브리핑, 패키지, 대장)
├── tests/
│   ├── test_ioc_extract.py    # 무결성(원문 대조) 테스트
│   ├── test_vetting.py        # allowlist 주입 → REJECT 100% 검증
│   └── fixtures/              # 실제 보고서 HTML 스냅샷
└── scripts/
    ├── backtest.py            # Phase 3 게이트: 과거 데이터 재판정
    ├── recall.py              # 긴급 회수 (단일 IoC / 사건 단위)
    └── update_allowlist.py
```

---

## 4. 설정 파일

### 4.1 config/config.yaml
```yaml
timezone: Asia/Seoul
schedule:
  daily: "0 6 * * *"
  weekly: "0 7 * * 1"
  lifecycle: "30 6 * * *"      # 데일리 직후
  cohort: "0 8 1 * *"          # 매월 1일

llm:
  analysis_model: gemini-3.5-flash     # Gemini 3.5 Flash (High) 적용
  extract_model: gemini-3.5-flash      # Gemini 3.5 Flash (High) 적용. 교체 판정 기준: 원문 대조 100% + 분류 정확도 ≥90%
  summary_model: gemini-3.5-flash      # Gemini 3.5 Flash (High) 적용
  embedding_model: text-embedding-004  # dedup 유사도용. 프로바이더 교체 시 이 키만 변경
  max_retries: 2
  # 모델 선정 원칙: 분석·추출 오류는 코드 검증층(원문 대조·스키마·Vetting)이 차단하므로
  # 고성능 Flash 계열(Gemini 3.5 Flash (High))을 유지하는 것이 기본 정책

secrets:                        # 값은 config에 절대 기재 금지 — 환경변수(.env)에서 로드
  env_vars: [GEMINI_API_KEY, VOYAGE_API_KEY, OTX_API_KEY, GITHUB_TOKEN, NVD_API_KEY]
  # GITHUB_TOKEN: structured_ioc_sources rate limit 회피용 (무인증 60req/h → 인증 5000req/h)
  # NVD_API_KEY: 선택 (무키 시 rate limit 낮음)

sources:                        # Tier-1 전용 (D1). tier 필드는 확장 대비 유지
  feeds:
    - {id: cisa_kev,  name: CISA KEV,        type: json, url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
    - {id: cisa_adv,  name: CISA Advisories,  type: rss,  url: "https://www.cisa.gov/cybersecurity-advisories/all.xml"}
    - {id: nvd,       name: NVD Recent,       type: api,  url: "https://services.nvd.nist.gov/rest/json/cves/2.0", params: {window_hours: 48}}
    - {id: unit42,    name: Unit 42,          type: rss,  url: "https://unit42.paloaltonetworks.com/feed/"}
    - {id: talos,     name: Cisco Talos,      type: rss,  url: "https://blog.talosintelligence.com/rss/"}
    - {id: securelist,name: Securelist,       type: rss,  url: "https://securelist.com/feed/"}
    - {id: asec,      name: AhnLab ASEC,      type: rss,  url: "https://asec.ahnlab.com/ko/feed/"}
    - {id: mandiant,  name: Mandiant,         type: rss,  url: "https://cloud.google.com/blog/topics/threat-intelligence/rss"}
    - {id: ncsc_mar,  name: NCSC-UK Reports & MAR, type: rss, url: "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", fallback_crawl: "https://www.ncsc.gov.uk/section/keep-up-to-date/malware-analysis-reports"}
      # NCSC MAR은 귀속을 의도적으로 배제 — attribution은 별도 advisory에서 보강, 기본 unknown
    - {id: lumen_bll, name: Lumen Black Lotus Labs, type: rss, url: "https://blog.lumen.com/feed/"}
      # v4.2: KV-Botnet/JDY/Raptor Train 추적의 원천 소스 — covert network 우선순위에 따른 추가
    # 추가 소스는 id 중복 없이 등록. 도메인은 아래 whitelist에도 반영
  search:
    enabled: true
    domain_whitelist: [unit42.paloaltonetworks.com, blog.talosintelligence.com, securelist.com, asec.ahnlab.com, cloud.google.com, cisa.gov, s2w.inc, hunt.io, sekoia.io, ncsc.gov.uk, cert.ssi.gouv.fr, volexity.com, welivesecurity.com, blogs.jpcert.or.jp, blog.lumen.com]
    queries: ["actively exploited vulnerability", "new campaign IoC", "{watchlist_group} campaign",
              "ORB network covert relay", "{covert_network} nodes", "China-nexus botnet SOHO edge"]
  # 구조화 IoC 소스 (v4.1 추가): 정형 파일 직접 수집 — 추출 3단 검증 생략,
  # 형식 검증만 수행. Vetting에서 structured_feed_origin 가점 대상.
  structured_ioc_sources:
    - {id: certfr_ioc,  name: CERT-FR IoC (MISP),   type: misp_download, url: "https://www.cert.ssi.gouv.fr/ioc/", formats: [misp_json, misp_csv]}
      # SNORT/YARA 룰 동봉 — 룰은 iocs가 아닌 별도 rules/ 디렉토리에 저장
    - {id: volexity_gh, name: Volexity threat-intel, type: github_repo, repo: "volexity/threat-intel", parse: per_post_folder}
      # 폴더 규격: YYYY-MM-DD Title/{indicators.csv, snort.rules, yara.yar}
    - {id: eset_gh,     name: ESET malware-ioc,      type: github_repo, repo: "eset/malware-ioc", parse: per_campaign_folder}
    - {id: unit42_gh,   name: Unit 42 iocs,          type: github_repo, repo: "pan-unit42/iocs", parse: per_report_file}
      # unit42 RSS(비정형)와 동일 사건 중복 발생 — source_url 기준 사건 병합 필수
    - {id: jpcert_gh,   name: JPCERT/CC IoC repos,   type: github_org,  org: "JPCERTCC", repos: [Contagious-Interview-IoCs, phishurl-list], parse: per_repo}
  # 2차 확장 백로그 (2주 측정 후 결정 — 판단 지표: 소스별 중복률, 유일 출처 기여율):
  #   cert_ua, sentinellabs, checkpoint_research, ms_threat_intel
  ioc_feeds:
    threatfox: {enabled: true, window_days: 1}
    malwarebazaar: {enabled: true, tags_from_watchlist: true}
    otx: {enabled: true, subscribe_pulses_by_watchlist: true}
    urlhaus: {enabled: true, role: lifecycle_only}   # 용도③ 전용

collection:
  window_hours: 48
  language: [ko, en]

vetting:
  thresholds: {t_high: 70, t_low: 40}
  weights:
    corroboration_2plus: 40
    corroboration_1: 20
    tier1_source: 25
    structured_feed_origin: 30
    explicit_c2_context: 15
    kev_linked: 10
    watchlist_bonus: {priority_1: 25, priority_2: 15, priority_3: 10}   # v4.2: 우선순위 차등. covert_network 연계 동일 적용
    single_source_no_corr: -20
  quarantine: {recheck_days: 7, recheck_interval_hours: 24}
  daily_approve_cap: 200        # 초과분 자동 격리 + 알림
  pending_block: true           # G3 미완료 IoC 배포 금지 (D6)

deployment:
  mode_initial: detect          # alert-only (D6)
  promote_after_days: 7         # 무오탐 유예
  ops_freeze_detect_only_days: 14  # 운영 개시 후 전량 탐지 고정 기간

lifecycle:                      # expiry = last_seen + N (D10)
  expiry_days: {ip: 30, url: 30, domain: 60, cert: 90, jarm: 90, ja3: 90}
  relay_node_expiry_days: 14    # v4.2: ORB/봇넷 노드 IP — 회전·테이크다운으로 부패 빠름
  hash_never_expires: true
  grace_tier: {enabled: true, days: 60}   # 만료 후 로그 전용 탐지 룰 유지
  cohort: {observation_window_days: 90, adjust_suggest_high_pct: 5, adjust_suggest_low_pct: 1, low_streak_months: 3, min_cohort_size: 30}

report:
  daily: {max_critical: 5, max_total: 20, format: markdown}
  delivery: [file]              # email/slack은 Phase 4에서 활성화

interest_profile:
  industries: []                # Phase 0에서 확정
  products: []
  regions: [KR, Global]
```

### 4.2 config/watchlist.yaml
```yaml
# priority: 1(최상) ~ 3. Vetting watchlist_bonus와 데일리 정렬에 우선순위 반영.
groups:
  # ── 중국 연계 (priority 1 — 사용자 관심 최상위)
  - {canonical: Volt Typhoon,  mitre_id: G1017, priority: 1, aliases: [Vanguard Panda, BRONZE SILHOUETTE, Insidious Taurus]}
  - {canonical: Flax Typhoon,  priority: 1, aliases: [Ethereal Panda, RedJuliett]}
  - {canonical: Salt Typhoon,  priority: 1, aliases: [GhostEmperor, FamousSparrow, Earth Estries]}
  - {canonical: APT41,         mitre_id: G0096, priority: 2, aliases: [Wicked Panda, BARIUM, Brass Typhoon]}
  - {canonical: APT31,         mitre_id: G0128, priority: 2, aliases: [Zirconium, Judgment Panda, Violet Typhoon]}
  # ── DPRK 연계 (priority 2)
  - {canonical: Lazarus Group, mitre_id: G0032, priority: 2, aliases: [HIDDEN COBRA, Labyrinth Chollima, Diamond Sleet]}
  - {canonical: Kimsuky,       mitre_id: G0094, priority: 2, aliases: [Velvet Chollima, Emerald Sleet, THALLIUM, Larva-24005]}
  - {canonical: APT37,         mitre_id: G0067, priority: 3, aliases: [Reaper, ScarCruft, Ricochet Chollima]}
  - {canonical: Andariel,      mitre_id: G0138, priority: 3, aliases: [Onyx Sleet, Silent Chollima]}

# covert network(ORB/봇넷)는 그룹이 아닌 '인프라 개체' — MITRE Groups 정규화(D4) 대상 밖.
# entity_type=covert_network로 별도 추적하며 연관 그룹에 링크.
covert_networks:
  - {canonical: KV-Botnet,    priority: 1, linked_groups: [Volt Typhoon], aliases: [JDYFJ Botnet, JDY cluster],
     node_profile: "EoL SOHO 라우터(Cisco RV, NetGear ProSAFE, DrayTek), IP 카메라"}
  - {canonical: Raptor Train, priority: 1, linked_groups: [Flax Typhoon], operator: Integrity Technology Group,
     node_profile: "SOHO 라우터, IoT(웹캠·DVR), 방화벽, NAS"}
  - {canonical: ORB-networks-generic, priority: 1, aliases: [SPACEHOP, FLORAHOX],
     note: "Mandiant 명명 ORB 계열 — 보고서별 명칭 편차 큼, unmapped 보존 우선"}
# 규칙: MITRE 미등재 명칭은 alias_status=unmapped로 자동 보존 (D4). mitre_id 미기재 그룹은 이름 기반 매칭으로 운용.
```
```

---

## 5. 데이터 모델 (db/schema.sql)

```sql
-- 소스 대장 (사용자 지정 컬럼 순서 준수: D8)
CREATE TABLE reports (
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
CREATE TABLE iocs (
  ioc_id         TEXT PRIMARY KEY,          -- IOC-{seq}
  source_id      TEXT NOT NULL REFERENCES reports(source_id),
  ioc_value      TEXT NOT NULL,             -- 정규화값 (defang 해제). 원형은 raw_form에
  raw_form       TEXT NOT NULL,             -- 원문 등장 원형 (hxxp://, [.] 포함) — 원문 대조 검증의 기준
  ioc_scope      TEXT NOT NULL CHECK(ioc_scope IN
                   ('ip','domain','url','cert','jarm','ja3','hash_md5','hash_sha1','hash_sha256','email','mutex','filepath')),
  context        TEXT NOT NULL CHECK(context IN ('malicious','victim','legitimate_infra','relay_node','unknown')),
                  -- relay_node (v4.2): 침해된 정상 기기가 은닉 중계망 노드로 동원된 경우 —
                  -- 악성(중계 트래픽)과 피해자(기기 소유자)의 이중성. 별도 Vetting·수명 규칙 적용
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

CREATE TABLE campaigns (
  campaign_id TEXT PRIMARY KEY, name TEXT, status TEXT CHECK(status IN ('new','active','closing','closed')),
  actor_id TEXT, attribution_confidence TEXT,
  first_seen TEXT, last_seen TEXT            -- 소속 사건·IoC의 min/max 집계값
);

CREATE TABLE threat_actors (
  actor_id TEXT PRIMARY KEY, canonical_name TEXT, mitre_id TEXT,
  entity_type TEXT NOT NULL DEFAULT 'actor' CHECK(entity_type IN ('actor','covert_network')),  -- v4.2: ORB/봇넷은 그룹이 아닌 인프라 개체
  linked_actor_ids TEXT,                     -- JSON: covert_network가 서비스하는 그룹들 (예: KV-Botnet → Volt Typhoon)
  priority INTEGER DEFAULT 2,               -- watchlist 우선순위 (1 최상)
  aliases TEXT, watchlist INTEGER DEFAULT 0, alias_status TEXT DEFAULT 'mapped', profile_summary TEXT
);

-- 재관측 이력 (D11, D12)
CREATE TABLE reobservations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_id TEXT NOT NULL REFERENCES iocs(ioc_id),
  observed_at TEXT NOT NULL,
  channel TEXT NOT NULL CHECK(channel IN ('report','feed','urlhaus','device')),
  source_ref TEXT,                           -- source_id 또는 피드 레코드 참조
  days_after_expiry INTEGER                  -- observed_at - expiry_at (만료 상태였을 때만, 아니면 NULL)
);

-- 자동 판정·수동 번복 감사 이력
CREATE TABLE decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ioc_id TEXT NOT NULL, decided_at TEXT NOT NULL,
  actor TEXT NOT NULL,                       -- 'vetting_agent' | 'user'
  action TEXT NOT NULL,                      -- approve_detect|promote_block|quarantine|reject|recall|expire|reactivate_review
  reason TEXT
);

-- 관리대장 = 조인 뷰 (D8). 사용자 지정 컬럼 + 시점 근거 분리 형식
CREATE VIEW ioc_register AS
SELECT r.source_id, r.threat_type, r.campaign_actor, r.report_title, r.publisher,
       r.published_date, r.source_url, r.report_format, r.summary,
       i.ioc_id, i.ioc_value, i.ioc_scope, i.context,
       i.first_seen, i.first_seen_basis, i.last_seen, i.last_seen_basis,
       i.expiry_at, i.status, i.vetting_score, i.decision_reason, i.corroboration
FROM iocs i JOIN reports r ON i.source_id = r.source_id;
```

---

## 6. 모듈 명세

각 모듈은 독립 실행 가능해야 하며(`python -m src.pipeline.analysis --date 2026-07-06`), 모듈 간 데이터는 DB를 통해서만 전달한다.

### 6.1 collectors/feed_collector.py
- 입력: config.sources.feeds / 출력: reports 행 (raw_text_path에 원문 스냅샷 저장)
- 규칙: window_hours 필터, 소스 단위 실패 격리(skip + 로그), source_id 채번 `{SRC}-{YYYYMMDD}-{seq}`
- 원문 스냅샷은 필수다. IoC 무결성 검증(원문 대조)과 사후 감사의 근거이므로 HTML 원본을 보존한다. PDF 보고서는 텍스트 추출본과 원본 모두 저장.

### 6.2 collectors/search_collector.py
- domain_whitelist 밖 결과는 즉시 폐기 (Tier-1 사칭 노이즈 차단 — 실측에서 확인된 문제)
- feed와 URL 중복 시 skip

### 6.3 collectors/ioc_feed_collector.py (용도①)
- ThreatFox 최근 1일 export, MalwareBazaar/OTX는 워치리스트 태그 구독분
- 피드 IoC는 reports에 합성 소스 행(`TFX-{date}-{seq}`, report_format=json)을 만들고 iocs에 적재
- 피드 제공 confidence·first_seen 보존 (first_seen_basis=feed_first_seen)
- **structured_ioc_sources 처리 (v4.1)**:
  - `github_repo/github_org`: GitHub API로 마지막 실행 이후 커밋 diff만 조회 (전체 클론 금지 — 대역폭·중복 방지).
    신규/변경 파일을 소스별 parse 규칙(per_post_folder / per_campaign_folder / per_report_file)으로 파싱
  - `misp_download` (CERT-FR): /ioc/ 목록 페이지에서 신규 항목 감지 → MISP JSON 다운로드·파싱.
    SNORT/YARA 룰 파일은 iocs가 아닌 output/rules/에 별도 저장 (룰은 IoC 스키마 대상 아님)
  - 정형 파일 출처이므로 **3단 검증 중 ①(LLM)·③(원문 대조) 생략, ②(형식 검증)만 수행** — 원문이 곧 정형 데이터
  - reports 합성 행 생성 시 연결된 블로그/보고서 URL을 source_url로 기록 (Volexity·ESET·JPCERT는 저장소가 게시물과 1:1 연동)
  - 사건 중복 주의: unit42_gh는 unit42 RSS와, certfr_ioc는 CERT-FR CTI 보고서와 동일 사건 이중 유입 — dedup에서 source_url·CVE·캠페인 키로 병합
  - first_seen_basis=feed_first_seen (파일 내 명시 시) 또는 커밋 일자 폴백

### 6.4 pipeline/dedup_refine.py
- 사건 클러스터링: CVE/그룹/멀웨어 키 매칭 → 임베딩 유사도 → LLM 검증 순
- 캠페인 연속성: DB 이력 대조 → campaign_id 부여, status(new/active/closing)
- campaign_id 채번: `CAMP-{YYYY}-{seq4}` (예: CAMP-2026-0142). 신규 판정 시에만 채번, 병합 시 오래된 ID 유지
- **재관측 감지 (D11~D13)**: 신규 IoC를 iocs 전체와 대조(status 무관)
  - 매칭 & status ∈ (approved_*, grace) → last_seen 갱신 + reobservations 기록
  - 매칭 & status = expired → reobservations 기록(days_after_expiry 산출) + status=pending으로 재판정 회부 (자동 복귀 금지)
  - 매칭 없음 → 신규 처리

### 6.5 pipeline/ioc_extract.py
- 대상 scope: ip, domain, url, cert(SHA1/SHA256 지문), jarm, ja3, hash_md5/sha1/sha256, email, mutex, filepath
- 3단 검증: ① LLM 추출(defang 정규화 포함, structured output 강제) → ② utils/ioc_regex.py 형식 검증 → ③ **raw_form이 원문 스냅샷에 문자열로 실존하는지 대조. 불일치 시 무조건 폐기** (환각 차단, 협상 불가 규칙)
- 부가 추출(LLM): context(malicious/victim/legitimate_infra), **본문 내 관측 시점 서술** → 있으면 first_seen_basis=observed_in_report, 없으면 report_date_fallback
- 출력: iocs 행 (status=pending)

### 6.6 pipeline/ioc_vetting.py (D5, D6)
```
def vet(ioc) -> Decision:
    # G1: allowlist — 자사 자산 → 클라우드 대역 → Tranco → known-good 해시 순
    if match_allowlist(ioc): return REJECT("allowlist:" + rule)
    # G2: context
    if ioc.context in ("victim", "legitimate_infra"): return REJECT("context")
    # G3: 교차검증 (ThreatFox → OTX 순차 조회, 결과 corroboration에 기록)
    corr = corroborate(ioc)            # 실패/타임아웃 시 corr=None
    if corr is None: return PENDING("g3_unavailable")   # pending_block: 배포 금지 유지
    # G4+G5: 점수 합산 (config.vetting.weights)
    score = score_ioc(ioc, corr)
    if score >= T_HIGH: return APPROVE_DETECT(score)
    if score >= T_LOW:  return QUARANTINE(score)        # 7일간 일 1회 재조회, 미달 시 자동 폐기
    return REJECT(f"score:{score}")
```
- 모든 판정은 gate_results(JSON)와 decisions 테이블에 전수 기록 (재구성 가능성 요건)
- daily_approve_cap 초과분: 자동 격리 + 알림
- 예외 가점: 워치리스트 그룹 연계 + Tier-1 출처는 watchlist_bonus 적용 (교차 0건 신규 표적형 IoC의 탐지 지연 완화)
- **priority 차등 (v4.2)**: watchlist_bonus는 priority 1 = +25, priority 2 = +15, priority 3 = +10. covert_network 연계도 동일 적용
- **relay_node 특수 규칙 (v4.2)**: context=relay_node인 IoC(ORB/봇넷 노드)는
  ① G2에서 반려하지 않음 (victim과 달리 능동 중계 인프라이므로 탐지 가치가 있음)
  ② **차단 승격 자동 금지 — approved_detect가 상한.** 노드는 침해된 정상 기기(가정·기업 라우터)라
     차단 시 정상 사업장 트래픽을 막을 수 있고, 노드 IP의 회전이 빨라 차단의 실효도 낮음.
     차단이 필요한 예외는 사람이 user_override로만 수행
  ③ 만료 단축 적용 (lifecycle.relay_node_expiry_days) — 테이크다운·재구성으로 노드 목록의 부패가 일반 C2보다 빠름

### 6.7 pipeline/register_builder.py
- ioc_register 뷰를 CSV/XLSX로 출력 (output/{date}/ioc_register.csv — 전체 누적 + 당일 신규 시트 분리)
- approved 패키지: `ioc_approved_{date}.csv` + `ioc_bundle_{date}.stix2.json` (stix2 라이브러리)
  - CSV 필드: ioc_value, ioc_scope, context, vetting_score, campaign_id, campaign_actor, first_seen, last_seen, expiry_at, mode(detect|block), source_url
- pending/quarantined/rejected는 패키지에 절대 포함 금지 (D6)

### 6.8 pipeline/daily_report.py — 산출물 템플릿
```markdown
# 데일리 사이버 위협 브리핑 — {date}
## 1. Executive Summary (3~5줄)
## 2. 긴급 (Critical / 실악용 / 워치리스트 중대 활동)
   각 항목: [IoC ● {scope}×{n}] | 귀속(confidence) | 권고 조치 | 출처
## 3. 진행 중 캠페인 — 신규
## 4. 진행 중 캠페인 — 업데이트 (전일 대비 변화만)
## 5. 주요 취약점 (신규 CVE / KEV)
## 6. 워치리스트 그룹 하이라이트
## 부록 A. IoC 판정 통계 (승인 n / 격리 n / 반려 n, 주요 반려 사유, 격리 목록 링크)
## 부록 B. 수집 통계 (소스별 건수, 중복 제거, 실패 소스)
```
정렬: severity DESC → ioc_available DESC → watchlist DESC. 항목 상한 config 준수.

### 6.9 pipeline/weekly_report.py
- 신규 수집 없음. DB 재집계만 (D2)
- 섹션: 워치리스트 그룹별 동향(활동 없으면 "관측 없음" 명시) / TTP 변화 / unmapped 신규 명칭 목록 / 귀속 미상 주요 캠페인 / IoC 라이프사이클(만료 예정, 차단 승격 예정, 주간 판정 통계, 오탐·회수 이력) / (매월 첫 주) 코호트 분석 표 첨부

### 6.10 pipeline/qa_gate.py
- 검사: 전 항목 URL HTTP 검증 / CVE 형식·NVD 실존 / **iocs 전수 raw_form 원문 재대조(추출과 독립 이중 검증)** / attribution_confidence·first_seen_basis 등 필수 필드 완전성 / approved 패키지에 pending 혼입 여부
- 실패: 항목 제외 후 발행 + 실패 내역 부록 기재. IoC 대조 불일치는 무조건 폐기.

### 6.11 lifecycle/lifecycle.py (용도③, D10, D11)
```
매일:
1. expiry 도래 스캔: now > expiry_at AND status=approved_* → status=grace (grace_tier.enabled)
   grace 만료(+60d) → 완전 제거 목록 생성, status=expired (레코드 보존)
2. URLhaus 재조회: 배포 중 url/domain → online이면 last_seen 갱신(basis=urlhaus_online)
   → expiry_at 자동 연장 (슬라이딩 윈도우)
3. 차단 승격: deployed_at + promote_after_days 경과 & 오탐 이력 없음 → 승격 목록 생성
   (승격 실행은 배포 스크립트/수동 — 목록만 생성)
4. 격리 재평가: quarantined 대상 G3 재조회, 7일 미달 시 rejected 전환
```

### 6.12 lifecycle/cohort_report.py (D12)
- 월별 만료 코호트(만료월 × scope) 기준, 관찰 창 90일 내 재관측률 + days_after_expiry 중위수 산출
- 판정 규칙: 재관측률 > 5% → "상향 검토" 권고 / < 1% 3개월 연속 → "단축 검토" 권고 / 코호트 크기 < 30 → "표본 부족, 분기 집계로 이월"
- **출력은 권고 표시까지만. config 변경은 사람이 수행하고 decisions에 이력 기록** (자동 조정 금지)
- 운영 첫 2~3개월은 권고 비활성(관찰 전용) — config 플래그로 제어

### 6.13 scripts/recall.py
- `recall.py --ioc IOC-0001 [--cascade-source]`: 단일 IoC 또는 동일 source_id 전체 회수
- status=recalled, 배포 제거 목록 생성, decisions 기록, 오탐 사유 입력 → allowlist/가중치 개선 백로그에 적재

---

## 7. LLM 사용 규약 (src/llm/)

| 작업 | 모델 | 규칙 |
|---|---|---|
| 분류·귀속·심각도 | analysis_model | structured output(JSON schema) 강제. confidence 필드 누락 시 재시도 |
| IoC·관측시점 추출 | extract_model | 원문 전체 입력, raw_form 그대로 반환 요구. "원문에 없는 값 생성 금지" 명시 |
| 요약·브리핑 문장 | summary_model | 항목당 3~5문장, 원문 15단어 초과 인용 금지 |

공통: 프롬프트는 src/llm/prompts/에 파일로 버전 관리. 응답 JSON 파싱 실패 시 1회 재시도 후 해당 항목 skip + 로그.

### 7.1 코드 vs LLM 역할 분담 (구현 시 준수)

**원칙: LLM은 판단하고, 코드는 검증·집행한다.** LLM은 비정형 텍스트를 구조화된 판단으로 바꾸는 작업에만 사용하고,
사실 확인과 규칙 집행은 결정론적 코드가 수행한다. **배포 경로(Vetting 판정 → 패키지 생성 → 만료 처리)에는
LLM을 절대 넣지 않는다** — 배포 판정은 재현 가능·감사 가능해야 하며, LLM 산출물은 코드 검증(형식·원문 대조·스키마)을
통과해야만 배포 경로에 진입한다. 근거: LLM 판단 오류는 보고서 품질 문제로 끝나지만, 배포 판정 오류는 장비 오차단이라는 실피해다.

| 모듈 | 담당 | 분담 내용 |
|---|---|---|
| coordinator | 코드 100% | 스케줄·순서·재시도·실패 격리 |
| collectors 3종 | 코드 100% | 파싱, GitHub diff, MISP 다운로드, 스냅샷 저장 |
| dedup_refine | 하이브리드 | 코드: 키 매칭·임베딩 유사도(1·2차 필터) / LLM: 경계 사례의 동일 사건 최종 판정(3차) |
| analysis | LLM 중심 | 유형·심각도·귀속(confidence)·ATT&CK·relevance 판단. 출력은 JSON 스키마 강제, 코드가 필드 완전성 검사 |
| ioc_extract | 하이브리드 | LLM: 후보 추출·defang 해석·context·관측시점 / 코드: 정규식 검증 + 원문 대조(불일치 무조건 폐기) |
| ioc_vetting | 코드 100% | 허용목록·API 조회·가중치 산술·3-way 판정. **LLM 사용 금지 구간** |
| register_builder | 코드 100% | 조인 뷰 출력, CSV/STIX, pending 혼입 차단 |
| daily/weekly_report | LLM 중심 | 요약문·추세 서술 / 코드: 템플릿 구조·정렬·상한·집계 |
| qa_gate | 하이브리드 | 코드: URL·CVE·IoC 전수 재대조·필드 검사 / LLM: 요약-원문 불일치(환각) 샘플 검사 |
| lifecycle/cohort | 코드 100% | 만료 계산, URLhaus 재조회, 코호트 통계. **LLM 사용 금지 구간** |

---

## 8. 구현 로드맵 (Antigravity 작업 단위)

**개발 도구 모델 운용 지침**: 본 설계서는 명세가 확정된 상태이므로 구현은 Gemini 3.5 Flash를 기본으로 진행한다.
각 Phase 종료 시 설계서-코드 정합성 검토를 수행한다.
기타 실험적/고비용 모델은 본 프로젝트 난이도 대비 비용 비효율로 사용하지 않는다.

### Phase 0 — 스캐폴딩 & 설정 (필수 선행: 자사 자산 목록)
- [ ] 리포지토리 구조 생성, schema.sql 적용, config 로더
- [ ] allowlist 초기 구축: own_assets.txt(수동 입력 대기), update_allowlist.py(Tranco·클라우드 대역 다운로드)
- [ ] mitre_groups.py: ATT&CK STIX 데이터 로드, 별칭 조회 함수, watchlist.yaml 검증
- 완료 기준: `pytest tests/` 통과하는 빈 파이프라인 골격

### Phase 1 — 수집 (feed → ioc_feed → search 순)
- [ ] **소스 URL 실검증 선행**: config의 피드 URL은 설계 시점 표기 — 구현 첫 작업으로 전 소스 URL의 실제 응답·포맷을 확인하고 불일치 시 config 수정 (특히 ncsc_mar RSS 경로, mandiant RSS)
- [ ] feed_collector: 소스 파싱, 스냅샷 저장, 실패 격리
- [ ] ioc_feed_collector: ThreatFox export 적재 (구조화 IoC 확보로 후속 단계 테스트 데이터 겸용)
- [ ] search_collector: whitelist 필터 포함
- 완료 기준: 3일 연속 수동 실행, 소스별 수집 건수 리포트, 누락·중복 육안 점검

### Phase 2 — 정제·분석·추출
- [ ] dedup_refine: 키 매칭 → 임베딩 → LLM 3단, 재관측 감지 분기 포함
- [ ] analysis: 분류·귀속(confidence 필수)·relevance·unmapped 처리
- [ ] ioc_extract: 3단 검증 + 관측시점 추출
- 완료 기준: test_ioc_extract 통과 — fixtures 실보고서 대상 **원문 대조 일치율 100%**, 분류 샘플 30건 수동 평가 ≥ 90%
- [ ] (선택) 모델 평가: analysis/extract 성능을 주기적으로 점검하고 필요시 상위 모델 검토. 판정 근거를 커밋 메시지에 기록

### Phase 3 — Vetting·대장·수명 ★ 배포 안전성 게이트
- [ ] ioc_vetting: G1~G5, pending_block, cap, 전수 기록
- [ ] register_builder, lifecycle, recall.py
- [ ] backtest.py: 과거 2주 데이터 재판정
- 완료 기준(미충족 시 배포 출력 비활성 유지): **allowlist 주입 테스트 REJECT 100%** / 알려진 악성 IoC(ThreatFox 검증셋) 승인율 측정·보고 / pending 혼입 0건

### Phase 4 — 보고서·운영 전환
- [ ] daily_report, weekly_report, qa_gate, coordinator 통합, 스케줄 등록
- [ ] 실패·급증 알림, 토큰 비용 로깅
- 운영 규칙: **개시 후 14일간 전량 detect 고정** (config.ops_freeze), 이후 승격 개시
- 완료 기준: 5일 연속 무인 실행 성공 + 산출물 3종 품질 리뷰

### Phase 5 — 고도화 (백로그)
- cohort_report 권고 활성화(관찰기간 후) / 웹 대시보드(번복·롤백 UI) / 장비 API 직접 배포 / 그레이스 티어 device 채널 연동 / Critical 실시간 알림

---

## 9. 테스트 요구사항 (tests/)

| 테스트 | 내용 | 기준 |
|---|---|---|
| test_ioc_extract | fixtures 실보고서에서 추출 → raw_form 원문 대조 | 일치 100%, 환각 0 |
| test_ioc_extract_defang | hxxp://, [.] 등 변형 정규화 | 왕복 변환 무손실 |
| test_vetting_allowlist | 자사 자산·Tranco·클라우드 IP 주입 | REJECT 100% |
| test_vetting_pending | G3 실패 시나리오 | 배포 패키지 미포함 확인 |
| test_lifecycle | last_seen 갱신 → expiry 연장, 만료 → grace → expired 전이 | 상태 기계 정합 |
| test_reobservation | expired IoC 재유입 | reobservations 기록 + pending 회부, 자동 복귀 없음 |
| test_register_view | 조인 뷰 컬럼 순서·완전성 | D8 스키마 일치 |

---

## 10. 운영 규칙 요약 (런북)

1. 자동 승인 IoC도 detect 모드부터. 차단 승격은 유예 + 무오탐 조건. (D6)
2. pending/격리/반려는 어떤 경로로도 배포되지 않는다. (D6)
3. 오탐 인지 즉시 `scripts/recall.py` — 회수 후 사유 기록이 개선 루프의 입력이다.
4. 만료 IoC는 삭제하지 않는다. (D11)
5. 수명 파라미터·Vetting 가중치 변경은 사람이 하고 decisions에 남긴다. (D12)
6. 주간 15분: 자동 승인 무작위 10건 샘플 감사 + 격리 목록 + 승격 예정 확인.
7. own_assets.txt 변경(자산 추가·제거) 시 당일 반영 — 이 파일의 정확성이 자기 차단 사고를 막는 유일한 방어선이다.
8. relay_node(ORB/봇넷 노드) IoC의 용도는 차단 목록이 아니라 **조기 경보**다 — 자사 네트워크와 노드 간 통신 관측이 목적이며, 실질 방어는 TTP 레벨(EoL 엣지 장비 교체, 엣지 취약점 패치)에서 수행한다. 노드 IP 차단으로 이 위협이 방어된다고 기대하지 말 것.

---

## 11. 알려진 한계 (설계상 수용된 리스크)

- 자동 Vetting은 오탐 확률을 낮출 뿐 0으로 만들지 못한다. 최종 안전망은 판정이 아니라 배포 정책(detect 우선·롤백·만료)이다.
- 교차검증 0건인 신규 표적형 IoC는 격리로 빠져 탐지가 지연될 수 있다. watchlist_bonus로 완화하되 완전 해소는 불가능하다.
- 재관측률은 우리 가시권(Tier-1 + 피드) 내 측정이므로 실제 재사용률의 하한 추정치다. 낮다는 이유로 공격적 수명 단축을 하지 않는다.
- first_seen의 report_date_fallback은 늦은 상한 추정이다. basis 컬럼으로 정밀도를 구분해 두었으므로, 분석 시 폴백 건을 동일 신뢰도로 취급하지 말 것.
- Tier-1 전용 수집의 커버리지 공백은 측정 수단이 제거된 상태다(Tier-2 분리로 승격 경로 KPI 소멸). 뉴스 프로젝트 구축 시 campaign_id 연계로 복원한다.
