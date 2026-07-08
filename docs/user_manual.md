# CTI Multi-Agent 파이프라인 사용 매뉴얼

본 매뉴얼은 CTI(Cyber Threat Intelligence) 수집, 정제, 분석, 검증 및 배포 자동화 파이프라인 시스템의 설정, 작동 방식 및 구동 명령어에 대해 설명합니다.

---

## 1. 시스템 개요

본 시스템은 외부의 다양한 사이버 위협 피드 및 기술 블로그로부터 인텔리전스를 수집하고, 멀티에이전트 아키텍처를 기반으로 위협 요소를 추출 및 정제하여 최종 보안 장비에 배포 가능한 무결성 지표(IoC)를 산출하는 파이프라인입니다.

### 핵심 처리 흐름 (Pipeline Steps)
```mermaid
graph TD
    A[Threat Feeds Ingestion] --> B[Deduplication & Campaign Clustering]
    B --> C[3-Way IoC Extraction]
    C --> D[Threat Profiling & Relevance Scoring]
    D --> E[Vetting Safety Gates]
    E --> F[QA Gate Integrity Checks]
    F --> G[Excel/CSV/STIX 2.1 Packaging]
    G --> H[Lifecycle Management]
    H --> I[Threat & Cohort Reporting]
```

---

## 2. 설치 및 설정

### 2.1 환경 설정 파일 (`.env`)
프로젝트 루트 디렉토리에 `.env` 파일을 생성하고 아래의 API 토큰 및 설정을 입력합니다.

```env
GOOGLE_API_KEY=your_gemini_api_key_here
OTX_API_KEY=your_otx_api_key_here
NVD_API_KEY=your_nvd_api_key_here
GITHUB_TOKEN=your_github_token_here
```

### 2.2 설정 파일 (`config.yaml`)
`config.yaml` 파일에서 DB 경로, 활성 모델, Vetting 임계값, Ops Freeze 상태 등을 조절합니다.
* **임베딩 모델**: `text-embedding-004` (사건 클러스터링 유사성 측정용)
* **분석 모델**: `gemini-3.5-flash` (분석 및 정제용)
* **Ops Freeze**: `true` 시 수명 주기의 격리 지표(quarantined)에 대한 자동 차단 승격(Block)을 중단합니다.

---

## 3. 구동 방법 (Execution Commands)

### 3.1 전체 파이프라인 실행
수집부터 정제, 검증, 산출물 생성까지의 전 프로세스를 순차 구동합니다.
```bash
python -m src.pipeline.coordinator
```

### 3.2 개별 모듈 단독 실행
각 기능을 디버깅 및 분석하기 위해 단독으로 구동할 수 있습니다.
* **피드 수집기**: `python -m src.collectors.feed_collector`
* **사건 클러스터링**: `python -m src.pipeline.dedup_refine`
* **지표 추출기**: `python -m src.pipeline.ioc_extract`
* **위협 분석/스코어링**: `python -m src.pipeline.analysis`
* **Vetting Gates**: `python -m src.pipeline.ioc_vetting`
* **수명 주기 관리**: `python -m src.lifecycle.lifecycle`

### 3.3 자동화 테스트 스위트 실행
모든 유닛 테스트 및 E2E 기능 무결성을 검증합니다.
```bash
python -m pytest tests/
```

---

## 4. 산출물 구조 (Output Files)

파이프라인 실행이 완료되면 모든 결과 파일은 `output/{YYYY-MM-DD}/` 경로 및 `output/` 공용 디렉토리에 저장됩니다.

* **Excel 보안 지표 대장**: `output/{YYYY-MM-DD}/ioc_register.xlsx`
  * 기업 내 관리용 통합 IoC 스프레드시트.
* **CSV 배포용 지표**: `output/{YYYY-MM-DD}/ioc_approved_{YYYY-MM-DD}.csv`
  * 방화벽, IPS 등 차단 장비 연동용 정형 데이터.
* **STIX 2.1 번들**: `output/{YYYY-MM-DD}/ioc_bundle_{YYYY-MM-DD}.stix2.json`
  * 타 CTI 시스템 및 SIEM과 표준 포맷 연동을 위한 JSON 패키지.
* **일일/주간 위협 리포트**: `output/{YYYY-MM-DD}/daily_report.md` 및 `weekly_report.md`
  * 당일/당주 위협 동향을 인간 분석가 관점으로 작성한 마크다운 리포트.
* **만료 코호트 통계 리포트**: `output/cohort_recommendations.md`
  * 만료된 지표의 만료 후 90일 내 재관측 통계를 통해 수명 정책 변경(연장/단축)을 제안하는 피드백 리포트.

---

## 5. 핵심 비즈니스 규칙 & 안전 장치 (Safety Rules)

### 5.1 Vetting Score 판정 기준
* **$\ge$ 80점**: 즉각 승인 및 장비 배포 (`approved_block` 또는 `approved_detect`로 승격)
* **40점 ~ 79점**: 분석 보류 및 **격리 (`quarantined`)** 상태 지정 (추가 관찰)
* **$<$ 40점**: 신뢰도 미달로 **반려 (`rejected`)** 처리

### 5.2 QA Gate 오탐 필터
지표 배포 직전 아래 검사를 통과하지 못한 개별 지표는 **자동으로 `rejected` 전이되어 배포 패키지에서 즉시 제외**됩니다.
1. **원문 대조 검사**: 지표의 `raw_form`이 수집 당시의 본문 snapshot 파일 텍스트 내에 완전히 포함되어 있는지 검사 (환각/오독 방지).
2. **URL HTTP 가용성**: URL 지표가 네트워크 연결상 완전히 도달 가능한 상태인지 사전 점검.
3. **NVD CVE 존재성**: 수집된 취약점 매핑 정보(CVE)가 NVD 데이터베이스에 실존하는 유효한 식별자인지 검증.
4. **필수 필드 충족**: `attribution_confidence` 및 `first_seen_basis` 등 필수 컬럼의 완전성 검사.
