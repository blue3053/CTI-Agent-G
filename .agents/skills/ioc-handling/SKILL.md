---
name: ioc-handling
description: IoC를 다루는 모든 코드 작업(ioc_extract, ioc_vetting, register_builder, dedup의 재관측 분기, 관련 테스트) 전에 반드시 읽는다. scope 정의, defang 정규화, raw_form 원문 대조, context 판별, 시점 4종 규칙을 담는다.
---

# IoC 취급 규칙 (DESIGN_v4.md §5, §6.5 준거)

## 1. scope 정의 (이 12개 외 값 금지 — DB CHECK와 일치해야 함)
ip, domain, url, cert, jarm, ja3, hash_md5, hash_sha1, hash_sha256, email, mutex, filepath
- cert = 인증서 SHA1/SHA256 지문. hash_*와 혼동 금지 (별도 scope)
- 형식 검증은 utils/ioc_regex.py 단일 소스로 수행. 모듈별 정규식 중복 정의 금지

## 2. defang 정규화 (왕복 무손실 요건)
- 해제 대상: hxxp:// hxxps:// [.] (.) [:] [@] {.} 등 방어적 표기 전체
- ioc_value = 정규화값(장비 등록용), raw_form = 원문 등장 원형 그대로
- 테스트 기준: raw_form → 정규화 → 재-defang 시 의미 손실 없어야 함 (test_ioc_extract_defang)

## 3. raw_form 원문 대조 (협상 불가)
- 대조 기준은 ioc_value가 아니라 **raw_form** — 원문 스냅샷(reports.raw_text_path)에
  문자열로 실존하는지 확인. 불일치 시 폐기 (LLM 환각 차단)
- 대조는 두 번 수행된다: ① ioc_extract 3단 검증의 ③ ② qa_gate의 독립 전수 재대조
- structured_ioc_sources 출처는 예외: 정형 파일이 곧 원문이므로 형식 검증만 수행 (§6.3)

## 4. context 판별 (5값, DB CHECK와 일치)
- malicious: 공격자 소유·운용 인프라 (C2, 유포지, 피싱 도메인)
- victim: 피해 조직의 자산 — Vetting G2에서 REJECT
- legitimate_infra: 정상 서비스(공용 CDN, 단축 URL 서비스 자체 등) — G2 REJECT
- relay_node: 침해된 정상 기기가 은닉 중계망(ORB/봇넷) 노드로 동원 — G2 통과,
  단 approved_detect 상한 + 만료 14일 (vetting-safety 스킬 참조)
- unknown: 판별 불가 — 감점 요소로 취급
- 판별 근거는 원문의 서술이다. "IoC 표에 있으니 malicious"로 단정하지 말 것 —
  벤더 IoC 표에는 피해자 정보가 섞이는 경우가 실재한다

## 5. 시점 4종 (D9 — 혼용 시 수명 계산 전체가 오염됨)
| 필드 | 의미 | basis 허용값 |
|---|---|---|
| first_seen | 위협 최초 관측 | observed_in_report / feed_first_seen / report_date_fallback |
| last_seen | 최근 활동 확인 | initial / reobserved_report / feed_update / urlhaus_online / device_hit |
| ingested_at | 시스템 수집 시각 | (basis 없음 — first_seen과 절대 혼용 금지) |
| published_date | 보고서 공개일 | reports 테이블 소속. IoC 수명 계산에 직접 사용 금지 |
- first_seen 결정: min(본문 명시 관측일, 피드 first_seen). 둘 다 없으면
  published_date 폴백 + basis=report_date_fallback (늦은 상한 추정임을 표시)
- LLM 추출 시 본문의 관측 시점 서술("observed in October 2025" 등)을 함께 추출한다

## 6. 재관측 분기 (dedup_refine 구현 시)
신규 IoC를 iocs 전체와 대조(status 무관):
- 매칭 & status ∈ (approved_*, grace) → last_seen 갱신 + reobservations 기록
- 매칭 & status = expired → reobservations 기록(days_after_expiry 산출) + status=pending 재판정 회부. 자동 복귀 금지 (D13)
- 매칭 없음 → 신규
