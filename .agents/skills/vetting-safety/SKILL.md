---
name: vetting-safety
description: ioc_vetting, lifecycle, register_builder, backtest, recall 등 판정·배포·수명 계층의 코드 작업 전에 반드시 읽는다. G1~G5 게이트, 가중치, 상태 전이, relay_node 규칙, 배포 안전장치를 담는다. 이 계층은 LLM 사용 금지 구간이다.
---

# Vetting·배포 안전 규칙 (DESIGN_v4.md §6.6, §6.11, D5~D6 준거)

## 0. 대전제
- 이 계층 전체에 **LLM 호출 금지** — 판정은 재현·감사 가능해야 한다 (§7.1)
- G3 미완료(pending) IoC는 점수와 무관하게 배포 불가 (config.vetting.pending_block)

## 1. 게이트 순서 (조기 종료 — 순서 변경 금지)
G1 allowlist 대조 (자사 자산 → 클라우드 대역 → Tranco → known-good 해시 순) → 매칭 시 REJECT
G2 context 검사 → victim / legitimate_infra → REJECT. relay_node는 통과(§4 참조)
G3 교차검증 (ThreatFox → OTX) → 실패/타임아웃 시 PENDING (배포 금지 유지)
G4 소스 신뢰 등급 반영
G5 점수 합산 → score ≥ 70 APPROVE_DETECT / 40 ≤ score < 70 QUARANTINE / < 40 REJECT

## 2. 가중치 (config.vetting.weights와 일치 유지 — 코드 하드코딩 금지)
corroboration_2plus +40 / corroboration_1 +20 / tier1_source +25 /
structured_feed_origin +30 / explicit_c2_context +15 / kev_linked +10 /
watchlist_bonus priority_1 +25, priority_2 +15, priority_3 +10 /
single_source_no_corr −20

## 3. 상태 전이 (이 그래프 밖의 전이를 만들지 말 것)
pending → approved_detect | quarantined | rejected
approved_detect → approved_block (7일 무오탐 + relay_node 아님 + 승격 목록 경유)
approved_detect/approved_block → grace (expiry_at 도래) → expired (grace 60일 경과)
quarantined → approved_detect (7일 내 재조회 점수 충족) | rejected (7일 미달 자동 폐기)
approved_* → recalled (recall.py — 오탐 회수)
expired → pending (재관측 시 재판정 회부, D13)
- 모든 전이는 decisions 테이블에 actor(vetting_agent|user)·reason과 함께 기록

## 4. relay_node 특수 규칙 (v4.2)
① G2에서 반려하지 않음 ② **approved_detect 상한 — 차단 승격 코드 경로를 만들지 말 것**,
차단은 user_override로만 ③ 만료 relay_node_expiry_days=14 적용
운영 포지셔닝: 이 지표군은 차단 목록이 아니라 조기 경보다 (런북 §10-8)

## 5. 배포 안전장치 (전부 구현 필수)
- mode_initial=detect: 승인 IoC도 탐지 모드 우선. 운영 개시 후 14일 전량 detect 고정
- daily_approve_cap=200: 초과분 자동 격리 + 알림 (추출 오류·소스 오염 방어)
- recall.py: 단일 IoC 또는 --cascade-source 사건 단위 회수, 사유 기록
- 판정 근거 전수 기록: gate_results(JSON)에 게이트별 결과·점수 내역 — "왜"를 항상 재구성 가능해야 함

## 6. 수명 정책 (D10 — expiry는 last_seen 기준, first_seen 사용 금지)
ip/url 30d / domain 60d / cert·jarm·ja3 90d / hash 만료 없음 / relay_node 14d / grace 60d
- URLhaus online 재확인 → last_seen 갱신 → expiry 자동 연장 (슬라이딩 윈도우)
- 파라미터 변경은 사람만 수행, 시스템은 코호트 권고 표시까지 (D12)

## 7. 배포 게이트 (Phase 3 — 미통과 시 배포 출력 비활성 유지)
backtest.py: allowlist 주입 REJECT 100% / ThreatFox 검증셋 승인율 측정 / pending 혼입 0건
