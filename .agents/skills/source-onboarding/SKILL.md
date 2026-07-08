---
name: source-onboarding
description: 수집 소스를 추가·변경할 때(2차 백로그 cert_ua, sentinellabs, checkpoint_research, ms_threat_intel 포함) 반드시 이 절차를 따른다. 절차 누락(특히 whitelist 미반영, fixture 미추가)이 가장 잦은 실수 유형이다.
---

# 신규 소스 온보딩 절차 (DESIGN_v4.md §4.1, §6.1~6.3 준거)

## 체크리스트 (순서대로, 전 항목 완료 전 merge 금지)
1. [ ] 소스 유형 판별: 비정형 보고서(feeds) / 정형 IoC(structured_ioc_sources) / IoC 피드(ioc_feeds)
   - 판별 기준: 기계 판독 파일(CSV/JSON/MISP)을 직접 제공하면 structured — 추출 비용 0이 우선
2. [ ] URL 실검증: 실제 응답·포맷 확인 (RSS 유효성, 인코딩, 갱신 주기). 설계서의 URL은 설계 시점 표기다
3. [ ] config 등록: id 중복 없이, tier·parse 규칙 명시. 주석에 소스 특성(귀속 배제, 언어 등) 기록
4. [ ] search domain_whitelist에 도메인 추가 (누락 시 search_collector가 해당 소스 결과를 폐기한다)
5. [ ] 파서 구현: 소스 단위 실패 격리(skip+로그) 준수. GitHub류는 커밋 diff만 조회 (전체 클론 금지)
6. [ ] 원문 스냅샷 저장 확인 (raw_text_path — IoC 대조·감사의 전제)
7. [ ] fixtures에 실제 응답 스냅샷 2건 이상 추가 + 파서 테스트
8. [ ] 중복 유입 검토: 기존 소스와 동일 사건 이중 유입 경로가 있는가
   (예: unit42_gh ↔ unit42 RSS, certfr_ioc ↔ CERT-FR 보고서) → dedup 병합 키 확인
9. [ ] 3일 수집 검증: 수집 건수·누락·노이즈 육안 점검
10. [ ] 2주 후 측정 리포트: 소스별 중복률, 유일 출처 기여율(해당 소스가 유일 출처인 사건 비율)
    → 이 지표가 소스 유지/제거 판단의 근거다

## 금지 사항
- Tier-2 뉴스·동향 소스 추가 금지 (D1 — 별도 프로젝트 소관)
- 소스별 커스텀 IoC 정규식 추가 금지 — utils/ioc_regex.py 단일 소스 유지
- 수집 0건을 실패로 처리하지 말 것 (GitHub류는 무커밋 일이 정상 상태)
