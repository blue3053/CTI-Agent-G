Phase 3 배포 안전성 게이트를 실행하라 (DESIGN_v4.md §8 Phase 3 완료 기준). 전 항목 통과 전 배포 출력은 비활성 상태를 유지해야 한다.

절차:
1. `pytest tests/test_vetting_allowlist.py tests/test_vetting_pending.py -v` 실행
2. `python scripts/backtest.py` 실행 — 과거 2주 데이터 재판정
3. 다음 기준을 각각 확인하고 실측치를 기록한다:
   - allowlist 주입 테스트(자사 자산·Tranco·클라우드 IP): REJECT 100% (1건이라도 통과하면 실패)
   - 알려진 악성 IoC(ThreatFox 검증셋) 승인율: 측정치 보고 (기준선 기록용)
   - 배포 패키지 내 pending/quarantined/rejected 혼입: 0건
   - relay_node의 approved_block 존재: 0건
4. config 확인: deployment.mode_initial=detect, ops_freeze_detect_only_days=14
5. own_assets.txt가 예시 값(203.0.113.x, company.co.kr 등 RFC5737/example)만 담고 있으면
   즉시 실패 처리한다 — 실자산 미등록 상태의 배포 활성화는 금지

출력: 항목별 pass/fail 표 + 실측치 + 최종 판정. 하나라도 fail이면 배포 활성화 불가를 명시하고
실패 원인과 수정 순서를 제시하라.
