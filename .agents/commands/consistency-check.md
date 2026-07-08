설계서-코드 정합성 검토를 수행하라. Opus 4.8 (effort: xhigh) 사용을 권장한다 (DESIGN_v4.md §8 모델 지침).

절차:
1. docs/DESIGN_v4.md의 §0 결정사항(D1~D13)과 docs/DECISIONS.md를 읽는다
2. CLAUDE.md의 절대 규칙 7개에 대해 현재 코드베이스를 스캔한다:
   - 배포 경로 모듈(ioc_vetting, register_builder, lifecycle) 내 LLM 클라이언트 import/호출 여부
   - 배포 산출물 생성 코드의 status 필터 (pending/quarantined/rejected 배제 확인)
   - raw_form 원문 대조 실패 시 폐기 로직 존재 여부 (extract와 qa 양쪽)
   - expired 레코드 DELETE 문 존재 여부 (있으면 위반)
   - relay_node → approved_block 전이 경로 존재 여부 (있으면 위반)
   - 시크릿 하드코딩 (config·코드·테스트 내 API 키 패턴)
   - expired 재관측의 자동 복귀 경로 (pending 회부 없이 approved 복원 시 위반)
3. 구현 완료 모듈 각각을 설계서 §6 해당 명세와 대조하고 차이를 표로 정리한다:
   | 모듈 | 명세 | 구현 | 차이 | 판정(위반/의도적 개선/미구현) |
4. DB 스키마와 schema.sql, config와 코드 내 참조 키의 불일치를 확인한다
5. "의도적 개선"으로 판정한 차이는 DECISIONS.md 등재 여부를 확인하고, 미등재면 등재를 요구한다

출력: 위반 목록(심각도순) → 수정 제안 → 정합 확인 항목 요약. 위반이 0건이 아니면 통과로 보고하지 말 것.
