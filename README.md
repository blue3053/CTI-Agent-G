# CTI 멀티에이전트 시스템

상세 명세: docs/DESIGN_v4.md (구현 전 해당 모듈 섹션 필독). 운영 절차: docs/MANUAL.md.
결정 이력: DESIGN_v4.md §0 (D1~D13) + docs/DECISIONS.md (D14 이후).
설계 변경은 반드시 DECISIONS.md에 결정 번호로 기록 후 구현한다.

## 절대 규칙 (위반 = 실피해)
1. 배포 경로(ioc_vetting → register_builder → lifecycle)에 LLM 호출 금지 (§7.1)
2. status가 pending/quarantined/rejected인 IoC는 어떤 배포 산출물에도 미포함 (D6)
3. LLM 추출 IoC는 raw_form 원문 문자열 대조 실패 시 무조건 폐기 — 예외 없음 (§6.5)
4. expired 레코드 삭제 금지 (D11) / expiry_at = last_seen + 정책기간, first_seen 기준 금지 (D10)
5. context=relay_node는 approved_detect가 상한 — 차단 승격 코드 경로 자체를 만들지 말 것 (§6.6)
6. 시크릿은 .env 환경변수만 — config/코드/커밋에 키 기재 금지
7. 만료 IoC 재관측 시 자동 복귀 금지 — pending으로 Vetting 재통과 (D13)

## 규약
- 모듈 간 데이터 전달은 DB 경유만. 각 모듈은 `python -m src.pipeline.<module> --date YYYY-MM-DD` 단독 실행 가능해야 함
- 채번: source_id `{SRC}-{YYYYMMDD}-{seq}` / campaign_id `CAMP-{YYYY}-{seq4}` / ioc_id `IOC-{seq}`
- LLM 출력은 structured output(JSON schema) 강제. 프롬프트는 src/llm/prompts/에서 버전 관리
- 그룹 정규화는 MITRE ATT&CK Groups 단독. 미매핑 명칭은 alias_status=unmapped로 원명 보존 (D4)
- IoC/Vetting/소스 추가/프롬프트 작업 시 .claude/skills/의 해당 스킬을 먼저 읽을 것

## 명령
- 테스트: `pytest tests/`
- 백테스트(Phase 3 배포 게이트): `python scripts/backtest.py`
- Phase 종료 시: `/consistency-check` 실행 (Opus 4.8 권장, §8 모델 지침)
- 배포 활성화 전: `/safety-gate` 통과 필수
