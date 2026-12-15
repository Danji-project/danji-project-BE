# Git 컨벤션 - 단지네 프로젝트 (BE)

- 브랜치: `feature/…`(또는 `feat/…`), `fix/…`, `refactor/…`, `chore/…` → PR로 병합
- 커밋 메시지: `타입: 한국어 설명 (#이슈번호)`
  - 타입: `feat`, `fix`, `refactor`, `chore`
  - 예: `fix: OAuth2 토큰 교환 시 Redis 데이터 유효성 검사 추가 (#108)`
- `main`에 직접 커밋하지 않는다. `pre-commit` 훅이 막는다. (설정 방법은 [hooks.md](hooks.md))
