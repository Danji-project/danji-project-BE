# Git 컨벤션 - 단지네 프로젝트 (BE)

## 브랜치 전략

```
feature/… · fix/… · refactor/… · chore/…
        │  PR (빌드/테스트만)
        ▼
     develop   ← 기본 브랜치. 개발 통합
        │  PR (배포 시점에만)
        ▼
       main    ← push(merge) 되면 운영 서버에 자동 배포
```

- 작업 브랜치는 **`develop`에서** 만든다.
  ```bash
  git switch develop && git pull
  git switch -c feature/<기능명>
  ```
- 작업 브랜치 → **`develop`** 으로 PR. PR에서는 빌드/테스트만 실행된다.
- 배포할 때만 **`develop` → `main`** PR을 만들어 merge 한다. merge 되면 자동 배포된다. ([deployment.md](deployment.md))
- `main`, `develop`에 직접 커밋하지 않는다. `pre-commit` 훅이 막는다. (설정 방법은 [hooks.md](hooks.md))

## 브랜치 이름

`feature/…`(또는 `feat/…`), `fix/…`, `refactor/…`, `chore/…`

## 커밋 메시지

- 형식: `타입: 한국어 설명 (#이슈번호)`
- 타입: `feat`, `fix`, `refactor`, `chore`
- 예: `fix: OAuth2 토큰 교환 시 Redis 데이터 유효성 검사 추가 (#108)`
