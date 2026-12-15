# Hooks - 단지네 프로젝트 (BE)

## Git hooks

Git hook 스크립트는 저장소의 `.githooks/` 폴더에서 버전 관리한다. (`.git/hooks/`는 커밋되지 않으므로 사용하지 않는다)

### 최초 설정 (클론 후 1회)

```bash
git config core.hooksPath .githooks
```

- 로컬 설정이라 클론할 때마다 각자 실행해야 한다.
- 확인: `git config --get core.hooksPath` → `.githooks`

### 훅 목록

| 파일 | 실행 시점 | 동작 |
| --- | --- | --- |
| `.githooks/pre-commit` | `git commit` 직전 | 현재 브랜치가 `main` 또는 `develop`이면 커밋을 거부한다. detached HEAD는 통과. |
| `.githooks/pre-merge-commit` | `git merge`로 merge 커밋을 만들기 직전 | `pre-commit`을 그대로 실행 → `main`/`develop`에서 로컬 merge 커밋 거부. |

보호 브랜치 목록은 `pre-commit`의 `PROTECTED_BRANCHES` 변수(공백 구분)에서 관리한다. 현재: `PROTECTED_BRANCHES="main develop"`

### main / develop에서 실수로 작업했을 때

변경 내용은 그대로 둔 채 새 브랜치로 옮긴 뒤 커밋한다.

```bash
git switch -c feature/<기능명>
git commit
```

### 주의 사항

- 훅은 로컬 안전장치일 뿐이다. `git commit --no-verify`로 우회할 수 있으므로, `main`/`develop` 보호는 GitHub의 **Branch protection rule**(PR 필수)로 함께 설정되어 있다.
- 훅 파일은 반드시 **LF** 줄바꿈이어야 한다 (`.gitattributes`에 `/.githooks/* text eol=lf` 설정됨). CRLF면 `sh`가 스크립트를 실행하지 못한다.
- macOS/Linux에서는 실행 권한이 필요하다. Windows에서 새 훅을 추가할 때는 권한까지 커밋한다:
  ```bash
  git add --chmod=+x .githooks/<훅 파일>
  ```
- 새 훅을 추가하면 이 문서의 훅 목록 표도 갱신한다.

## Claude Code hooks

현재 프로젝트 단위 Claude Code hook(`.claude/settings.json`)은 없다.
Claude Code가 실행하는 `git commit`도 위 Git hook이 똑같이 막으므로 별도 설정은 필요하지 않다.
