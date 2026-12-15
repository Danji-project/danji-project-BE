# 배포 가이드 - 단지네 프로젝트 (BE)

현재 배포 구성: **GitHub Actions → Docker Hub → AWS EC2**

> 이 문서는 저장소에 있는 `.github/workflows/deploy.yml`, `Dockerfile`, `application*.yml`, `scripts/deploy.sh` 기준으로 작성했다.
> EC2 서버의 `~/deploy.sh`는 `scripts/deploy.sh`와 같은 내용이어야 한다. 스크립트를 바꾸면 서버에도 복사할 것.

---

## 1. 전체 흐름

```
개발자 push (main)
   │
   ▼
GitHub Actions (ubuntu-latest)
   1. 소스 checkout
   2. JDK 17 설치
   3. ./gradlew build            ← 테스트 포함, 실패 시 배포 중단
   4. Docker 이미지 빌드 (Dockerfile)
   5. Docker Hub에 push (<DOCKER_USERNAME>/<DOCKER_REPOSITORY>:latest, :<커밋 SHA>)
   6. AWS 인증 (OIDC, IAM Role)
   7. EC2 보안그룹에 Actions 러너 IP 임시 허용 (22번 포트)
   8. EC2에 SSH 접속 → ./deploy.sh <이미지>:<커밋 SHA> 실행
   9. 보안그룹에서 러너 IP 제거 (IP 추가에 성공했다면 실패해도 실행)
   │
   ▼
EC2: 해당 SHA 이미지 pull → 기존 컨테이너 교체 → 8080 포트로 서비스
```

### 배포 트리거 (`deploy.yml`의 `on:`)

| 트리거 | 동작 |
| --- | --- |
| `main` 브랜치에 push | 빌드 + **운영 배포** |
| PR 생성/업데이트 (모든 브랜치 대상) | 빌드/테스트만 (배포 step은 `IS_DEPLOY` 조건으로 건너뜀) |
| Actions 탭에서 수동 실행 (`workflow_dispatch`) | 빌드 + **운영 배포** |

> 이미지는 `:latest`와 `:<커밋 SHA>` 두 태그로 push된다. (5. 롤백 참고)
> 보안그룹 IP 제거 step은 IP 추가에 성공했을 때만, 이후 단계가 실패해도 실행된다.

---

## 2. 사전 준비 (최초 1회)

### 2-1. GitHub Secrets

저장소 → **Settings → Secrets and variables → Actions** 에 등록한다.
현재는 **Organization Secret**(`Danji-project` → Settings → Secrets and variables → Actions)으로 등록되어 있다.
- 워크플로우의 `${{ secrets.XXX }}`는 저장소 Secret과 Organization Secret을 구분 없이 읽는다. 같은 이름이 둘 다 있으면 **저장소 Secret이 우선**한다.
- Organization Secret의 Repository access에 이 저장소가 포함돼 있어야 한다. (Free 플랜은 public 저장소만 사용 가능)
- 확인: `gh api repos/Danji-project/danji-project-BE/actions/organization-secrets --jq '.secrets[].name'`

| Secret | 용도 |
| --- | --- |
| `DOCKER_USERNAME` | Docker Hub 계정명 (이미지 이름의 앞부분으로도 사용) |
| `DOCKER_PASSWORD` | Docker Hub 비밀번호 또는 **Access Token**(권장) |
| `DOCKER_REPOSITORY` | Docker Hub 저장소 이름 |
| `AWS_ROLE` | GitHub OIDC로 assume 할 IAM Role ARN |
| `AWS_REGION` | 리전 (예: `ap-northeast-2`) |
| `AWS_SG_ID` | EC2 보안그룹 ID (`sg-...`) |
| `EC2_HOST` | EC2 퍼블릭 IP 또는 도메인 |
| `EC2_USERNAME` | SSH 사용자 (Ubuntu AMI면 `ubuntu`, Amazon Linux면 `ec2-user`) |
| `EC2_SSH_KEY` | EC2 접속용 private key (PEM 전체 내용) |

### 2-2. AWS IAM (GitHub OIDC)

워크플로우는 액세스 키 대신 OIDC로 IAM Role을 assume 한다. (`permissions: id-token: write`)

1. IAM → **Identity providers** 에 `token.actions.githubusercontent.com` (Audience: `sts.amazonaws.com`) 등록
2. IAM Role 생성 — 신뢰 정책에서 이 저장소만 허용
   ```json
   {
     "Effect": "Allow",
     "Principal": { "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com" },
     "Action": "sts:AssumeRoleWithWebIdentity",
     "Condition": {
       "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
       "StringLike":   { "token.actions.githubusercontent.com:sub": "repo:Danji-project/danji-project-BE:*" }
     }
   }
   ```
3. 권한 정책 — 보안그룹 인바운드 규칙 추가/삭제만 허용 (최소 권한)
   ```json
   {
     "Effect": "Allow",
     "Action": [
       "ec2:AuthorizeSecurityGroupIngress",
       "ec2:RevokeSecurityGroupIngress"
     ],
     "Resource": "arn:aws:ec2:<REGION>:<ACCOUNT_ID>:security-group/<AWS_SG_ID>"
   }
   ```
4. Role ARN을 `AWS_ROLE` Secret에 등록

### 2-3. EC2 서버

1. **보안그룹 인바운드 규칙**
   - `22`(SSH): 평소에는 **본인 IP만** 허용. 배포 시 Actions가 러너 IP를 잠깐 추가했다가 제거한다.
   - `80` / `443`: 리버스 프록시(Nginx 등)를 쓰는 경우 전체 허용
   - `8080`: 프록시 없이 직접 노출하는 경우에만 허용
현재 서버: Ubuntu 26.04, 메모리 1GB(+ 스왑 2GB `/swapfile`), 디스크 6.7GB. MySQL/Redis/MongoDB는 서버에 두지 않고 Railway(Southeast Asia) 사용.

2. **Docker 설치** 후 SSH 사용자가 `sudo` 없이 docker를 쓸 수 있도록 설정
   ```bash
   sudo apt-get install -y docker.io && sudo systemctl enable --now docker
   sudo usermod -aG docker $USER   # 재접속 후 적용
   ```
   메모리가 1GB라면 스왑을 추가한다.
   ```bash
   sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
   echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
   ```
3. **외부 서비스 준비** — 앱이 기동하려면 아래가 모두 접근 가능해야 한다.
   - MySQL (스키마 `danjitalk` — jOOQ `schema-name`이 `danjitalk`로 고정), Redis(비밀번호 설정), MongoDB
   - Railway를 쓰는 경우 `*.railway.internal` 주소는 외부에서 접속할 수 없다. **Public URL(TCP Proxy)** 의 호스트/포트를 사용한다.
   - 앱 서버와 DB는 가까운 리전에 둔다. (리전이 멀면 쿼리마다 수백 ms 지연)
4. **환경변수 파일** — `~/danjitalk.env`
   - 목록은 저장소의 [`.env.example`](../.env.example) 참고
   - 운영에서는 반드시 `SPRING_PROFILES_ACTIVE=dev` (→ `application-dev.yml`, 스케줄러 on)
   - 권한 제한: `chmod 600 ~/danjitalk.env`
   - 값은 `KEY=VALUE` 형식, 따옴표 없이 쓴다. (`docker --env-file`은 따옴표를 값의 일부로 읽는다)
5. **`deploy.sh`** — 저장소의 [`scripts/deploy.sh`](../scripts/deploy.sh)를 SSH 사용자 홈 디렉터리에 복사
   ```bash
   scp -i <키 파일> scripts/deploy.sh ubuntu@<EC2_HOST>:~/deploy.sh
   ssh -i <키 파일> ubuntu@<EC2_HOST> 'chmod 700 ~/deploy.sh'
   ```
   - 워크플로우가 `./deploy.sh <DOCKER_USERNAME>/<DOCKER_REPOSITORY>:<커밋 SHA>` 로 호출한다.
   - JVM 메모리는 `JAVA_TOOL_OPTIONS`(`-Xmx512m`)로 제한하고, 컨테이너 로그는 20MB × 3개로 순환한다.
   - Docker Hub 저장소가 private이면 서버에서 `docker login`을 1회 해둬야 pull이 된다.

### 2-4. 외부 서비스 콘솔 설정

| 서비스 | 설정 |
| --- | --- |
| Google / Naver / Kakao 개발자 콘솔 | Redirect URI: `{REDIRECT_URI}/login/oauth2/code/{google\|naver\|kakao}` |
| Gmail | 2단계 인증 후 **앱 비밀번호** 발급 → `MAIL_PASSWORD` |
| S3 | 버킷 생성, IAM 사용자 키 → `AWS_ACCESS_KEY` / `AWS_SECRET_ACCESS_KEY` |
| FE 도메인 | 새 FE 주소는 `WebConfig.addCorsMappings`의 `allowedOrigins`에 추가 후 재배포 |

### 2-5. HTTPS

인증 쿠키(`access`, `refresh`)가 `SameSite=None; Secure`로 발급되므로 **운영은 반드시 HTTPS**여야 한다. HTTP로 서비스하면 브라우저가 쿠키를 저장하지 않아 로그인이 되지 않는다.
- 일반적인 구성: EC2에 Nginx + Let's Encrypt(certbot) → `localhost:8080`으로 프록시
- 채팅(WebSocket, `/api/ws/chat`)을 위해 프록시에 Upgrade 헤더 전달 설정 필요
  ```nginx
  location / {
      proxy_pass http://localhost:8080;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
  }
  ```

---

## 3. 배포하기

### 일반 배포

1. 작업 브랜치 → `develop` PR로 개발 내용을 모은다. (빌드/테스트만 실행, 배포 안 됨)
2. 배포할 시점에 **`develop` → `main` PR** 생성 → merge
   (`main`, `develop`에는 직접 커밋할 수 없다. [git-convention.md](git-convention.md), [hooks.md](hooks.md) 참고)
3. merge(= `main` push) 시 자동으로 워크플로우 실행 → 운영 배포
4. GitHub **Actions** 탭에서 `Build and Deploy` 진행 상황 확인

### 수동 배포

GitHub **Actions → Build and Deploy → Run workflow** 에서 브랜치를 골라 실행.
⚠️ 선택한 브랜치의 코드가 그대로 운영에 배포된다.

### 로컬에서 이미지만 빌드해 보기

`Dockerfile`은 미리 빌드된 jar를 복사하는 구조라, **Gradle 빌드를 먼저** 해야 한다.
```bash
./gradlew build            # build/libs/*.jar 생성 (테스트 포함)
docker build -t danjitalk:local .
docker run --rm -p 8080:8080 --env-file .env danjitalk:local
```

---

## 4. 배포 후 확인

```bash
ssh <EC2_USERNAME>@<EC2_HOST>

docker ps                              # 컨테이너가 Up 상태인지
docker logs -f --tail 200 danjitalk    # 기동 로그 (Started DanjitalkApplication 확인)
curl -i http://localhost:8080/api/search/popular-keywords   # 인증 없이 호출 가능한 API
```

- 기동 시 `JooqCodeRunner`가 DB 스키마를 읽어 jOOQ 코드를 생성하므로 로그에 `JooqCodeGenerate Started/Finished`가 찍힌다. (실패해도 앱은 계속 뜬다)
- 브라우저에서 FE로 로그인 → 쿠키 발급, 소셜 로그인, 채팅 연결까지 한 번씩 확인

---

## 5. 롤백

이미지는 `:latest`와 `:<커밋 SHA>`로 함께 push되므로 Docker Hub에 버전별 이미지가 남는다.

- 빠른 롤백: 문제 커밋을 `git revert` → `develop` PR → `develop` → `main` merge → 자동 재배포
- 특정 버전으로 즉시 되돌리기: 서버에서 해당 SHA 이미지로 컨테이너를 다시 실행
  ```bash
  ./deploy.sh <DOCKER_USERNAME>/<DOCKER_REPOSITORY>:<커밋 SHA>
  ```
- `deploy.sh`는 3일(72시간) 넘게 쓰지 않은 이미지를 정리하므로, 오래된 버전은 Docker Hub에서 다시 pull 된다.

---

## 6. 운영 시 주의 사항

- **인스턴스(컨테이너)는 1개만 실행한다.**
  - 채팅이 메모리 기반 `SimpleBroker`라 서버가 여러 대면 다른 서버에 붙은 사용자에게 메시지가 전달되지 않는다.
  - 좋아요/조회수/북마크 동기화 스케줄러가 서버마다 실행되어 DB에 중복 반영될 수 있다.
- **스케줄러**: `application-dev.yml`에서 `scheduler.enabled: true`. 로컬(`application.yml` 기본값)은 `false`.
- **DB 스키마**: `ddl-auto: update`로 엔티티 변경이 운영 DB에 자동 반영된다. 컬럼 삭제/이름 변경은 자동 처리되지 않으므로 수동 마이그레이션이 필요하다. 배포 전 DB 백업 권장.
- **로그 레벨**: dev 프로필에서 `org.springframework.security: DEBUG`, `@EnableWebSecurity(debug = true)`가 켜져 있어 로그가 많다. 디스크 사용량에 주의.
- **보안그룹 IP 정리**: 배포가 중간에 강제 취소되면 러너 IP가 보안그룹에 남을 수 있다. 가끔 인바운드 규칙을 확인해 정리한다.

---

## 7. 문제 해결

| 증상 | 확인할 것 |
| --- | --- |
| Actions의 `Build with Gradle` 실패 | 테스트 실패 여부. 로컬에서 `./gradlew build`로 재현 |
| `Login to Docker Hub` 실패 | `DOCKER_USERNAME` / `DOCKER_PASSWORD`(토큰 만료) 확인, fork PR이면 Secrets 접근 불가 |
| `Configure AWS Credentials` 실패 | IAM Role 신뢰 정책의 `sub`(저장소 이름) / OIDC Provider 등록 확인 |
| `Deploy to Server`에서 SSH timeout | 보안그룹 22번 추가 단계 성공 여부, `EC2_HOST`가 현재 IP인지 (재시작 시 퍼블릭 IP가 바뀜 → Elastic IP 권장) |
| 컨테이너가 바로 종료됨 | `docker logs danjitalk` — 대부분 환경변수 누락 또는 DB/Redis/Mongo 연결 실패 |
| 로그인은 성공하는데 인증이 유지되지 않음 | HTTPS 여부(쿠키 `Secure`), FE 주소가 CORS `allowedOrigins`에 있는지 |
| 소셜 로그인 후 redirect 오류 | `REDIRECT_URI` 값과 각 개발자 콘솔에 등록한 Redirect URI 일치 여부 |
| 채팅 연결 실패 | 프록시의 WebSocket Upgrade 헤더 설정, `/api/ws/token` 발급 여부 |
| 디스크 부족 | `docker system df`, 오래된 이미지/로그 정리 |

---

## 8. 비용

| 항목 | 비용 |
| --- | --- |
| GitHub Actions | 무료 (public 저장소) |
| Docker Hub | 무료 플랜으로 충분 (private 저장소면 개수 제한 확인) |
| EC2 | 주요 비용. 서울 리전 온디맨드 대략 t3.micro ≈ $9 / t3.small ≈ $19 / t3.medium ≈ $38 (월) |
| 퍼블릭 IPv4 | 약 $3.6 / 월 (IP당 시간 과금) |
| EBS / S3 / 데이터 전송 | 소량 (프리티어 범위 내면 무료) |

- JVM + MySQL + Redis + MongoDB를 한 서버에 올리면 1GB 메모리(micro)로는 부족하기 쉽다.
- 금액은 대략치이므로 AWS 콘솔 **Billing / Cost Explorer**에서 실제 청구액을 확인하고, **AWS Budgets**로 월 예산 알림을 설정해 둔다.
