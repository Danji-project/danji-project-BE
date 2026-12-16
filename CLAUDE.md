# CLAUDE.md - 단지네 프로젝트 (BE)

## 1. 프로젝트 개요

단지톡(DanjiTalk) 백엔드. 아파트 단지 단위로 주민이 소통하는 웹 서비스의 API 서버.

주요 기능
- 회원: 이메일 회원가입/로그인(JWT), 소셜 로그인(Google / Naver / Kakao OAuth2), 아이디 찾기, 비밀번호 재설정, 마이페이지, 회원 탈퇴
- 메일 인증: 인증코드 발송/검증 (Gmail SMTP + Redis, 유효시간 30분)
- 아파트 단지: 단지 등록/상세 조회 (Redis 캐싱), 회원-단지 연결(MemberApartment)
- 시설: 단지별 시설 목록/상세, 관리자 시설 등록/수정/삭제, 시설 예약(일자별 현황, 좌석/시간 선택, 취소)
- 방문차량: 입주민의 방문 차량 사전 등록/목록/상세/삭제
- 커뮤니티: 피드(게시글, S3 이미지 첨부, 커서 기반 페이징) / 댓글 / 좋아요(Reaction) / 조회수
- 북마크: 피드, 아파트 단지
- 검색: 단지 검색, 인기 검색어, 최근 검색어, 최근 본 단지
- 채팅: 1:1 채팅 요청(승인/거절/취소), 단지별 그룹 채팅, STOMP WebSocket 실시간 메시지

## 2. 기술 스택

- Language: Java 17
- Framework: Spring Boot 3.4.1 (Web, Security, OAuth2 Client, WebSocket/STOMP, Validation, Mail, Thymeleaf)
- Build: Gradle (`./gradlew build`), 패키지 `com.danjitalk.danjitalk`
- Database
  - MySQL: 운영 / 로컬 기본 (개발 시 MariaDB 사용 가능, `application-local.yml` 참고)
  - MongoDB: 채팅 메시지 저장 (`ChatMessage` 도큐먼트)
  - Redis: 캐시, 메일 인증코드, OAuth 임시 코드, 좋아요/조회수/북마크 쓰기 버퍼, 검색어 집계
  - H2: 테스트 (`src/test/resources/application.yml`)
- 데이터 접근: Spring Data JPA + Querydsl 5 (조회), jOOQ 3.18 (스케줄러 벌크 쿼리)
- 인증: jjwt 0.12.3
- 파일: AWS S3 (SDK v2)
- 배포: Docker (`eclipse-temurin:17` JRE) + GitHub Actions → Docker Hub → EC2 (`.github/workflows/deploy.yml`, `main` push 시 배포. 작업 브랜치는 `develop`으로 PR)
- 참고: `spring-kafka` 의존성은 있으나 현재 사용하는 코드 없음

## 3. 패키지 구조

`src/main/java/com/danjitalk/danjitalk/` 아래 계층형 구조. 새 기능도 같은 위치 규칙을 따른다.

```
api/              컨트롤러 (@RestController, STOMP @Controller)  — 도메인별 하위 패키지
application/      서비스 (비즈니스 로직), OAuth/로그아웃 핸들러, STOMP 인터셉터
domain/<도메인>/   entity, dto(request/response), enums, (필요 시) 도메인 service
infrastructure/
  repository/     JPA Repository + Querydsl CustomRepository(+ impl/…Impl)
  mongo/          MongoRepository
  s3/             S3Service, S3ConfigProperties
  scheduler/      Redis → DB 동기화 스케줄 잡 (jOOQ)
  jooq/           jOOQ 코드 생성기 및 생성된 테이블 클래스 (table/)
event/            이벤트 DTO, @TransactionalEventListener / STOMP 이벤트 핸들러
common/           exception, response(ApiResponse), security(JWT 필터 등), util
config/           Security, WebSocket, Redis, Querydsl, AWS, CORS(WebConfig), Scheduler
```

도메인: `apartment`, `bookmark`, `chat`, `community/{feed,comment,reaction}`, `facility`, `mail`, `oauth`, `search`, `s3`, `user/{member,report}`, `visitor`

관리자 전용 API 컨트롤러는 `api/admin/` 아래에 두고 경로는 `/api/admin/**`로 시작한다.

## 4. 코딩 컨벤션

코드 작성 전 [docs/coding-convention.md](docs/coding-convention.md)를 읽고 따른다. 
(응답 형식, 예외 처리, 엔티티/DTO, 인증 사용자 조회, 주석 규칙)

## 5. 인증 / 보안

인증/인가 관련 코드를 수정하거나 새 API를 추가할 때 
[docs/auth-security.md](docs/auth-security.md)를 읽고 따른다. 
(JWT 쿠키, 필터 체인, 소셜 로그인 흐름, URL별 접근 규칙, CORS)

## 6. 주요 구현 패턴

좋아요/조회수/북마크, jOOQ, 이벤트, 채팅(STOMP), 파일 업로드, 시설 예약 관련 코드를 수정할 때 
[docs/implementation-patterns.md](docs/implementation-patterns.md)를 읽고 따른다. 
(Redis 쓰기 버퍼 + 스케줄러 동기화, jOOQ 코드 생성, 트랜잭션 이벤트, STOMP 채팅 흐름, S3 업로드)

## 7. 설정 / 실행

- 프로필: `SPRING_PROFILES_ACTIVE` (기본 `local`). 파일: `application.yml`, `application-local.yml`, `application-dev.yml`
- 필요한 외부 서비스: MySQL(또는 MariaDB), Redis(6379), MongoDB(27017)
- 환경변수 목록과 설명은 `.env.example` 참고 (dev 프로필 DB: `DANJITALK_DATABASE_HOST/PORT/NAME/USERNAME/PASSWORD`). 주요 환경변수: `GOOGLE_CLIENT_ID/SECRET`, `NAVER_CLIENT_ID/SECRET`, `KAKAO_CLIENT_ID/SECRET`(SECRET 은 카카오 Client Secret 사용 시), `REDIRECT_URI`, `MAIL_USERNAME/PASSWORD`, `REDIS_HOST/PORT/PASSWORD`, `MONGODB_HOST` 또는 `MONGODB_URI`, `AWS_REGION/ACCESS_KEY/SECRET_ACCESS_KEY/BUCKET_NAME`, `ACCESS_SECRET`, `REFRESH_SECRET`, `ADMIN_LOGIN_IDS`(첫 관리자 계정), `SWAGGER_ENABLED`
- 비밀값은 코드/yml에 커밋하지 않고 환경변수로 주입한다.

```bash
./gradlew bootRun   # 실행 (8080)
./gradlew build     # 빌드 + 테스트
./gradlew test      # 테스트 (JUnit 5, H2)
```

## 8. Git 컨벤션

브랜치를 만들거나 커밋/PR을 작성할 때 
[docs/git-convention.md](docs/git-convention.md)를 읽고 따른다. 
(브랜치 네이밍, 커밋 메시지 형식)

## 9. Hooks

클론 후 `git config core.hooksPath .githooks`를 1회 실행한다. (`main`/`develop` 직접 커밋 차단)
훅을 추가/수정하거나 커밋이 훅에 막혔을 때 
[docs/hooks.md](docs/hooks.md)를 읽고 따른다. 
(Git hook 목록, 설정 방법, 우회/주의 사항)
