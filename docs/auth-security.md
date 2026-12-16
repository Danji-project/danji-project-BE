# 인증 / 보안 - 단지네 프로젝트 (BE)

- Stateless JWT. Access/Refresh 토큰은 **쿠키**(`access`, `refresh`)로 전달 (`JwtUtil.generate…Cookie`).
- 필터: `JwtAuthenticationFilter`(`POST /api/login` 처리) → `JwtAuthorizationFilter`(쿠키 토큰 검증, 만료 시 refresh로 재발급).
- 로그아웃: `POST /api/logout` → 쿠키 삭제 + `CustomLogoutSuccessHandler`(FE 환경별 리다이렉트).
- 소셜 로그인 흐름: `/oauth2/authorization/{provider}` → `PrincipalOauth2UserService` → `OAuth2LoginSuccessHandler`가 Redis(`jwt:temp:claim:{code}`)에 임시 코드 저장 후 FE로 리다이렉트 → FE가 `GET /api/oauth/exchange?code=`로 토큰 쿠키 교환.
  - `CustomAuthorizationRequestResolver`로 요청 origin을 저장해 FE 환경별로 리다이렉트 분기.
- 접근 규칙 (`SecurityConfig`):
  - `/api/community/**`의 POST/PUT/DELETE, `DELETE /api/member` → 인증 필요
  - `POST /api/facilities/*/reservations`, `/api/facility-reservations/**`, `/api/visitor-cars/**` → 인증 필요
  - `/api/admin/**` → 관리자(`ADMIN` 권한)만. 서비스에서도 `SecurityContextHolderUtil.checkAdmin()`으로 한 번 더 확인
- 관리자 지정
  - 첫 관리자: 환경변수 `ADMIN_LOGIN_IDS`(로그인 ID, 쉼표 구분)에 적힌 계정을 서버 시작 시 `AdminBootstrapRunner`가 관리자로 올린다. (올리기만 하고 내리지 않음, 가입 후 재시작해야 적용)
  - 이후: 관리자가 `PATCH /api/admin/members/{memberId}/role`로 지정/해제. 마지막 관리자는 해제 불가
  - 권한은 요청마다 DB의 `SystemUser`에서 읽으므로 변경 즉시 적용된다 (재로그인 불필요)
  - 그 외 `/api/**` → permitAll (서비스에서 필요 시 `SecurityContextHolderUtil`로 검사), 그 외 경로 denyAll
  - 회원가입, 메일 인증, 아이디 찾기 등은 `webSecurityCustomizer`로 필터 체인 자체를 제외
  - Swagger(`/swagger-ui.html`, `/swagger-ui/**`, `/v3/api-docs/**`)도 `webSecurityCustomizer`에서 제외. 노출 여부는 `SWAGGER_ENABLED` 환경변수로 제어 (`SwaggerConfig`, `application.yml`의 `springdoc`)
  - **새 API를 추가할 때 인증 필요 여부를 `SecurityConfig`에 반영할 것**
- CORS 허용 origin은 `WebConfig.addCorsMappings`에서 관리 (FE 로컬 5173/5174, Vercel 배포 주소들).
