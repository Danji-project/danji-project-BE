# 코딩 컨벤션 - 단지네 프로젝트 (BE)

## 응답 형식
- 모든 REST 응답은 `ResponseEntity<ApiResponse<T>>` 로 감싼다.
  - `ApiResponse.success(code, message, data)` / `ApiResponse.fail(code, message)`
  - `ApiResponse`는 record이며 null 필드는 직렬화에서 제외됨
  - 예: `ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.success(201, null, dto))`

## 예외 처리
- `common/exception`의 `BaseException`(RuntimeException, HTTP 상태 코드 보유)을 상속한 예외를 던진다.
  - `BadRequestException`(400), `UnAuthorizedException`/`AuthenticationException`(401), `ForbiddenException`(403), `DataNotFoundException`(404), `ConflictException`(409)
- `GlobalExceptionHandler`(@RestControllerAdvice)가 `ApiResponse.fail` 형태로 변환한다. `@Valid` 실패, `IllegalArgumentException`도 400으로 처리.

## 엔티티 / DTO
- JPA 엔티티는 `BaseEntity`(createdAt, updatedAt, JPA Auditing)를 상속.
- Lombok: `@Getter`, `@NoArgsConstructor(access = AccessLevel.PROTECTED)`, `@Builder`(생성자), `@RequiredArgsConstructor`로 의존성 주입.
- DTO는 `domain/<도메인>/dto/request|response`에 두며 Java record를 주로 사용. 이름은 `…Request`/`…Response` 또는 `…RequestDto`/`…ResponseDto` (도메인마다 다름, 해당 도메인의 기존 방식을 따른다).
- 복잡한 조회는 `XxxCustomRepository` 인터페이스 + `impl/XxxCustomRepositoryImpl`(Querydsl)로 구현.

## 인증 사용자 조회
- 서비스에서 `SecurityContextHolderUtil` 사용.
  - 로그인 필수: `getMemberId()`, `getSystemUserId()`, `getSystemUser()` (미인증 시 401)
  - 비로그인 허용: `getMemberIdOptional()` 등 Optional 버전
  - 관리자 전용: `checkAdmin()` (비로그인 401, 일반 사용자 403), 여부만 확인: `isAdmin()`

## 주석 / 언어
- 주석과 예외 메시지는 한국어. 컨트롤러 메서드에는 Javadoc(`/** ... */`)으로 API 설명을 단다.
