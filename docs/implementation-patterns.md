# 주요 구현 패턴 - 단지네 프로젝트 (BE)

## Redis 쓰기 버퍼 + 스케줄러 동기화
좋아요/조회수/북마크는 요청 시 Redis에만 기록하고, `infrastructure/scheduler`의 잡이 jOOQ 벌크 쿼리로 DB에 반영한다.
- `ReactionScheduleJob`, `FeedViewCountScheduleJob`, `BookmarkScheduleJob`: 30초 주기
- `ReactionSyncJob`: 3시간마다(0·3·6·…·21시 45분, cron) REACTION 테이블 기준으로 FEED.reaction_count 재계산
- Redis 키 예: `reaction:count:{feedId}`, `reaction:user:{feedId}`, `reaction:removeUser:{feedId}`, `feed:viewCount:{feedId}`
- 스케줄러는 `scheduler.enabled` 프로퍼티로 on/off (`application.yml` 기본값 `false`)

## jOOQ
- `JooqCodeRunner`(CommandLineRunner)가 앱 기동 시 DB 스키마를 읽어 `infrastructure/jooq/table` 아래 테이블 클래스를 생성한다 (`spring.jooq.sql`, `spring.jooq.schema-name` 설정 사용).
- 생성된 코드는 직접 수정하지 않는다.

## 이벤트
- `ApplicationEventPublisher` + `@TransactionalEventListener`
  - `GroupChatCreateEvent`: 단지 등록 시 그룹 채팅방 생성 (`EventHandler`, REQUIRES_NEW)
  - `RecentComplexViewedEvent`: 단지 조회 시 최근 본 단지 Redis 기록 (`SearchEventHandler`)

## 채팅 (STOMP)
- 엔드포인트: `/api/ws/chat`, 발행 prefix `/pub`, 구독 `/topic`, `/queue` (SimpleBroker)
- 연결 전 `POST /api/ws/token`으로 임시 UUID 토큰 발급(Redis `ws:temp:claim:`) → `CustomHandshakeInterceptor`에서 검증
- 메시지 전송: `/pub/chat/{roomId}` → `/topic/chat/{roomId}` 브로드캐스트, 메시지는 MongoDB에 저장
- 채팅방/참여자/채팅 요청은 MySQL(JPA)

## 파일 업로드
- `S3Service` 사용 (내부에서 `FileSignatureValidator`로 파일 시그니처 검증). 피드 생성/수정은 `multipart/form-data`(`@RequestPart("requestDto")`, `multipartFileList`).

## 시설 예약
- 같은 시설 예약 요청은 `FacilityRepository.findByIdForUpdate`(비관적 잠금, `SELECT ... FOR UPDATE`)로 시설 행을 잠근 뒤 겹침을 검사해 중복 예약을 막는다.
- 예약 단위/운영 시간/최대 시간/좌석 검사는 `FacilityReservationService`에 모여 있다. 예약 가능 기간은 오늘부터 `MAX_DAYS_AHEAD`(30일).
- 현재 시각은 `Clock` Bean(`ClockConfig`, Asia/Seoul)으로 얻는다. `LocalDateTime.now()`를 직접 쓰지 말고 `LocalDateTime.now(clock)`을 쓴다. 테스트는 `FixedClockConfig`로 시각을 고정한다.
