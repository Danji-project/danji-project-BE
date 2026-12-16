package com.danjitalk.danjitalk.application.facility;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.ConflictException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.facility.dto.request.CreateReservationRequest;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityAvailabilityResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityAvailabilityResponse.Slot;
import com.danjitalk.danjitalk.domain.facility.dto.response.ReservationResponse;
import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import com.danjitalk.danjitalk.domain.user.member.entity.MemberApartment;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.facility.FacilityRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import com.danjitalk.danjitalk.support.FixedClockConfig;
import com.danjitalk.danjitalk.support.TestAuth;
import java.time.LocalDate;
import java.time.LocalTime;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@Import(FixedClockConfig.class)
@Transactional
class FacilityReservationServiceTest {

    private static final LocalDate TODAY = FixedClockConfig.NOW.toLocalDate();
    private static final LocalDate TOMORROW = TODAY.plusDays(1);

    @Autowired private FacilityReservationService reservationService;
    @Autowired private FacilityService facilityService;
    @Autowired private FacilityRepository facilityRepository;
    @Autowired private ApartmentRepository apartmentRepository;
    @Autowired private MemberRepository memberRepository;
    @Autowired private SystemUserRepository systemUserRepository;
    @Autowired private MemberApartmentRepository memberApartmentRepository;

    private Apartment apartment;
    private Facility readingRoom;   // 좌석 3개, 09~12시, 60분 단위, 최대 120분
    private Facility golf;          // 좌석 없음, 09~12시, 30분 단위, 최대 60분
    private SystemUser resident;
    private SystemUser resident2;
    private SystemUser outsider;
    private SystemUser admin;

    @BeforeEach
    void setUp() {
        apartment = apartmentRepository.save(Apartment.builder().name("테스트 아파트").build());
        readingRoom = facilityRepository.save(facility("독서실", 60, 120, 3));
        golf = facilityRepository.save(facility("골프연습장", 30, 60, null));

        resident = TestAuth.createUser(memberRepository, systemUserRepository, "r1@test.com", Role.USER);
        resident2 = TestAuth.createUser(memberRepository, systemUserRepository, "r2@test.com", Role.USER);
        outsider = TestAuth.createUser(memberRepository, systemUserRepository, "out@test.com", Role.USER);
        admin = TestAuth.createUser(memberRepository, systemUserRepository, "admin@test.com", Role.ADMIN);
        liveIn(resident);
        liveIn(resident2);
    }

    @AfterEach
    void tearDown() {
        TestAuth.clear();
    }

    @Test
    void 예약하면_현황에_예약된_좌석이_표시된다() {
        TestAuth.login(resident);
        ReservationResponse response = reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 2));

        assertThat(response.status()).isEqualTo(ReservationStatus.RESERVED);
        assertThat(response.facilityName()).isEqualTo("독서실");

        TestAuth.logout();
        FacilityAvailabilityResponse availability = reservationService.getAvailability(readingRoom.getId(), TOMORROW);

        assertThat(availability.slots()).extracting(Slot::startTime)
            .containsExactly(LocalTime.of(9, 0), LocalTime.of(10, 0), LocalTime.of(11, 0));
        Slot ten = availability.slots().get(1);
        assertThat(ten.reservedSeatNumbers()).containsExactly(2);
        assertThat(ten.remainingSeatCount()).isEqualTo(2);
        assertThat(ten.available()).isTrue();
    }

    @Test
    void 오늘_지난_시간대는_예약_불가로_표시된다() {
        FacilityAvailabilityResponse availability = reservationService.getAvailability(golf.getId(), TODAY);

        // 현재 10:00 → 10:00 이전 시작 시간대는 불가
        assertThat(availability.slots()).filteredOn(s -> s.startTime().isBefore(LocalTime.of(10, 30)))
            .allMatch(s -> !s.available());
        assertThat(availability.slots()).filteredOn(s -> s.startTime().equals(LocalTime.of(10, 30)))
            .allMatch(Slot::available);
    }

    @Test
    void 단지_입주민이_아니면_예약할_수_없다() {
        TestAuth.login(outsider);

        assertThatThrownBy(() -> reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 1)))
            .isInstanceOf(ForbiddenException.class);
    }

    @Test
    void 같은_좌석_같은_시간은_중복_예약할_수_없다() {
        TestAuth.login(resident);
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 9, 11, 1));

        TestAuth.login(resident2);
        assertThatThrownBy(() -> reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 1)))
            .isInstanceOf(ConflictException.class);
        // 다른 좌석은 가능
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 2));
    }

    @Test
    void 한_사람이_같은_시간에_좌석_두개를_예약할_수_없다() {
        TestAuth.login(resident);
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 1));

        assertThatThrownBy(() -> reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 2)))
            .isInstanceOf(ConflictException.class);
    }

    @Test
    void 좌석_없는_시설은_시간대별_한_팀만_예약된다() {
        TestAuth.login(resident);
        reservationService.reserve(golf.getId(), new CreateReservationRequest(TOMORROW, LocalTime.of(9, 0), LocalTime.of(10, 0), null));

        TestAuth.login(resident2);
        assertThatThrownBy(() -> reservationService.reserve(golf.getId(),
            new CreateReservationRequest(TOMORROW, LocalTime.of(9, 30), LocalTime.of(10, 0), null)))
            .isInstanceOf(ConflictException.class);
        reservationService.reserve(golf.getId(), new CreateReservationRequest(TOMORROW, LocalTime.of(10, 0), LocalTime.of(10, 30), null));
    }

    @Test
    void 잘못된_시간과_좌석은_거부한다() {
        TestAuth.login(resident);
        Long id = readingRoom.getId();

        // 예약 단위(60분)에 맞지 않음
        assertBadRequest(id, new CreateReservationRequest(TOMORROW, LocalTime.of(9, 30), LocalTime.of(10, 30), 1));
        // 최대 120분 초과
        assertBadRequest(id, request(TOMORROW, 9, 12, 1));
        // 운영 시간 밖
        assertBadRequest(id, request(TOMORROW, 8, 9, 1));
        // 이미 지난 시간
        assertBadRequest(id, request(TODAY, 9, 10, 1));
        // 30일 초과
        assertBadRequest(id, request(TODAY.plusDays(31), 9, 10, 1));
        // 좌석 미선택 / 없는 좌석
        assertBadRequest(id, request(TOMORROW, 9, 10, null));
        assertBadRequest(id, request(TOMORROW, 9, 10, 4));
    }

    @Test
    void 예약을_취소하면_다시_예약할_수_있다() {
        TestAuth.login(resident);
        ReservationResponse mine = reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 1));

        TestAuth.login(resident2);
        assertThatThrownBy(() -> reservationService.cancel(mine.reservationId())).isInstanceOf(ForbiddenException.class);

        TestAuth.login(resident);
        reservationService.cancel(mine.reservationId());
        assertThat(reservationService.getReservation(mine.reservationId()).status()).isEqualTo(ReservationStatus.CANCELED);
        assertThatThrownBy(() -> reservationService.cancel(mine.reservationId())).isInstanceOf(BadRequestException.class);

        TestAuth.login(resident2);
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 10, 11, 1));
    }

    @Test
    void 내_예약_목록은_본인_예약만_최신순으로_보인다() {
        TestAuth.login(resident);
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 9, 10, 1));
        reservationService.reserve(readingRoom.getId(), request(TOMORROW.plusDays(1), 9, 10, 1));
        TestAuth.login(resident2);
        reservationService.reserve(readingRoom.getId(), request(TOMORROW, 9, 10, 2));

        TestAuth.login(resident);
        assertThat(reservationService.getMyReservations()).extracting(ReservationResponse::date)
            .containsExactly(TOMORROW.plusDays(1), TOMORROW);
    }

    @Test
    void 예정된_예약이_있는_시설은_삭제할_수_없다() {
        TestAuth.login(resident);
        ReservationResponse mine = reservationService.reserve(readingRoom.getId(), request(TOMORROW, 9, 10, 1));

        TestAuth.login(admin);
        assertThatThrownBy(() -> facilityService.deleteFacility(readingRoom.getId())).isInstanceOf(ConflictException.class);

        reservationService.cancel(mine.reservationId());   // 관리자도 취소 가능
        facilityService.deleteFacility(readingRoom.getId());
        assertThat(facilityRepository.findById(readingRoom.getId())).isEmpty();
    }

    private void assertBadRequest(Long facilityId, CreateReservationRequest request) {
        assertThatThrownBy(() -> reservationService.reserve(facilityId, request)).isInstanceOf(BadRequestException.class);
    }

    private CreateReservationRequest request(LocalDate date, int startHour, int endHour, Integer seat) {
        return new CreateReservationRequest(date, LocalTime.of(startHour, 0), LocalTime.of(endHour, 0), seat);
    }

    private Facility facility(String name, int unit, int max, Integer seats) {
        return Facility.builder()
            .apartment(apartment)
            .name(name)
            .openTime(LocalTime.of(9, 0))
            .closeTime(LocalTime.of(12, 0))
            .reservable(true)
            .reservationUnitMinutes(unit)
            .maxReservationMinutes(max)
            .seatCount(seats)
            .build();
    }

    private void liveIn(SystemUser user) {
        memberApartmentRepository.save(MemberApartment.builder()
            .member(user.getMember())
            .apartment(apartment)
            .building("101")
            .unit("1001")
            .build());
    }
}
