package com.danjitalk.danjitalk.application.facility;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.facility.dto.request.FacilityRequest;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityDetailResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilitySummaryResponse;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import com.danjitalk.danjitalk.support.TestAuth;
import java.time.LocalTime;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@Transactional
class FacilityServiceTest {

    @Autowired private FacilityService facilityService;
    @Autowired private ApartmentRepository apartmentRepository;
    @Autowired private MemberRepository memberRepository;
    @Autowired private SystemUserRepository systemUserRepository;

    private Apartment apartment;
    private SystemUser user;
    private SystemUser admin;

    @BeforeEach
    void setUp() {
        apartment = apartmentRepository.save(Apartment.builder().name("테스트 아파트").build());
        user = TestAuth.createUser(memberRepository, systemUserRepository, "user@test.com", Role.USER);
        admin = TestAuth.createUser(memberRepository, systemUserRepository, "admin@test.com", Role.ADMIN);
    }

    @AfterEach
    void tearDown() {
        TestAuth.clear();
    }

    @Test
    void 관리자가_시설을_등록하면_목록과_상세에서_조회된다() {
        TestAuth.login(admin);
        Long gymId = facilityService.createFacility(request("헬스장", true, 60, 120, null), null);
        facilityService.createFacility(request("독서실", true, 60, null, 30), null);

        TestAuth.logout();
        List<FacilitySummaryResponse> list = facilityService.getFacilities(apartment.getId());
        FacilityDetailResponse detail = facilityService.getFacility(gymId);

        assertThat(list).extracting(FacilitySummaryResponse::name).containsExactly("헬스장", "독서실");
        assertThat(detail.apartmentId()).isEqualTo(apartment.getId());
        assertThat(detail.openTime()).isEqualTo(LocalTime.of(6, 0));
        assertThat(detail.reservationUnitMinutes()).isEqualTo(60);
        assertThat(detail.maxReservationMinutes()).isEqualTo(120);
        assertThat(detail.images()).isEmpty();
    }

    @Test
    void 최대_예약_시간을_생략하면_예약_단위와_같다() {
        TestAuth.login(admin);
        Long id = facilityService.createFacility(request("독서실", true, 60, null, 30), null);

        FacilityDetailResponse detail = facilityService.getFacility(id);

        assertThat(detail.maxReservationMinutes()).isEqualTo(60);
        assertThat(detail.seatCount()).isEqualTo(30);
    }

    @Test
    void 예약_불가_시설은_예약_설정을_저장하지_않는다() {
        TestAuth.login(admin);
        Long id = facilityService.createFacility(request("놀이터", false, 60, 120, 10), null);

        FacilityDetailResponse detail = facilityService.getFacility(id);

        assertThat(detail.reservable()).isFalse();
        assertThat(detail.reservationUnitMinutes()).isNull();
        assertThat(detail.seatCount()).isNull();
    }

    @Test
    void 일반_사용자는_시설을_등록할_수_없다() {
        TestAuth.login(user);

        assertThatThrownBy(() -> facilityService.createFacility(request("헬스장", true, 60, null, null), null))
            .isInstanceOf(ForbiddenException.class);
    }

    @Test
    void 잘못된_예약_설정은_거부한다() {
        TestAuth.login(admin);

        // 예약 단위 누락
        assertThatThrownBy(() -> facilityService.createFacility(request("헬스장", true, null, null, null), null))
            .isInstanceOf(BadRequestException.class);
        // 최대 시간이 단위의 배수가 아님
        assertThatThrownBy(() -> facilityService.createFacility(request("헬스장", true, 60, 90, null), null))
            .isInstanceOf(BadRequestException.class);
    }

    @Test
    void 관리자는_시설을_수정하고_삭제할_수_있다() {
        TestAuth.login(admin);
        Long id = facilityService.createFacility(request("헬스장", true, 60, null, null), null);

        facilityService.updateFacility(id, request("피트니스센터", true, 30, 90, null), null);
        assertThat(facilityService.getFacility(id).name()).isEqualTo("피트니스센터");
        assertThat(facilityService.getFacility(id).reservationUnitMinutes()).isEqualTo(30);

        facilityService.deleteFacility(id);
        assertThatThrownBy(() -> facilityService.getFacility(id)).isInstanceOf(DataNotFoundException.class);
    }

    @Test
    void 없는_단지의_시설_목록은_404() {
        assertThatThrownBy(() -> facilityService.getFacilities(-1L)).isInstanceOf(DataNotFoundException.class);
    }

    private FacilityRequest request(String name, boolean reservable, Integer unit, Integer max, Integer seats) {
        return new FacilityRequest(apartment.getId(), name, "운동", "설명", "커뮤니티센터 B1", "02-000-0000",
            LocalTime.of(6, 0), LocalTime.of(22, 0), null, reservable, unit, max, seats);
    }
}
