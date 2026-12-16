package com.danjitalk.danjitalk.application.visitor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.user.member.entity.MemberApartment;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.domain.visitor.dto.request.CreateVisitorCarRequest;
import com.danjitalk.danjitalk.domain.visitor.dto.response.VisitorCarResponse;
import com.danjitalk.danjitalk.domain.visitor.enums.VisitStatus;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import com.danjitalk.danjitalk.support.FixedClockConfig;
import com.danjitalk.danjitalk.support.TestAuth;
import java.time.LocalDateTime;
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
class VisitorCarServiceTest {

    private static final LocalDateTime NOW = FixedClockConfig.NOW;

    @Autowired private VisitorCarService visitorCarService;
    @Autowired private ApartmentRepository apartmentRepository;
    @Autowired private MemberRepository memberRepository;
    @Autowired private SystemUserRepository systemUserRepository;
    @Autowired private MemberApartmentRepository memberApartmentRepository;

    private Apartment apartment;
    private SystemUser resident;
    private SystemUser other;
    private SystemUser admin;

    @BeforeEach
    void setUp() {
        apartment = apartmentRepository.save(Apartment.builder().name("테스트 아파트").build());
        resident = TestAuth.createUser(memberRepository, systemUserRepository, "r1@test.com", Role.USER);
        other = TestAuth.createUser(memberRepository, systemUserRepository, "r2@test.com", Role.USER);
        admin = TestAuth.createUser(memberRepository, systemUserRepository, "admin@test.com", Role.ADMIN);
        liveIn(resident);
        liveIn(other);
    }

    @AfterEach
    void tearDown() {
        TestAuth.clear();
    }

    @Test
    void 방문_차량을_등록하면_공백이_제거되고_상태가_계산된다() {
        TestAuth.login(resident);

        VisitorCarResponse response = visitorCarService.register(request("12 가 3456", NOW.plusHours(1), NOW.plusHours(3)));

        assertThat(response.carNumber()).isEqualTo("12가3456");
        assertThat(response.apartmentName()).isEqualTo("테스트 아파트");
        assertThat(response.status()).isEqualTo(VisitStatus.SCHEDULED);
    }

    @Test
    void 방문_중인_차량은_VISITING_으로_표시된다() {
        TestAuth.login(resident);

        VisitorCarResponse response = visitorCarService.register(request("123가4567", NOW.minusHours(1), NOW.plusHours(1)));

        assertThat(response.status()).isEqualTo(VisitStatus.VISITING);
    }

    @Test
    void 단지_입주민이_아니면_등록할_수_없다() {
        SystemUser outsider = TestAuth.createUser(memberRepository, systemUserRepository, "out@test.com", Role.USER);
        TestAuth.login(outsider);

        assertThatThrownBy(() -> visitorCarService.register(request("12가3456", NOW.plusHours(1), NOW.plusHours(2))))
            .isInstanceOf(ForbiddenException.class);
    }

    @Test
    void 잘못된_차량번호와_방문시간은_거부한다() {
        TestAuth.login(resident);

        assertBadRequest(request("ABC123", NOW.plusHours(1), NOW.plusHours(2)));
        assertBadRequest(request("12가345", NOW.plusHours(1), NOW.plusHours(2)));
        // 종료가 시작보다 빠름
        assertBadRequest(request("12가3456", NOW.plusHours(2), NOW.plusHours(1)));
        // 이미 끝난 방문
        assertBadRequest(request("12가3456", NOW.minusHours(3), NOW.minusHours(1)));
        // 7일 초과
        assertBadRequest(request("12가3456", NOW.plusHours(1), NOW.plusDays(8)));
    }

    @Test
    void 지역명이_있는_번호판도_등록된다() {
        TestAuth.login(resident);

        assertThat(visitorCarService.register(request("서울12가3456", NOW.plusHours(1), NOW.plusHours(2))).carNumber())
            .isEqualTo("서울12가3456");
    }

    @Test
    void 내_목록은_본인_등록분만_방문시작_최신순이다() {
        TestAuth.login(resident);
        visitorCarService.register(request("11가1111", NOW.plusDays(1), NOW.plusDays(1).plusHours(2)));
        visitorCarService.register(request("22가2222", NOW.plusDays(2), NOW.plusDays(2).plusHours(2)));
        TestAuth.login(other);
        visitorCarService.register(request("33가3333", NOW.plusDays(3), NOW.plusDays(3).plusHours(2)));

        TestAuth.login(resident);
        assertThat(visitorCarService.getMyVisitorCars(null)).extracting(VisitorCarResponse::carNumber)
            .containsExactly("22가2222", "11가1111");
        assertThat(visitorCarService.getMyVisitorCars(apartment.getId())).hasSize(2);
    }

    @Test
    void 다른_사람의_방문차량은_조회_삭제할_수_없고_관리자는_가능하다() {
        TestAuth.login(resident);
        Long id = visitorCarService.register(request("12가3456", NOW.plusHours(1), NOW.plusHours(2))).visitorCarId();

        TestAuth.login(other);
        assertThatThrownBy(() -> visitorCarService.getVisitorCar(id)).isInstanceOf(ForbiddenException.class);
        assertThatThrownBy(() -> visitorCarService.delete(id)).isInstanceOf(ForbiddenException.class);

        TestAuth.login(admin);
        assertThat(visitorCarService.getVisitorCar(id).carNumber()).isEqualTo("12가3456");

        TestAuth.login(resident);
        visitorCarService.delete(id);
        assertThatThrownBy(() -> visitorCarService.getVisitorCar(id)).isInstanceOf(DataNotFoundException.class);
    }

    private void assertBadRequest(CreateVisitorCarRequest request) {
        assertThatThrownBy(() -> visitorCarService.register(request)).isInstanceOf(BadRequestException.class);
    }

    private CreateVisitorCarRequest request(String carNumber, LocalDateTime start, LocalDateTime end) {
        return new CreateVisitorCarRequest(apartment.getId(), carNumber, "방문자", "010-0000-0000", "가족 방문",
            start, end, null);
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
