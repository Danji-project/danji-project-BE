package com.danjitalk.danjitalk.application.visitor;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.common.util.SecurityContextHolderUtil;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.user.member.entity.Member;
import com.danjitalk.danjitalk.domain.visitor.dto.request.CreateVisitorCarRequest;
import com.danjitalk.danjitalk.domain.visitor.dto.response.VisitorCarResponse;
import com.danjitalk.danjitalk.domain.visitor.entity.VisitorCar;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.visitor.VisitorCarRepository;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.List;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class VisitorCarService {

    /** 1회 등록 최대 방문 기간(일) */
    static final int MAX_VISIT_DAYS = 7;

    /** 12가3456, 123가4567, 서울12가3456 */
    private static final Pattern CAR_NUMBER = Pattern.compile("^([가-힣]{2})?\\d{2,3}[가-힣]\\d{4}$");

    private final VisitorCarRepository visitorCarRepository;
    private final MemberRepository memberRepository;
    private final ApartmentRepository apartmentRepository;
    private final MemberApartmentRepository memberApartmentRepository;
    private final Clock clock;

    /**
     * 방문 차량 등록. 해당 단지 입주민만 등록할 수 있다.
     */
    @Transactional
    public VisitorCarResponse register(CreateVisitorCarRequest request) {
        Long memberId = SecurityContextHolderUtil.getMemberId();

        Apartment apartment = apartmentRepository.findById(request.apartmentId())
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 아파트입니다."));
        if (!memberApartmentRepository.existsByMemberIdAndApartmentId(memberId, apartment.getId())) {
            throw new ForbiddenException(403, "해당 단지 입주민만 방문 차량을 등록할 수 있습니다.");
        }

        String carNumber = normalizeCarNumber(request.carNumber());
        LocalDateTime now = LocalDateTime.now(clock);
        validateVisitTime(request.visitStartAt(), request.visitEndAt(), now);

        Member member = memberRepository.findById(memberId).orElseThrow(DataNotFoundException::new);
        VisitorCar visitorCar = visitorCarRepository.save(VisitorCar.builder()
            .member(member)
            .apartment(apartment)
            .carNumber(carNumber)
            .visitorName(request.visitorName())
            .phoneNumber(request.phoneNumber())
            .purpose(request.purpose())
            .visitStartAt(request.visitStartAt())
            .visitEndAt(request.visitEndAt())
            .memo(request.memo())
            .build());

        return VisitorCarResponse.of(visitorCar, now);
    }

    /**
     * 내가 등록한 방문 차량 목록 (방문 시작 최신순)
     * @param apartmentId 단지 필터 (생략 시 전체)
     */
    @Transactional(readOnly = true)
    public List<VisitorCarResponse> getMyVisitorCars(Long apartmentId) {
        Long memberId = SecurityContextHolderUtil.getMemberId();
        LocalDateTime now = LocalDateTime.now(clock);

        List<VisitorCar> visitorCars = apartmentId == null
            ? visitorCarRepository.findAllByMemberIdOrderByVisitStartAtDesc(memberId)
            : visitorCarRepository.findAllByMemberIdAndApartmentIdOrderByVisitStartAtDesc(memberId, apartmentId);

        return visitorCars.stream().map(visitorCar -> VisitorCarResponse.of(visitorCar, now)).toList();
    }

    /**
     * 방문 차량 상세 (본인 또는 관리자)
     */
    @Transactional(readOnly = true)
    public VisitorCarResponse getVisitorCar(Long visitorCarId) {
        return VisitorCarResponse.of(findOwnVisitorCar(visitorCarId), LocalDateTime.now(clock));
    }

    /**
     * 방문 차량 삭제 (본인 또는 관리자)
     */
    @Transactional
    public void delete(Long visitorCarId) {
        visitorCarRepository.delete(findOwnVisitorCar(visitorCarId));
    }

    private VisitorCar findOwnVisitorCar(Long visitorCarId) {
        VisitorCar visitorCar = visitorCarRepository.findWithApartmentById(visitorCarId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 방문 차량입니다."));

        Long memberId = SecurityContextHolderUtil.getMemberId();
        if (!visitorCar.getMember().getId().equals(memberId) && !SecurityContextHolderUtil.isAdmin()) {
            throw new ForbiddenException(403, "본인이 등록한 방문 차량만 확인할 수 있습니다.");
        }
        return visitorCar;
    }

    private String normalizeCarNumber(String carNumber) {
        String normalized = carNumber.replaceAll("\\s", "");
        if (!CAR_NUMBER.matcher(normalized).matches()) {
            throw new BadRequestException("차량 번호 형식이 올바르지 않습니다. (예: 12가3456, 123가4567)");
        }
        return normalized;
    }

    private void validateVisitTime(LocalDateTime start, LocalDateTime end, LocalDateTime now) {
        if (!start.isBefore(end)) {
            throw new BadRequestException("방문 종료 일시는 시작 일시보다 늦어야 합니다.");
        }
        if (!end.isAfter(now)) {
            throw new BadRequestException("이미 지난 방문 일정은 등록할 수 없습니다.");
        }
        if (end.isAfter(start.plusDays(MAX_VISIT_DAYS))) {
            throw new BadRequestException("방문 기간은 최대 " + MAX_VISIT_DAYS + "일까지 등록할 수 있습니다.");
        }
    }
}
