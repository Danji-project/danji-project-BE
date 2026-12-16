package com.danjitalk.danjitalk.application.facility;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.ConflictException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.common.util.SecurityContextHolderUtil;
import com.danjitalk.danjitalk.domain.facility.dto.request.CreateReservationRequest;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityAvailabilityResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityAvailabilityResponse.Slot;
import com.danjitalk.danjitalk.domain.facility.dto.response.ReservationResponse;
import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import com.danjitalk.danjitalk.domain.facility.entity.FacilityReservation;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import com.danjitalk.danjitalk.domain.user.member.entity.Member;
import com.danjitalk.danjitalk.infrastructure.repository.facility.FacilityRepository;
import com.danjitalk.danjitalk.infrastructure.repository.facility.FacilityReservationRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class FacilityReservationService {

    /** 오늘부터 며칠 뒤까지 예약할 수 있는지 */
    static final int MAX_DAYS_AHEAD = 30;

    private final FacilityRepository facilityRepository;
    private final FacilityReservationRepository reservationRepository;
    private final MemberRepository memberRepository;
    private final MemberApartmentRepository memberApartmentRepository;
    private final Clock clock;

    /**
     * 일자별 예약 가능 현황. 운영 시간을 예약 단위로 나눈 시간대마다 예약된 좌석을 알려준다.
     */
    @Transactional(readOnly = true)
    public FacilityAvailabilityResponse getAvailability(Long facilityId, LocalDate date) {
        Facility facility = findFacility(facilityId);
        checkReservable(facility);

        List<FacilityReservation> reservations = reservationRepository
            .findAllByFacilityIdAndReservationDateAndStatus(facilityId, date, ReservationStatus.RESERVED);

        LocalDateTime now = LocalDateTime.now(clock);
        boolean bookableDate = isBookableDate(date);
        int unit = facility.getReservationUnitMinutes();
        long operatingMinutes = Duration.between(facility.getOpenTime(), facility.getCloseTime()).toMinutes();

        List<Slot> slots = new ArrayList<>();
        for (long offset = 0; offset + unit <= operatingMinutes; offset += unit) {
            LocalTime slotStart = facility.getOpenTime().plusMinutes(offset);
            LocalTime end = slotStart.plusMinutes(unit);

            List<FacilityReservation> overlapping = reservations.stream()
                .filter(r -> r.overlaps(slotStart, end))
                .toList();
            boolean notPast = LocalDateTime.of(date, slotStart).isAfter(now);

            if (facility.hasSeats()) {
                List<Integer> reservedSeats = overlapping.stream()
                    .map(FacilityReservation::getSeatNumber)
                    .filter(Objects::nonNull)
                    .distinct()
                    .sorted()
                    .toList();
                int remaining = facility.getSeatCount() - reservedSeats.size();
                slots.add(new Slot(slotStart, end, bookableDate && notPast && remaining > 0, remaining, reservedSeats));
            } else {
                slots.add(new Slot(slotStart, end, bookableDate && notPast && overlapping.isEmpty(), null, List.of()));
            }
        }

        return new FacilityAvailabilityResponse(
            facility.getId(),
            date,
            facility.getOpenTime(),
            facility.getCloseTime(),
            facility.getReservationUnitMinutes(),
            facility.getMaxReservationMinutes(),
            facility.getSeatCount(),
            slots
        );
    }

    /**
     * 시설 예약. 해당 단지 입주민(회원-단지 연결)만 예약할 수 있다.
     * 같은 시설의 동시 예약은 시설 행 잠금으로 순서대로 처리해 중복 예약을 막는다.
     */
    @Transactional
    public ReservationResponse reserve(Long facilityId, CreateReservationRequest request) {
        Long memberId = SecurityContextHolderUtil.getMemberId();

        Facility facility = facilityRepository.findByIdForUpdate(facilityId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 시설입니다."));
        checkReservable(facility);

        if (!memberApartmentRepository.existsByMemberIdAndApartmentId(memberId, facility.getApartment().getId())) {
            throw new ForbiddenException(403, "해당 단지 입주민만 예약할 수 있습니다.");
        }

        validateTime(facility, request);
        validateSeat(facility, request.seatNumber());

        List<FacilityReservation> sameDay = reservationRepository
            .findAllByFacilityIdAndReservationDateAndStatus(facilityId, request.date(), ReservationStatus.RESERVED);

        boolean alreadyMine = sameDay.stream()
            .anyMatch(r -> r.getMember().getId().equals(memberId) && r.overlaps(request.startTime(), request.endTime()));
        if (alreadyMine) {
            throw new ConflictException("같은 시간에 이미 예약한 내역이 있습니다.");
        }

        boolean taken = sameDay.stream()
            .filter(r -> r.overlaps(request.startTime(), request.endTime()))
            .anyMatch(r -> !facility.hasSeats() || Objects.equals(r.getSeatNumber(), request.seatNumber()));
        if (taken) {
            throw new ConflictException(facility.hasSeats() ? "이미 예약된 좌석입니다." : "이미 예약된 시간입니다.");
        }

        Member member = memberRepository.findById(memberId).orElseThrow(DataNotFoundException::new);
        FacilityReservation reservation = reservationRepository.save(FacilityReservation.builder()
            .facility(facility)
            .member(member)
            .reservationDate(request.date())
            .startTime(request.startTime())
            .endTime(request.endTime())
            .seatNumber(request.seatNumber())
            .build());

        return ReservationResponse.from(reservation);
    }

    /**
     * 내 예약 목록 (이용일 최신순, 취소 포함)
     */
    @Transactional(readOnly = true)
    public List<ReservationResponse> getMyReservations() {
        Long memberId = SecurityContextHolderUtil.getMemberId();
        return reservationRepository.findAllByMemberIdOrderByReservationDateDescStartTimeDesc(memberId).stream()
            .map(ReservationResponse::from)
            .toList();
    }

    /**
     * 예약 상세 (본인 또는 관리자)
     */
    @Transactional(readOnly = true)
    public ReservationResponse getReservation(Long reservationId) {
        return ReservationResponse.from(findOwnReservation(reservationId));
    }

    /**
     * 예약 취소 (본인 또는 관리자). 이용 시작 전까지만 취소할 수 있다.
     */
    @Transactional
    public void cancel(Long reservationId) {
        FacilityReservation reservation = findOwnReservation(reservationId);

        if (!reservation.isReserved()) {
            throw new BadRequestException("이미 취소된 예약입니다.");
        }
        LocalDateTime now = LocalDateTime.now(clock);
        if (!reservation.getStartDateTime().isAfter(now)) {
            throw new BadRequestException("이용 시작 시간이 지난 예약은 취소할 수 없습니다.");
        }

        reservation.cancel(now);
    }

    private FacilityReservation findOwnReservation(Long reservationId) {
        FacilityReservation reservation = reservationRepository.findWithFacilityById(reservationId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 예약입니다."));

        Long memberId = SecurityContextHolderUtil.getMemberId();
        if (!reservation.getMember().getId().equals(memberId) && !SecurityContextHolderUtil.isAdmin()) {
            throw new ForbiddenException(403, "본인의 예약만 확인할 수 있습니다.");
        }
        return reservation;
    }

    private Facility findFacility(Long facilityId) {
        return facilityRepository.findById(facilityId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 시설입니다."));
    }

    private void checkReservable(Facility facility) {
        if (!Boolean.TRUE.equals(facility.getReservable())) {
            throw new BadRequestException("예약할 수 없는 시설입니다.");
        }
    }

    private boolean isBookableDate(LocalDate date) {
        LocalDate today = LocalDate.now(clock);
        return !date.isBefore(today) && !date.isAfter(today.plusDays(MAX_DAYS_AHEAD));
    }

    private void validateTime(Facility facility, CreateReservationRequest request) {
        LocalDate date = request.date();
        LocalTime start = request.startTime();
        LocalTime end = request.endTime();

        if (!isBookableDate(date)) {
            throw new BadRequestException("오늘부터 " + MAX_DAYS_AHEAD + "일 이내의 날짜만 예약할 수 있습니다.");
        }
        if (!LocalDateTime.of(date, start).isAfter(LocalDateTime.now(clock))) {
            throw new BadRequestException("이미 지난 시간은 예약할 수 없습니다.");
        }
        if (!start.isBefore(end)) {
            throw new BadRequestException("종료 시간은 시작 시간보다 늦어야 합니다.");
        }
        if (start.isBefore(facility.getOpenTime()) || end.isAfter(facility.getCloseTime())) {
            throw new BadRequestException("운영 시간 안에서만 예약할 수 있습니다.");
        }

        int unit = facility.getReservationUnitMinutes();
        long offset = Duration.between(facility.getOpenTime(), start).toMinutes();
        long minutes = Duration.between(start, end).toMinutes();
        if (offset % unit != 0 || minutes % unit != 0) {
            throw new BadRequestException("예약은 " + unit + "분 단위로만 할 수 있습니다.");
        }
        if (minutes > facility.getMaxReservationMinutes()) {
            throw new BadRequestException("1회 최대 " + facility.getMaxReservationMinutes() + "분까지 예약할 수 있습니다.");
        }
    }

    private void validateSeat(Facility facility, Integer seatNumber) {
        if (!facility.hasSeats()) {
            if (seatNumber != null) {
                throw new BadRequestException("좌석이 없는 시설입니다.");
            }
            return;
        }
        if (seatNumber == null) {
            throw new BadRequestException("좌석을 선택해 주세요.");
        }
        if (seatNumber < 1 || seatNumber > facility.getSeatCount()) {
            throw new BadRequestException("존재하지 않는 좌석입니다.");
        }
    }
}
