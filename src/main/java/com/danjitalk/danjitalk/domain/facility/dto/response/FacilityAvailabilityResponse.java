package com.danjitalk.danjitalk.domain.facility.dto.response;

import com.fasterxml.jackson.annotation.JsonFormat;
import java.time.LocalDate;
import java.time.LocalTime;
import java.util.List;

/**
 * 일자별 예약 가능 현황
 * @param seatCount 좌석 수, null 이면 좌석 구분 없이 시간대별 1팀
 * @param slots 예약 단위로 나눈 시간대 목록
 */
public record FacilityAvailabilityResponse(
    Long facilityId,
    LocalDate date,
    @JsonFormat(pattern = "HH:mm") LocalTime openTime,
    @JsonFormat(pattern = "HH:mm") LocalTime closeTime,
    Integer reservationUnitMinutes,
    Integer maxReservationMinutes,
    Integer seatCount,
    List<Slot> slots
) {

    /**
     * @param available 예약 가능 여부 (지난 시간이거나 꽉 찼으면 false)
     * @param remainingSeatCount 남은 좌석 수 (좌석 없는 시설은 null)
     * @param reservedSeatNumbers 이미 예약된 좌석 번호 (좌석 없는 시설은 빈 목록)
     */
    public record Slot(
        @JsonFormat(pattern = "HH:mm") LocalTime startTime,
        @JsonFormat(pattern = "HH:mm") LocalTime endTime,
        boolean available,
        Integer remainingSeatCount,
        List<Integer> reservedSeatNumbers
    ) {
    }
}
