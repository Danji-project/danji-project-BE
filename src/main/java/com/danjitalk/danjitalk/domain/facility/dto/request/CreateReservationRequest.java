package com.danjitalk.danjitalk.domain.facility.dto.request;

import jakarta.validation.constraints.NotNull;
import java.time.LocalDate;
import java.time.LocalTime;

/**
 * 시설 예약 요청
 * @param date 이용 일자 (yyyy-MM-dd)
 * @param startTime 시작 시간 (HH:mm), 예약 단위에 맞아야 한다
 * @param endTime 종료 시간 (HH:mm)
 * @param seatNumber 좌석 번호 (좌석이 있는 시설만 필수, 1부터)
 */
public record CreateReservationRequest(
    @NotNull LocalDate date,
    @NotNull LocalTime startTime,
    @NotNull LocalTime endTime,
    Integer seatNumber
) {
}
