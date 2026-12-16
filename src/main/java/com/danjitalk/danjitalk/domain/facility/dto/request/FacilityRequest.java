package com.danjitalk.danjitalk.domain.facility.dto.request;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.LocalTime;

/**
 * 시설 등록 / 수정 요청
 * @param apartmentId 단지 ID (수정 시에는 무시)
 * @param openTime 운영 시작 시간 (HH:mm)
 * @param closeTime 운영 종료 시간 (HH:mm), 시작 시간보다 늦어야 한다
 * @param fee 이용 요금(원), 생략하면 무료
 * @param reservable 예약 가능 여부
 * @param reservationUnitMinutes 예약 단위(분), 예약 가능 시설이면 필수
 * @param maxReservationMinutes 1회 최대 예약 시간(분), 생략하면 예약 단위와 같음
 * @param seatCount 좌석 수, 생략하면 좌석 구분 없이 시간대별 1팀
 */
public record FacilityRequest(
    Long apartmentId,
    @NotBlank @Size(max = 50) String name,
    @Size(max = 30) String category,
    String description,
    @Size(max = 100) String location,
    @Size(max = 30) String contact,
    @NotNull LocalTime openTime,
    @NotNull LocalTime closeTime,
    @Min(0) Integer fee,
    @NotNull Boolean reservable,
    @Min(10) @Max(240) Integer reservationUnitMinutes,
    @Min(10) @Max(1440) Integer maxReservationMinutes,
    @Min(1) @Max(500) Integer seatCount
) {
}
