package com.danjitalk.danjitalk.domain.facility.dto.response;

import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import com.danjitalk.danjitalk.domain.facility.entity.FacilityReservation;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import com.fasterxml.jackson.annotation.JsonFormat;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;

/**
 * 시설 예약 내역 (예약 확인 / 완료 / 내 예약 목록)
 */
public record ReservationResponse(
    Long reservationId,
    Long facilityId,
    String facilityName,
    String facilityLocation,
    LocalDate date,
    @JsonFormat(pattern = "HH:mm") LocalTime startTime,
    @JsonFormat(pattern = "HH:mm") LocalTime endTime,
    Integer seatNumber,
    ReservationStatus status,
    LocalDateTime createdAt
) {

    public static ReservationResponse from(FacilityReservation reservation) {
        Facility facility = reservation.getFacility();
        return new ReservationResponse(
            reservation.getId(),
            facility.getId(),
            facility.getName(),
            facility.getLocation(),
            reservation.getReservationDate(),
            reservation.getStartTime(),
            reservation.getEndTime(),
            reservation.getSeatNumber(),
            reservation.getStatus(),
            reservation.getCreatedAt()
        );
    }
}
