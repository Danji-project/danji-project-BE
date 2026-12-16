package com.danjitalk.danjitalk.domain.facility.dto.response;

import com.danjitalk.danjitalk.domain.s3.dto.response.S3ObjectResponseDto;
import com.fasterxml.jackson.annotation.JsonFormat;
import java.time.LocalTime;
import java.util.List;

/**
 * 시설 상세
 */
public record FacilityDetailResponse(
    Long facilityId,
    Long apartmentId,
    String name,
    String category,
    String description,
    String location,
    String contact,
    @JsonFormat(pattern = "HH:mm") LocalTime openTime,
    @JsonFormat(pattern = "HH:mm") LocalTime closeTime,
    Integer fee,
    Boolean reservable,
    Integer reservationUnitMinutes,
    Integer maxReservationMinutes,
    Integer seatCount,
    List<S3ObjectResponseDto> images
) {
}
