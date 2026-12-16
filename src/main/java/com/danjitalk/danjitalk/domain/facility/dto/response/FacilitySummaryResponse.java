package com.danjitalk.danjitalk.domain.facility.dto.response;

import com.fasterxml.jackson.annotation.JsonFormat;
import java.time.LocalTime;

/**
 * 시설 목록 항목
 */
public record FacilitySummaryResponse(
    Long facilityId,
    String name,
    String category,
    String location,
    @JsonFormat(pattern = "HH:mm") LocalTime openTime,
    @JsonFormat(pattern = "HH:mm") LocalTime closeTime,
    Integer fee,
    Boolean reservable,
    String thumbnailUrl
) {
}
