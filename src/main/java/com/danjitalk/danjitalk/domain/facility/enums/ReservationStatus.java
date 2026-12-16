package com.danjitalk.danjitalk.domain.facility.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum ReservationStatus {

    RESERVED("예약 완료"),
    CANCELED("예약 취소");

    private final String description;
}
