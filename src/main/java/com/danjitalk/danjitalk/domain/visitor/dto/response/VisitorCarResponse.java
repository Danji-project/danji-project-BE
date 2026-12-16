package com.danjitalk.danjitalk.domain.visitor.dto.response;

import com.danjitalk.danjitalk.domain.visitor.entity.VisitorCar;
import com.danjitalk.danjitalk.domain.visitor.enums.VisitStatus;
import java.time.LocalDateTime;

/**
 * 방문 차량 (목록 / 상세)
 */
public record VisitorCarResponse(
    Long visitorCarId,
    Long apartmentId,
    String apartmentName,
    String carNumber,
    String visitorName,
    String phoneNumber,
    String purpose,
    LocalDateTime visitStartAt,
    LocalDateTime visitEndAt,
    String memo,
    VisitStatus status,
    LocalDateTime createdAt
) {

    public static VisitorCarResponse of(VisitorCar visitorCar, LocalDateTime now) {
        return new VisitorCarResponse(
            visitorCar.getId(),
            visitorCar.getApartment().getId(),
            visitorCar.getApartment().getName(),
            visitorCar.getCarNumber(),
            visitorCar.getVisitorName(),
            visitorCar.getPhoneNumber(),
            visitorCar.getPurpose(),
            visitorCar.getVisitStartAt(),
            visitorCar.getVisitEndAt(),
            visitorCar.getMemo(),
            visitorCar.statusAt(now),
            visitorCar.getCreatedAt()
        );
    }
}
