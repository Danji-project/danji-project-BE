package com.danjitalk.danjitalk.domain.visitor.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.LocalDateTime;

/**
 * 방문 차량 등록 요청
 * @param apartmentId 방문할 단지 ID (등록하는 회원이 입주한 단지)
 * @param carNumber 차량 번호 (예: 12가3456, 123가4567, 서울12가3456), 공백은 무시
 * @param visitStartAt 방문 시작 일시 (yyyy-MM-ddTHH:mm)
 * @param visitEndAt 방문 종료 일시, 시작 이후이고 최대 7일
 */
public record CreateVisitorCarRequest(
    @NotNull Long apartmentId,
    @NotBlank String carNumber,
    @Size(max = 30) String visitorName,
    @Size(max = 20) String phoneNumber,
    @Size(max = 50) String purpose,
    @NotNull LocalDateTime visitStartAt,
    @NotNull LocalDateTime visitEndAt,
    @Size(max = 200) String memo
) {
}
