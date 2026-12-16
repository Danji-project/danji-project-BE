package com.danjitalk.danjitalk.api.facility;

import com.danjitalk.danjitalk.application.facility.FacilityReservationService;
import com.danjitalk.danjitalk.common.response.ApiResponse;
import com.danjitalk.danjitalk.domain.facility.dto.request.CreateReservationRequest;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityAvailabilityResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.ReservationResponse;
import jakarta.validation.Valid;
import java.time.LocalDate;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class FacilityReservationController {

    private final FacilityReservationService reservationService;

    /**
     * 일자별 예약 가능 현황 조회 API (시간대별 예약된 좌석)
     * @param facilityId 시설 ID
     * @param date 이용 일자 (yyyy-MM-dd)
     */
    @GetMapping("/facilities/{facilityId}/availability")
    public ResponseEntity<ApiResponse<FacilityAvailabilityResponse>> getAvailability(
        @PathVariable Long facilityId,
        @RequestParam @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date
    ) {
        return ResponseEntity.ok(ApiResponse.success(200, null, reservationService.getAvailability(facilityId, date)));
    }

    /**
     * 시설 예약 API (로그인, 해당 단지 입주민만)
     * @param facilityId 시설 ID
     * @param request 이용 일자, 시작/종료 시간, 좌석 번호
     * @return 예약 내역
     */
    @PostMapping("/facilities/{facilityId}/reservations")
    public ResponseEntity<ApiResponse<ReservationResponse>> reserve(
        @PathVariable Long facilityId,
        @RequestBody @Valid CreateReservationRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
            .body(ApiResponse.success(201, null, reservationService.reserve(facilityId, request)));
    }

    /**
     * 내 시설 예약 목록 API (이용일 최신순, 취소 포함)
     */
    @GetMapping("/facility-reservations/me")
    public ResponseEntity<ApiResponse<List<ReservationResponse>>> getMyReservations() {
        return ResponseEntity.ok(ApiResponse.success(200, null, reservationService.getMyReservations()));
    }

    /**
     * 시설 예약 상세 API (본인 또는 관리자)
     * @param reservationId 예약 ID
     */
    @GetMapping("/facility-reservations/{reservationId}")
    public ResponseEntity<ApiResponse<ReservationResponse>> getReservation(@PathVariable Long reservationId) {
        return ResponseEntity.ok(ApiResponse.success(200, null, reservationService.getReservation(reservationId)));
    }

    /**
     * 시설 예약 취소 API (본인 또는 관리자, 이용 시작 전까지)
     * @param reservationId 예약 ID
     */
    @DeleteMapping("/facility-reservations/{reservationId}")
    public ResponseEntity<ApiResponse<Void>> cancel(@PathVariable Long reservationId) {
        reservationService.cancel(reservationId);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).body(ApiResponse.success(204, null, null));
    }
}
