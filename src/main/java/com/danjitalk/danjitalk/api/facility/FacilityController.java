package com.danjitalk.danjitalk.api.facility;

import com.danjitalk.danjitalk.application.facility.FacilityService;
import com.danjitalk.danjitalk.common.response.ApiResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityDetailResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilitySummaryResponse;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class FacilityController {

    private final FacilityService facilityService;

    /**
     * 단지의 시설 목록 조회 API
     * @param apartmentId 단지 ID
     * @return 시설 목록 (등록순)
     */
    @GetMapping("/apartment/{apartmentId}/facilities")
    public ResponseEntity<ApiResponse<List<FacilitySummaryResponse>>> getFacilities(@PathVariable Long apartmentId) {
        return ResponseEntity.ok(ApiResponse.success(200, null, facilityService.getFacilities(apartmentId)));
    }

    /**
     * 시설 상세 조회 API
     * @param facilityId 시설 ID
     * @return 시설 상세 (운영 시간, 예약 설정, 이미지)
     */
    @GetMapping("/facilities/{facilityId}")
    public ResponseEntity<ApiResponse<FacilityDetailResponse>> getFacility(@PathVariable Long facilityId) {
        return ResponseEntity.ok(ApiResponse.success(200, null, facilityService.getFacility(facilityId)));
    }
}
