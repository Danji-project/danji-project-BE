package com.danjitalk.danjitalk.api.admin;

import com.danjitalk.danjitalk.application.facility.FacilityService;
import com.danjitalk.danjitalk.common.response.ApiResponse;
import com.danjitalk.danjitalk.domain.facility.dto.request.FacilityRequest;
import jakarta.validation.Valid;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/admin/facilities")
@RequiredArgsConstructor
public class AdminFacilityController {

    private final FacilityService facilityService;

    /**
     * 시설 등록 API (관리자)
     * @param request 시설 정보 (multipart 의 requestDto 파트, JSON)
     * @param multipartFileList 시설 이미지 (선택, 최대 10개)
     * @return 생성된 시설 ID
     */
    @PostMapping
    public ResponseEntity<ApiResponse<Long>> createFacility(
        @RequestPart("requestDto") @Valid FacilityRequest request,
        @RequestPart(value = "multipartFileList", required = false) List<MultipartFile> multipartFileList
    ) {
        Long facilityId = facilityService.createFacility(request, multipartFileList);
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.success(201, null, facilityId));
    }

    /**
     * 시설 수정 API (관리자). 이미지를 보내면 기존 이미지를 모두 교체한다.
     * @param facilityId 시설 ID
     * @param request 시설 정보 (multipart 의 requestDto 파트, JSON)
     * @param multipartFileList 새 이미지 (선택)
     */
    @PutMapping("/{facilityId}")
    public ResponseEntity<ApiResponse<Void>> updateFacility(
        @PathVariable Long facilityId,
        @RequestPart("requestDto") @Valid FacilityRequest request,
        @RequestPart(value = "multipartFileList", required = false) List<MultipartFile> multipartFileList
    ) {
        facilityService.updateFacility(facilityId, request, multipartFileList);
        return ResponseEntity.ok(ApiResponse.success(200, null, null));
    }

    /**
     * 시설 삭제 API (관리자)
     * @param facilityId 시설 ID
     */
    @DeleteMapping("/{facilityId}")
    public ResponseEntity<ApiResponse<Void>> deleteFacility(@PathVariable Long facilityId) {
        facilityService.deleteFacility(facilityId);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).body(ApiResponse.success(204, null, null));
    }
}
