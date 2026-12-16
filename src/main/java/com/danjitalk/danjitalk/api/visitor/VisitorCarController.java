package com.danjitalk.danjitalk.api.visitor;

import com.danjitalk.danjitalk.application.visitor.VisitorCarService;
import com.danjitalk.danjitalk.common.response.ApiResponse;
import com.danjitalk.danjitalk.domain.visitor.dto.request.CreateVisitorCarRequest;
import com.danjitalk.danjitalk.domain.visitor.dto.response.VisitorCarResponse;
import jakarta.validation.Valid;
import java.util.List;
import lombok.RequiredArgsConstructor;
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
@RequestMapping("/api/visitor-cars")
@RequiredArgsConstructor
public class VisitorCarController {

    private final VisitorCarService visitorCarService;

    /**
     * 방문 차량 등록 API (로그인, 해당 단지 입주민만)
     * @param request 단지, 차량 번호, 방문자 정보, 방문 시작/종료 일시
     * @return 등록된 방문 차량
     */
    @PostMapping
    public ResponseEntity<ApiResponse<VisitorCarResponse>> register(@RequestBody @Valid CreateVisitorCarRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
            .body(ApiResponse.success(201, null, visitorCarService.register(request)));
    }

    /**
     * 내가 등록한 방문 차량 목록 API (방문 시작 최신순)
     * @param apartmentId 단지 필터 (생략 시 전체)
     */
    @GetMapping
    public ResponseEntity<ApiResponse<List<VisitorCarResponse>>> getMyVisitorCars(
        @RequestParam(required = false) Long apartmentId
    ) {
        return ResponseEntity.ok(ApiResponse.success(200, null, visitorCarService.getMyVisitorCars(apartmentId)));
    }

    /**
     * 방문 차량 상세 API (본인 또는 관리자)
     * @param carId 방문 차량 ID
     */
    @GetMapping("/{carId}")
    public ResponseEntity<ApiResponse<VisitorCarResponse>> getVisitorCar(@PathVariable Long carId) {
        return ResponseEntity.ok(ApiResponse.success(200, null, visitorCarService.getVisitorCar(carId)));
    }

    /**
     * 방문 차량 삭제 API (본인 또는 관리자)
     * @param carId 방문 차량 ID
     */
    @DeleteMapping("/{carId}")
    public ResponseEntity<ApiResponse<Void>> delete(@PathVariable Long carId) {
        visitorCarService.delete(carId);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).body(ApiResponse.success(204, null, null));
    }
}
