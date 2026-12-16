package com.danjitalk.danjitalk.api.admin;

import com.danjitalk.danjitalk.application.user.member.AdminRoleService;
import com.danjitalk.danjitalk.common.response.ApiResponse;
import com.danjitalk.danjitalk.domain.user.member.dto.request.ChangeRoleRequest;
import com.danjitalk.danjitalk.domain.user.member.dto.response.MemberRoleResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/members")
@RequiredArgsConstructor
public class AdminMemberController {

    private final AdminRoleService adminRoleService;

    /**
     * 회원 권한 변경 API (관리자). 관리자 지정(ADMIN) / 해제(USER).
     * 마지막 관리자의 권한은 회수할 수 없다.
     * @param memberId 회원 ID
     * @param request 변경할 권한
     * @return 변경된 회원 권한
     */
    @PatchMapping("/{memberId}/role")
    public ResponseEntity<ApiResponse<MemberRoleResponse>> changeRole(
        @PathVariable Long memberId,
        @RequestBody @Valid ChangeRoleRequest request
    ) {
        return ResponseEntity.ok(ApiResponse.success(200, null, adminRoleService.changeRole(memberId, request.role())));
    }
}
