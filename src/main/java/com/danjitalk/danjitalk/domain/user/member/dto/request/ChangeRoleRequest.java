package com.danjitalk.danjitalk.domain.user.member.dto.request;

import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import jakarta.validation.constraints.NotNull;

/**
 * 회원 권한 변경 요청
 * @param role ADMIN(관리자) 또는 USER(일반 사용자)
 */
public record ChangeRoleRequest(
    @NotNull Role role
) {
}
