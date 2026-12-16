package com.danjitalk.danjitalk.domain.user.member.dto.response;

import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;

/**
 * 회원 권한
 */
public record MemberRoleResponse(
    Long memberId,
    String loginId,
    String nickname,
    Role role
) {

    public static MemberRoleResponse from(SystemUser systemUser) {
        return new MemberRoleResponse(
            systemUser.getMember().getId(),
            systemUser.getLoginId(),
            systemUser.getMember().getNickname(),
            systemUser.getRole()
        );
    }
}
