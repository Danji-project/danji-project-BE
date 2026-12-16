package com.danjitalk.danjitalk.support;

import com.danjitalk.danjitalk.common.security.CustomMemberDetails;
import com.danjitalk.danjitalk.domain.user.member.entity.Member;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.LoginMethod;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * 서비스 테스트용 회원 생성 / 로그인 처리
 */
public final class TestAuth {

    private TestAuth() {
    }

    public static SystemUser createUser(MemberRepository memberRepository, SystemUserRepository systemUserRepository,
        String email, Role role) {
        Member member = memberRepository.save(Member.builder()
            .email(email)
            .name("테스트")
            .nickname(email)
            .build());

        return systemUserRepository.save(SystemUser.builder()
            .member(member)
            .loginId(email)
            .password("password")
            .role(role)
            .lastLoginMethod(LoginMethod.NORMAL)
            .build());
    }

    public static void login(SystemUser systemUser) {
        CustomMemberDetails principal = new CustomMemberDetails(systemUser);
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
    }

    public static void logout() {
        SecurityContextHolder.getContext().setAuthentication(
            new AnonymousAuthenticationToken("anonymous", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
    }

    public static void clear() {
        SecurityContextHolder.clearContext();
    }
}
