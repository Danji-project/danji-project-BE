package com.danjitalk.danjitalk.application.user.member;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.danjitalk.danjitalk.common.exception.AuthenticationException;
import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import com.danjitalk.danjitalk.support.TestAuth;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@Transactional
class AdminRoleServiceTest {

    @Autowired private AdminRoleService adminRoleService;
    @Autowired private MemberRepository memberRepository;
    @Autowired private SystemUserRepository systemUserRepository;

    private SystemUser admin;
    private SystemUser user;

    @BeforeEach
    void setUp() {
        admin = TestAuth.createUser(memberRepository, systemUserRepository, "admin@test.com", Role.ADMIN);
        user = TestAuth.createUser(memberRepository, systemUserRepository, "user@test.com", Role.USER);
    }

    @AfterEach
    void tearDown() {
        TestAuth.clear();
    }

    @Test
    void 관리자는_다른_회원을_관리자로_지정하고_해제할_수_있다() {
        TestAuth.login(admin);
        Long memberId = user.getMember().getId();

        assertThat(adminRoleService.changeRole(memberId, Role.ADMIN).role()).isEqualTo(Role.ADMIN);
        assertThat(systemUserRepository.findByMemberId(memberId).orElseThrow().getRole()).isEqualTo(Role.ADMIN);

        assertThat(adminRoleService.changeRole(memberId, Role.USER).role()).isEqualTo(Role.USER);
    }

    @Test
    void 일반_사용자나_비로그인은_권한을_바꿀_수_없다() {
        TestAuth.login(user);
        assertThatThrownBy(() -> adminRoleService.changeRole(user.getMember().getId(), Role.ADMIN))
            .isInstanceOf(ForbiddenException.class);

        TestAuth.logout();
        assertThatThrownBy(() -> adminRoleService.changeRole(user.getMember().getId(), Role.ADMIN))
            .isInstanceOf(AuthenticationException.class);
    }

    @Test
    void 마지막_관리자의_권한은_회수할_수_없다() {
        TestAuth.login(admin);

        assertThatThrownBy(() -> adminRoleService.changeRole(admin.getMember().getId(), Role.USER))
            .isInstanceOf(BadRequestException.class);

        // 관리자가 둘이면 본인 해제 가능
        adminRoleService.changeRole(user.getMember().getId(), Role.ADMIN);
        assertThat(adminRoleService.changeRole(admin.getMember().getId(), Role.USER).role()).isEqualTo(Role.USER);
    }

    @Test
    void 없는_회원은_404() {
        TestAuth.login(admin);

        assertThatThrownBy(() -> adminRoleService.changeRole(-1L, Role.ADMIN)).isInstanceOf(DataNotFoundException.class);
    }

    @Test
    void 환경변수에_적힌_계정만_관리자로_지정된다() {
        SystemUser other = TestAuth.createUser(memberRepository, systemUserRepository, "other@test.com", Role.USER);

        int promoted = adminRoleService.promoteConfiguredAdmins(" user@test.com , admin@test.com, nobody@test.com ,");

        assertThat(promoted).isEqualTo(1);   // admin 은 이미 관리자, nobody 는 없음
        assertThat(systemUserRepository.findById(user.getSystemUserId()).orElseThrow().getRole()).isEqualTo(Role.ADMIN);
        assertThat(systemUserRepository.findById(other.getSystemUserId()).orElseThrow().getRole()).isEqualTo(Role.USER);
    }

    @Test
    void 환경변수가_비어_있으면_아무것도_하지_않는다() {
        assertThat(adminRoleService.promoteConfiguredAdmins("")).isZero();
        assertThat(adminRoleService.promoteConfiguredAdmins(null)).isZero();
    }
}
