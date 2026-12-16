package com.danjitalk.danjitalk.application.user.member;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.util.SecurityContextHolderUtil;
import com.danjitalk.danjitalk.domain.user.member.dto.response.MemberRoleResponse;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 관리자 권한 부여 / 회수
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AdminRoleService {

    private final SystemUserRepository systemUserRepository;

    /**
     * 회원 권한 변경 (관리자만). 마지막 관리자의 권한은 회수할 수 없다.
     */
    @Transactional
    public MemberRoleResponse changeRole(Long memberId, Role role) {
        SecurityContextHolderUtil.checkAdmin();

        SystemUser target = systemUserRepository.findByMemberId(memberId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 회원입니다."));

        if (target.getRole() == Role.ADMIN && role != Role.ADMIN
            && systemUserRepository.countByRole(Role.ADMIN) <= 1) {
            throw new BadRequestException("마지막 관리자의 권한은 회수할 수 없습니다.");
        }

        if (target.getRole() != role) {
            target.changeRole(role);
            log.info("[admin] 권한 변경: memberId={}, loginId={}, role={}, by systemUserId={}",
                memberId, target.getLoginId(), role, SecurityContextHolderUtil.getSystemUserId());
        }
        return MemberRoleResponse.from(target);
    }

    /**
     * 환경변수(ADMIN_LOGIN_IDS)에 적힌 계정을 관리자로 지정. 서버 시작 시 실행된다.
     * 권한을 올리기만 하고 내리지는 않는다.
     * @param loginIds 쉼표로 구분한 로그인 ID(이메일) 목록
     * @return 관리자로 새로 지정된 계정 수
     */
    @Transactional
    public int promoteConfiguredAdmins(String loginIds) {
        Set<String> ids = Arrays.stream(loginIds == null ? new String[0] : loginIds.split(","))
            .map(String::trim)
            .filter(id -> !id.isEmpty())
            .collect(Collectors.toSet());
        if (ids.isEmpty()) {
            return 0;
        }

        List<SystemUser> users = systemUserRepository.findAllByLoginIdIn(ids);

        Set<String> found = users.stream().map(SystemUser::getLoginId).collect(Collectors.toSet());
        ids.stream().filter(id -> !found.contains(id))
            .forEach(id -> log.warn("[admin] ADMIN_LOGIN_IDS 의 계정이 없습니다 (가입 후 서버를 재시작하면 적용): {}", id));

        int promoted = 0;
        for (SystemUser user : users) {
            if (user.getRole() != Role.ADMIN) {
                user.changeRole(Role.ADMIN);
                promoted++;
                log.info("[admin] ADMIN_LOGIN_IDS 로 관리자 지정: {}", user.getLoginId());
            }
        }
        return promoted;
    }
}
