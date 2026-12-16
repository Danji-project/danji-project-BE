package com.danjitalk.danjitalk.infrastructure.repository.user.member;

import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.LoginMethod;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface SystemUserRepository extends JpaRepository<SystemUser, Long> {

    Optional<SystemUser> findByLoginId(String email);
    Optional<SystemUser> findByLoginIdAndLastLoginMethod(String email, LoginMethod loginMethod);

    List<SystemUser> findAllByLoginIdIn(Collection<String> loginIds);

    @EntityGraph(attributePaths = "member")
    Optional<SystemUser> findByMemberId(Long memberId);

    long countByRole(Role role);
}
