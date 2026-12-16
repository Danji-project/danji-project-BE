package com.danjitalk.danjitalk.application.user.member;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * 서버 시작 시 ADMIN_LOGIN_IDS 에 적힌 계정을 관리자로 지정한다. (첫 관리자 지정용)
 * 실패해도 서버 기동은 계속한다.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AdminBootstrapRunner implements ApplicationRunner {

    private final AdminRoleService adminRoleService;

    @Value("${admin.login-ids:}")
    private String adminLoginIds;

    @Override
    public void run(ApplicationArguments args) {
        try {
            adminRoleService.promoteConfiguredAdmins(adminLoginIds);
        } catch (Exception e) {
            log.error("[admin] 관리자 지정 실패", e);
        }
    }
}
