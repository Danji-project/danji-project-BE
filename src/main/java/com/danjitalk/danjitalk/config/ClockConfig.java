package com.danjitalk.danjitalk.config;

import java.time.Clock;
import java.time.ZoneId;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * 현재 시각 기준 (예약 가능 여부, 방문 시간 검사 등).
 * 서버 TZ 설정과 무관하게 한국 시간으로 판단하고, 테스트에서 시각을 고정할 수 있게 Bean 으로 둔다.
 */
@Configuration
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.system(ZoneId.of("Asia/Seoul"));
    }
}
