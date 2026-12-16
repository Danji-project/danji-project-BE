package com.danjitalk.danjitalk.domain.visitor.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * 방문 상태 (저장하지 않고 현재 시각으로 계산)
 */
@Getter
@RequiredArgsConstructor
public enum VisitStatus {

    SCHEDULED("방문 예정"),
    VISITING("방문 중"),
    ENDED("방문 종료");

    private final String description;
}
