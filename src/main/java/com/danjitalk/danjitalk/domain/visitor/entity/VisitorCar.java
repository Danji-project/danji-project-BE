package com.danjitalk.danjitalk.domain.visitor.entity;

import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.common.entity.BaseEntity;
import com.danjitalk.danjitalk.domain.user.member.entity.Member;
import com.danjitalk.danjitalk.domain.visitor.enums.VisitStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

/**
 * 방문 차량 사전 등록
 */
@Entity
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@Table(indexes = {
    @Index(name = "idx_visitor_car_member", columnList = "member_id"),
    @Index(name = "idx_visitor_car_apartment_start", columnList = "apartment_id, visit_start_at")
})
public class VisitorCar extends BaseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "member_id", nullable = false)
    private Member member;                      // 등록한 입주민

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "apartment_id", nullable = false)
    private Apartment apartment;

    @Column(nullable = false, length = 20)
    private String carNumber;                   // 차량 번호 (공백 제거)

    @Column(length = 30)
    private String visitorName;                 // 방문자 이름

    @Column(length = 20)
    private String phoneNumber;                 // 방문자 연락처

    @Column(length = 50)
    private String purpose;                     // 방문 목적

    @Column(name = "visit_start_at", nullable = false)
    private LocalDateTime visitStartAt;         // 방문 시작 일시

    @Column(nullable = false)
    private LocalDateTime visitEndAt;           // 방문 종료 일시

    @Column(length = 200)
    private String memo;

    @Builder
    public VisitorCar(Member member, Apartment apartment, String carNumber, String visitorName, String phoneNumber,
        String purpose, LocalDateTime visitStartAt, LocalDateTime visitEndAt, String memo) {
        this.member = member;
        this.apartment = apartment;
        this.carNumber = carNumber;
        this.visitorName = visitorName;
        this.phoneNumber = phoneNumber;
        this.purpose = purpose;
        this.visitStartAt = visitStartAt;
        this.visitEndAt = visitEndAt;
        this.memo = memo;
    }

    public VisitStatus statusAt(LocalDateTime now) {
        if (now.isBefore(visitStartAt)) {
            return VisitStatus.SCHEDULED;
        }
        if (now.isBefore(visitEndAt)) {
            return VisitStatus.VISITING;
        }
        return VisitStatus.ENDED;
    }
}
