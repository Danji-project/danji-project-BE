package com.danjitalk.danjitalk.domain.facility.entity;

import com.danjitalk.danjitalk.domain.common.entity.BaseEntity;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import com.danjitalk.danjitalk.domain.user.member.entity.Member;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

/**
 * 시설 예약
 */
@Entity
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@Table(indexes = {
    @Index(name = "idx_facility_reservation_facility_date", columnList = "facility_id, reservation_date"),
    @Index(name = "idx_facility_reservation_member", columnList = "member_id")
})
public class FacilityReservation extends BaseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "facility_id", nullable = false)
    private Facility facility;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "member_id", nullable = false)
    private Member member;

    @Column(name = "reservation_date", nullable = false)
    private LocalDate reservationDate;          // 이용 일자

    @Column(nullable = false)
    private LocalTime startTime;                // 이용 시작 시간

    @Column(nullable = false)
    private LocalTime endTime;                  // 이용 종료 시간

    private Integer seatNumber;                 // 좌석 번호 (좌석이 있는 시설만, 1부터)

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ReservationStatus status;

    private LocalDateTime canceledAt;

    @Builder
    public FacilityReservation(Facility facility, Member member, LocalDate reservationDate, LocalTime startTime,
        LocalTime endTime, Integer seatNumber) {
        this.facility = facility;
        this.member = member;
        this.reservationDate = reservationDate;
        this.startTime = startTime;
        this.endTime = endTime;
        this.seatNumber = seatNumber;
        this.status = ReservationStatus.RESERVED;
    }

    public void cancel(LocalDateTime now) {
        this.status = ReservationStatus.CANCELED;
        this.canceledAt = now;
    }

    public boolean isReserved() {
        return status == ReservationStatus.RESERVED;
    }

    /**
     * [start, end) 시간대와 겹치는지
     */
    public boolean overlaps(LocalTime start, LocalTime end) {
        return startTime.isBefore(end) && endTime.isAfter(start);
    }

    public LocalDateTime getStartDateTime() {
        return LocalDateTime.of(reservationDate, startTime);
    }
}
