package com.danjitalk.danjitalk.domain.facility.entity;

import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.common.entity.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import java.time.LocalTime;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

/**
 * 단지 시설 (헬스장, 독서실, 골프연습장 등)
 */
@Entity
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Facility extends BaseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(nullable = false)
    private Apartment apartment;

    @Column(nullable = false)
    private String name;                        // 시설 이름

    private String category;                    // 분류 (헬스장, 독서실 등)

    @Column(columnDefinition = "TEXT")
    private String description;                 // 소개 / 이용 안내

    private String location;                    // 위치 (예: 커뮤니티센터 B1)

    private String contact;                     // 문의 연락처

    @Column(nullable = false)
    private LocalTime openTime;                 // 운영 시작 시간

    @Column(nullable = false)
    private LocalTime closeTime;                // 운영 종료 시간

    private Integer fee;                        // 이용 요금(원), null 또는 0 이면 무료

    @Column(nullable = false)
    private Boolean reservable;                 // 예약 가능 여부

    private Integer reservationUnitMinutes;     // 예약 단위(분), 예약 가능 시설만

    private Integer maxReservationMinutes;      // 1회 최대 예약 시간(분), 예약 가능 시설만

    private Integer seatCount;                  // 좌석 수, null 이면 좌석 구분 없이 시간대별 1팀

    private String fileUrl;

    private String thumbnailFileUrl;

    @Builder
    public Facility(Apartment apartment, String name, String category, String description, String location,
        String contact, LocalTime openTime, LocalTime closeTime, Integer fee, Boolean reservable,
        Integer reservationUnitMinutes, Integer maxReservationMinutes, Integer seatCount, String fileUrl,
        String thumbnailFileUrl) {
        this.apartment = apartment;
        this.name = name;
        this.category = category;
        this.description = description;
        this.location = location;
        this.contact = contact;
        this.openTime = openTime;
        this.closeTime = closeTime;
        this.fee = fee;
        this.reservable = reservable;
        this.reservationUnitMinutes = reservationUnitMinutes;
        this.maxReservationMinutes = maxReservationMinutes;
        this.seatCount = seatCount;
        this.fileUrl = fileUrl;
        this.thumbnailFileUrl = thumbnailFileUrl;
    }

    public void update(String name, String category, String description, String location, String contact,
        LocalTime openTime, LocalTime closeTime, Integer fee, Boolean reservable, Integer reservationUnitMinutes,
        Integer maxReservationMinutes, Integer seatCount) {
        this.name = name;
        this.category = category;
        this.description = description;
        this.location = location;
        this.contact = contact;
        this.openTime = openTime;
        this.closeTime = closeTime;
        this.fee = fee;
        this.reservable = reservable;
        this.reservationUnitMinutes = reservationUnitMinutes;
        this.maxReservationMinutes = maxReservationMinutes;
        this.seatCount = seatCount;
    }

    public void changeFiles(String fileUrl, String thumbnailFileUrl) {
        this.fileUrl = fileUrl;
        this.thumbnailFileUrl = thumbnailFileUrl;
    }

    public boolean hasSeats() {
        return seatCount != null && seatCount > 0;
    }
}
