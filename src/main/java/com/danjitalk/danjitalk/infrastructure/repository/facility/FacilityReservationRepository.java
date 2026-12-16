package com.danjitalk.danjitalk.infrastructure.repository.facility;

import com.danjitalk.danjitalk.domain.facility.entity.FacilityReservation;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface FacilityReservationRepository extends JpaRepository<FacilityReservation, Long> {

    List<FacilityReservation> findAllByFacilityIdAndReservationDateAndStatus(Long facilityId, LocalDate date,
        ReservationStatus status);

    @EntityGraph(attributePaths = "facility")
    List<FacilityReservation> findAllByMemberIdOrderByReservationDateDescStartTimeDesc(Long memberId);

    @EntityGraph(attributePaths = {"facility", "member"})
    Optional<FacilityReservation> findWithFacilityById(Long reservationId);

    boolean existsByFacilityIdAndStatusAndReservationDateGreaterThanEqual(Long facilityId, ReservationStatus status,
        LocalDate date);

    @Modifying(clearAutomatically = true)
    @Query("delete from FacilityReservation r where r.facility.id = :facilityId")
    void deleteAllByFacilityId(@Param("facilityId") Long facilityId);
}
