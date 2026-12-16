package com.danjitalk.danjitalk.infrastructure.repository.facility;

import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface FacilityRepository extends JpaRepository<Facility, Long> {

    List<Facility> findAllByApartmentIdOrderByIdAsc(Long apartmentId);

    /**
     * 예약 시 같은 시설의 동시 요청을 순서대로 처리하기 위한 비관적 잠금 (SELECT ... FOR UPDATE)
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select f from Facility f join fetch f.apartment where f.id = :id")
    Optional<Facility> findByIdForUpdate(@Param("id") Long id);
}
