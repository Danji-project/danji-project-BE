package com.danjitalk.danjitalk.infrastructure.repository.facility;

import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface FacilityRepository extends JpaRepository<Facility, Long> {

    List<Facility> findAllByApartmentIdOrderByIdAsc(Long apartmentId);
}
