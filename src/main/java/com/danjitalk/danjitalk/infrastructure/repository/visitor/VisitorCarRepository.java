package com.danjitalk.danjitalk.infrastructure.repository.visitor;

import com.danjitalk.danjitalk.domain.visitor.entity.VisitorCar;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface VisitorCarRepository extends JpaRepository<VisitorCar, Long> {

    @EntityGraph(attributePaths = "apartment")
    List<VisitorCar> findAllByMemberIdOrderByVisitStartAtDesc(Long memberId);

    @EntityGraph(attributePaths = "apartment")
    List<VisitorCar> findAllByMemberIdAndApartmentIdOrderByVisitStartAtDesc(Long memberId, Long apartmentId);

    @EntityGraph(attributePaths = {"apartment", "member"})
    Optional<VisitorCar> findWithApartmentById(Long visitorCarId);
}
