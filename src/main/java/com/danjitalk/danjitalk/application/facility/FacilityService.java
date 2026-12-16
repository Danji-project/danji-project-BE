package com.danjitalk.danjitalk.application.facility;

import com.danjitalk.danjitalk.common.exception.BadRequestException;
import com.danjitalk.danjitalk.common.exception.ConflictException;
import com.danjitalk.danjitalk.domain.facility.enums.ReservationStatus;
import com.danjitalk.danjitalk.infrastructure.repository.facility.FacilityReservationRepository;
import java.time.Clock;
import java.time.LocalDate;
import com.danjitalk.danjitalk.common.exception.DataNotFoundException;
import com.danjitalk.danjitalk.common.util.SecurityContextHolderUtil;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.facility.dto.request.FacilityRequest;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilityDetailResponse;
import com.danjitalk.danjitalk.domain.facility.dto.response.FacilitySummaryResponse;
import com.danjitalk.danjitalk.domain.facility.entity.Facility;
import com.danjitalk.danjitalk.domain.s3.dto.response.S3FileUrlResponseDto;
import com.danjitalk.danjitalk.domain.s3.dto.response.S3ObjectResponseDto;
import com.danjitalk.danjitalk.domain.s3.enums.FileType;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.facility.FacilityRepository;
import com.danjitalk.danjitalk.infrastructure.s3.S3Service;
import com.danjitalk.danjitalk.infrastructure.s3.properties.S3ConfigProperties;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

@Service
@RequiredArgsConstructor
public class FacilityService {

    private static final int MAX_FILE_COUNT = 10;

    private final FacilityRepository facilityRepository;
    private final FacilityReservationRepository reservationRepository;
    private final ApartmentRepository apartmentRepository;
    private final Clock clock;
    private final S3Service s3Service;
    private final S3ConfigProperties s3ConfigProperties;

    /**
     * 단지의 시설 목록
     */
    @Transactional(readOnly = true)
    public List<FacilitySummaryResponse> getFacilities(Long apartmentId) {
        if (!apartmentRepository.existsById(apartmentId)) {
            throw new DataNotFoundException("존재하지 않는 아파트입니다.");
        }

        return facilityRepository.findAllByApartmentIdOrderByIdAsc(apartmentId).stream()
            .map(facility -> new FacilitySummaryResponse(
                facility.getId(),
                facility.getName(),
                facility.getCategory(),
                facility.getLocation(),
                facility.getOpenTime(),
                facility.getCloseTime(),
                facility.getFee(),
                facility.getReservable(),
                toFullUrl(facility.getThumbnailFileUrl())
            ))
            .toList();
    }

    /**
     * 시설 상세
     */
    @Transactional(readOnly = true)
    public FacilityDetailResponse getFacility(Long facilityId) {
        Facility facility = findFacility(facilityId);

        List<S3ObjectResponseDto> images = facility.getFileUrl() != null
            ? s3Service.getS3Object(facility.getFileUrl())
            : Collections.emptyList();

        return new FacilityDetailResponse(
            facility.getId(),
            facility.getApartment().getId(),
            facility.getName(),
            facility.getCategory(),
            facility.getDescription(),
            facility.getLocation(),
            facility.getContact(),
            facility.getOpenTime(),
            facility.getCloseTime(),
            facility.getFee(),
            facility.getReservable(),
            facility.getReservationUnitMinutes(),
            facility.getMaxReservationMinutes(),
            facility.getSeatCount(),
            images
        );
    }

    /**
     * 시설 등록 (관리자)
     */
    @Transactional
    public Long createFacility(FacilityRequest request, List<MultipartFile> multipartFileList) {
        SecurityContextHolderUtil.checkAdmin();

        if (request.apartmentId() == null) {
            throw new BadRequestException("apartmentId는 필수입니다.");
        }
        Apartment apartment = apartmentRepository.findById(request.apartmentId())
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 아파트입니다."));

        validate(request);
        S3FileUrlResponseDto files = upload(multipartFileList);
        ReservationSetting setting = ReservationSetting.of(request);

        Facility facility = Facility.builder()
            .apartment(apartment)
            .name(request.name())
            .category(request.category())
            .description(request.description())
            .location(request.location())
            .contact(request.contact())
            .openTime(request.openTime())
            .closeTime(request.closeTime())
            .fee(request.fee())
            .reservable(request.reservable())
            .reservationUnitMinutes(setting.unitMinutes())
            .maxReservationMinutes(setting.maxMinutes())
            .seatCount(setting.seatCount())
            .fileUrl(files != null ? files.fileUrl() : null)
            .thumbnailFileUrl(files != null ? files.thumbnailFileUrl() : null)
            .build();

        return facilityRepository.save(facility).getId();
    }

    /**
     * 시설 수정 (관리자). 파일을 보내면 기존 이미지를 모두 교체한다.
     */
    @Transactional
    public void updateFacility(Long facilityId, FacilityRequest request, List<MultipartFile> multipartFileList) {
        SecurityContextHolderUtil.checkAdmin();

        Facility facility = findFacility(facilityId);
        validate(request);
        ReservationSetting setting = ReservationSetting.of(request);

        facility.update(
            request.name(),
            request.category(),
            request.description(),
            request.location(),
            request.contact(),
            request.openTime(),
            request.closeTime(),
            request.fee(),
            request.reservable(),
            setting.unitMinutes(),
            setting.maxMinutes(),
            setting.seatCount()
        );

        if (multipartFileList != null && !multipartFileList.isEmpty()) {
            if (facility.getFileUrl() != null) {
                s3Service.deleteS3Object(facility.getFileUrl());
            }
            S3FileUrlResponseDto files = upload(multipartFileList);
            facility.changeFiles(files.fileUrl(), files.thumbnailFileUrl());
        }
    }

    /**
     * 시설 삭제 (관리자). 오늘 이후 예약이 남아 있으면 삭제할 수 없고, 지난/취소된 예약 내역은 함께 삭제한다.
     */
    @Transactional
    public void deleteFacility(Long facilityId) {
        SecurityContextHolderUtil.checkAdmin();

        Facility facility = findFacility(facilityId);
        if (reservationRepository.existsByFacilityIdAndStatusAndReservationDateGreaterThanEqual(
            facilityId, ReservationStatus.RESERVED, LocalDate.now(clock))) {
            throw new ConflictException("예정된 예약이 있는 시설은 삭제할 수 없습니다. 예약을 먼저 취소해 주세요.");
        }

        if (facility.getFileUrl() != null) {
            s3Service.deleteS3Object(facility.getFileUrl());
        }
        reservationRepository.deleteAllByFacilityId(facilityId);
        facilityRepository.delete(facilityRepository.getReferenceById(facilityId));
    }

    private Facility findFacility(Long facilityId) {
        return facilityRepository.findById(facilityId)
            .orElseThrow(() -> new DataNotFoundException("존재하지 않는 시설입니다."));
    }

    private void validate(FacilityRequest request) {
        if (!request.openTime().isBefore(request.closeTime())) {
            throw new BadRequestException("운영 종료 시간은 시작 시간보다 늦어야 합니다.");
        }

        if (!Boolean.TRUE.equals(request.reservable())) {
            return;
        }

        Integer unit = request.reservationUnitMinutes();
        if (unit == null) {
            throw new BadRequestException("예약 가능한 시설은 예약 단위(reservationUnitMinutes)가 필요합니다.");
        }

        long operatingMinutes = Duration.between(request.openTime(), request.closeTime()).toMinutes();
        if (unit > operatingMinutes) {
            throw new BadRequestException("예약 단위가 운영 시간보다 깁니다.");
        }

        Integer max = request.maxReservationMinutes();
        if (max != null && (max < unit || max % unit != 0)) {
            throw new BadRequestException("최대 예약 시간은 예약 단위의 배수여야 합니다.");
        }
    }

    private S3FileUrlResponseDto upload(List<MultipartFile> multipartFileList) {
        if (multipartFileList == null || multipartFileList.isEmpty()) {
            return null;
        }
        if (multipartFileList.size() > MAX_FILE_COUNT) {
            throw new BadRequestException("이미지는 최대 " + MAX_FILE_COUNT + "개까지 등록할 수 있습니다.");
        }
        return s3Service.uploadFiles(FileType.FACILITY, multipartFileList);
    }

    private String toFullUrl(String key) {
        if (key == null) {
            return null;
        }
        return "https://s3." + s3ConfigProperties.getRegion() + ".amazonaws.com/" + s3ConfigProperties.getBucketName() + "/" + key;
    }

    /**
     * 예약 불가 시설은 예약 설정을 저장하지 않는다
     */
    private record ReservationSetting(Integer unitMinutes, Integer maxMinutes, Integer seatCount) {

        static ReservationSetting of(FacilityRequest request) {
            if (!Boolean.TRUE.equals(request.reservable())) {
                return new ReservationSetting(null, null, null);
            }
            Integer unit = request.reservationUnitMinutes();
            Integer max = request.maxReservationMinutes() != null ? request.maxReservationMinutes() : unit;
            return new ReservationSetting(unit, max, request.seatCount());
        }
    }
}
