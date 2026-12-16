package com.danjitalk.danjitalk.application.community.feed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.danjitalk.danjitalk.common.exception.ForbiddenException;
import com.danjitalk.danjitalk.domain.apartment.entity.Apartment;
import com.danjitalk.danjitalk.domain.community.feed.dto.request.CreateFeedRequestDto;
import com.danjitalk.danjitalk.domain.community.feed.dto.response.FeedDto;
import com.danjitalk.danjitalk.domain.community.feed.dto.response.FeedListDto;
import com.danjitalk.danjitalk.domain.community.feed.enums.FeedSortType;
import com.danjitalk.danjitalk.domain.community.feed.enums.FeedType;
import com.danjitalk.danjitalk.domain.user.member.entity.SystemUser;
import com.danjitalk.danjitalk.domain.user.member.enums.Role;
import com.danjitalk.danjitalk.infrastructure.repository.apartment.ApartmentRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.MemberRepository;
import com.danjitalk.danjitalk.infrastructure.repository.user.member.SystemUserRepository;
import com.danjitalk.danjitalk.support.TestAuth;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@Transactional
class FeedServiceNoticeTest {

    @Autowired private FeedService feedService;
    @Autowired private ApartmentRepository apartmentRepository;
    @Autowired private MemberRepository memberRepository;
    @Autowired private SystemUserRepository systemUserRepository;

    private Apartment apartment;
    private SystemUser user;
    private SystemUser admin;

    @BeforeEach
    void setUp() {
        apartment = apartmentRepository.save(Apartment.builder().name("테스트 아파트").build());
        user = TestAuth.createUser(memberRepository, systemUserRepository, "user@test.com", Role.USER);
        admin = TestAuth.createUser(memberRepository, systemUserRepository, "admin@test.com", Role.ADMIN);
    }

    @AfterEach
    void tearDown() {
        TestAuth.clear();
    }

    @Test
    void 일반_사용자는_공지사항을_작성할_수_없다() {
        TestAuth.login(user);

        assertThatThrownBy(() -> feedService.save(request(FeedType.NOTICE, "공지"), null))
            .isInstanceOf(ForbiddenException.class);
    }

    @Test
    void 관리자는_공지사항을_작성할_수_있다() {
        TestAuth.login(admin);

        assertThat(feedService.save(request(FeedType.NOTICE, "공지"), null).feedType()).isEqualTo(FeedType.NOTICE);
    }

    @Test
    void 게시글_목록을_feedType_으로_필터링한다() {
        TestAuth.login(admin);
        feedService.save(request(FeedType.NOTICE, "공지"), null);
        TestAuth.login(user);
        feedService.save(request(FeedType.FEED, "일반글1"), null);
        feedService.save(request(FeedType.FEED, "일반글2"), null);

        FeedListDto notices = feedService.getFeedList(apartment.getId(), null, FeedSortType.ALL, FeedType.NOTICE);
        FeedListDto feeds = feedService.getFeedList(apartment.getId(), null, FeedSortType.ALL, FeedType.FEED);
        FeedListDto all = feedService.getFeedList(apartment.getId(), null, FeedSortType.ALL, null);

        assertThat(notices.feedDtoList()).extracting(FeedDto::title).containsExactly("공지");
        assertThat(notices.feedDtoList()).extracting(FeedDto::feedType).containsOnly(FeedType.NOTICE);
        assertThat(feeds.feedDtoList()).hasSize(2).extracting(FeedDto::feedType).containsOnly(FeedType.FEED);
        assertThat(all.feedDtoList()).hasSize(3);
    }

    private CreateFeedRequestDto request(FeedType feedType, String title) {
        return new CreateFeedRequestDto(title, "내용", feedType, apartment.getId());
    }
}
