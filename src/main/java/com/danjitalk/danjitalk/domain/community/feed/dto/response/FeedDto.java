package com.danjitalk.danjitalk.domain.community.feed.dto.response;

import com.danjitalk.danjitalk.domain.community.feed.enums.FeedType;

import java.time.LocalDateTime;

public record FeedDto(
        Long feedId,
        Long memberId,
        String nickName,
        FeedType feedType,
        String title,
        String contents,
        LocalDateTime localDateTime,
        Integer viewCount,
        Integer reactionCount,
        Integer commentCount,
        Integer bookmarkCount,
        String thumbnailFileUrl,
        Boolean isReacted
) {
}
