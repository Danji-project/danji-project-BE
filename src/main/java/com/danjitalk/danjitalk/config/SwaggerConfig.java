package com.danjitalk.danjitalk.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.ObjectSchema;
import io.swagger.v3.oas.models.media.StringSchema;
import io.swagger.v3.oas.models.parameters.RequestBody;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.responses.ApiResponses;
import io.swagger.v3.oas.models.servers.Server;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Swagger(OpenAPI) 설정
 * - UI: /swagger-ui.html, 문서(JSON): /v3/api-docs
 * - on/off: 환경변수 SWAGGER_ENABLED (기본 true)
 */
@Configuration
public class SwaggerConfig {

    private static final String AUTH_TAG = "인증";

    @Bean
    public OpenAPI openAPI() {
        return new OpenAPI()
            .info(new Info()
                .title("단지톡(DanjiTalk) API")
                .version("v1")
                .description("""
                    아파트 단지 커뮤니티 단지톡 백엔드 API

                    인증: JWT 를 쿠키(access, refresh)로 주고받는다.
                    로그인이 필요한 API 는 먼저 [인증] POST /api/login 을 호출하면 브라우저에 쿠키가 저장되어 이후 요청에 함께 전송된다.
                    """))
            // 상대 경로로 두어 Nginx(HTTPS) 뒤에서도 현재 접속한 주소로 요청하게 한다
            .addServersItem(new Server().url("/"))
            // 로그인/로그아웃은 컨트롤러가 아닌 Security 필터에서 처리하므로 문서에 직접 추가한다
            .path("/api/login", new PathItem().post(loginOperation()))
            .path("/api/logout", new PathItem().post(logoutOperation()));
    }

    /**
     * JwtAuthenticationFilter 가 처리하는 이메일 로그인
     */
    private Operation loginOperation() {
        ObjectSchema body = new ObjectSchema();
        body.addProperty("loginId", new StringSchema().example("user@example.com"));
        body.addProperty("password", new StringSchema().example("password1234!"));
        body.addRequiredItem("loginId");
        body.addRequiredItem("password");

        return new Operation()
            .addTagsItem(AUTH_TAG)
            .summary("이메일 로그인")
            .description("성공 시 access, refresh 토큰을 쿠키로 발급한다.")
            .requestBody(new RequestBody()
                .required(true)
                .content(new Content().addMediaType("application/json", new MediaType().schema(body))))
            .responses(new ApiResponses()
                .addApiResponse("200", new ApiResponse().description("로그인 성공 (Set-Cookie: access, refresh)"))
                .addApiResponse("400", new ApiResponse().description("아이디 또는 비밀번호 불일치")));
    }

    /**
     * Spring Security logout 이 처리하는 로그아웃
     */
    private Operation logoutOperation() {
        return new Operation()
            .addTagsItem(AUTH_TAG)
            .summary("로그아웃")
            .description("access, refresh 쿠키를 삭제한다.")
            .responses(new ApiResponses()
                .addApiResponse("200", new ApiResponse().description("로그아웃 성공")));
    }
}
