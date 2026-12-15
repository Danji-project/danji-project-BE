#!/bin/bash
# 사용법: ./deploy.sh <이미지:태그>
#   GitHub Actions 가 <DOCKER_USERNAME>/<DOCKER_REPOSITORY>:<커밋 SHA> 를 넘겨준다.
#   롤백: ./deploy.sh <DOCKER_USERNAME>/<DOCKER_REPOSITORY>:<이전 커밋 SHA>
set -euo pipefail

IMAGE="${1:?사용법: ./deploy.sh <이미지:태그>}"
NAME=danjitalk
ENV_FILE="$HOME/danjitalk.env"

[ -f "$ENV_FILE" ] || { echo "환경변수 파일이 없습니다: $ENV_FILE" >&2; exit 1; }

echo "[deploy] pull $IMAGE"
docker pull "$IMAGE"

echo "[deploy] 기존 컨테이너 교체"
docker stop "$NAME" 2>/dev/null || true
docker rm   "$NAME" 2>/dev/null || true

docker run -d \
  --name "$NAME" \
  --restart unless-stopped \
  -p 8080:8080 \
  --env-file "$ENV_FILE" \
  -e TZ=Asia/Seoul \
  -e JAVA_TOOL_OPTIONS="-Xms256m -Xmx512m -XX:MaxMetaspaceSize=192m" \
  --log-opt max-size=20m --log-opt max-file=3 \
  "$IMAGE"

echo "[deploy] 사용하지 않는 이미지 정리"
docker image prune -af --filter "until=72h" >/dev/null || true

echo "[deploy] 완료: $(docker ps --filter name=$NAME --format '{{.Image}} {{.Status}}')"
