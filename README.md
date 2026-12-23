# auth-service

Identity provider for the boredsoftwaredeveloper services. It will issue the JWTs (access and refresh tokens) that
`api-gateway` relays and that `profile-service` and `stream-service` validate.

Status: scaffold. It starts, exposes `/actuator/health`, and has a placeholder security config. The Spring
Authorization Server setup, user accounts and login pages follow in later phases.

## Run

```bash
./gradlew bootRun          # http://localhost:8083/actuator/health
./gradlew clean check      # tests + JaCoCo coverage gate (90%)
```

Requires Java 21.

## Code quality (SonarQube / SonarQube Cloud)

The build is Sonar-ready: the `org.sonarqube` plugin is applied and the JaCoCo XML report is wired in.

```bash
export SONAR_TOKEN=<your token>
./gradlew clean test jacocoTestReport sonar
# self-hosted server: add -Dsonar.host.url=http://localhost:9000
```

Edit `sonar.projectKey` and `sonar.organization` in `build.gradle` to match the project you create in Sonar.

## Layout

```
src/main/java/dev/bored/auth/        application + config
src/test/java/dev/bored/auth/        tests
.github/workflows/ci.yml             build + test on every push and pull request
Dockerfile                           multi-stage image, port 8083
```
