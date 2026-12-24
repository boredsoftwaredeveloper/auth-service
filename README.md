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

Requires Java 21. Shared code comes from `common-lib` (GitHub Packages, version in `gradle.properties`); bump PRs are
opened automatically on each common-lib release. Locally, set `gpr.user` / `gpr.key` or run `publishToMavenLocal` in common-lib.

## Code quality

- **SonarQube Cloud** analyses `master` and every pull request automatically (Automatic Analysis, through its GitHub app).
  The `SonarCloud Code Analysis` check is required on `master`, so a failing quality gate blocks the merge.
  Test coverage is enforced in CI by the JaCoCo gate (90%) inside `./gradlew check`, not by Sonar.
- **CodeRabbit** reviews pull requests using the organization's central config in
  [boredsoftwaredeveloper/coderabbit](https://github.com/boredsoftwaredeveloper/coderabbit).

## Layout

```
src/main/java/dev/bored/auth/        application + config
src/test/java/dev/bored/auth/        tests
.github/workflows/ci.yml             build + test on every push and pull request
Dockerfile                           multi-stage image, port 8083
```
