# Security Policy

`auth-service` is the identity provider for the boredsoftwaredeveloper services. It issues the tokens every other
service trusts, so security reports are taken seriously.

## Supported versions

Only the latest commit on `master` (the version deployed to production) is supported. There are no maintained
release branches.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub: open the **Security** tab of this repository and choose
**Report a vulnerability** (private vulnerability reporting is enabled).

Include what you found, how to reproduce it, and the impact you expect. You can expect an acknowledgement within a
few days, and an update once the report has been assessed. Accepted reports are fixed on `master` and disclosed after
the fix is deployed; declined reports get an explanation.

## Scope

Anything that could compromise accounts, sessions or tokens: authentication and authorization bypass, token
forgery or leakage, injection, and exposure of secrets or personal data.

## Automated checks on this repository

Secret scanning with push protection, Dependabot alerts and security updates, CodeQL analysis, and SonarQube Cloud
analysis are enabled. Never commit secrets: signing keys, client secrets and database credentials live in GCP
Secret Manager only.
