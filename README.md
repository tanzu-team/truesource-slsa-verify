# Broadcom TrueSource SLSA Provenance Verification Action

A GitHub Action that scans project dependencies written to `target/deps` (Maven) or `build/deps` (Gradle), downloads the corresponding Sigstore SLSA v1 attestation bundles (`<artifact>.jar.attestation.sigstore.json`) from Broadcom's Artifactory repositories, and cryptographically verifies every bundle against the Broadcom Build Factory public key:

```text
https://storage.googleapis.com/tanzu-signing-bucket/build-factory/public-key.pem
```

## How Verification Works

For every dependency JAR discovered in `target/deps` or `build/deps` (skipping `-sources.jar` and `-javadoc.jar`):

1. **Resolve Maven coordinates (`groupId:artifactId:version`)** using layered strategies:
   - Maven repository directory layout inside the deps directory (if copied with `-DuseRepositoryLayout=true`)
   - Embedded `META-INF/maven/<groupId>/<artifactId>/pom.properties` inside the JAR
   - Local Maven (`~/.m2/repository`) and Gradle (`~/.gradle/caches/modules-2/files-2.1`) caches (matching by SHA-256)
   - JFrog Artifactory checksum/artifact search API fallback
2. **Download `<jar>.attestation.sigstore.json`** from the configured Broadcom repositories (defaulting to `spring-enterprise` and `tanzu-spring-dependencies`).
3. **Cryptographically verify in pure Python (`cryptography`)**:
   - Verifies the DSSE v1 Pre-Authentication Encoding (PAE) ECDSA signature against the Broadcom Build Factory PEM public key
   - Verifies the decoded in-toto Statement has `predicateType == https://slsa.dev/provenance/v1`
   - Verifies the local JAR's SHA-256 digest matches an attested `subject[].digest.sha256`
4. **Report & Enforce**:
   - **Verified Broadcom artifact**: passes and logs repository + SLSA builder ID.
   - **Invalid signature, digest mismatch, malformed bundle, or auth failure**: **fails the workflow immediately**.
   - **Artifact not found in Broadcom repositories**: emits a warning by default (set `fail-on-missing: 'true'` to enforce strict failure on unattested dependencies).
   - Writes a Markdown summary table to `$GITHUB_STEP_SUMMARY` and a JSON report to `slsa-verification-report.json`.

---

## Usage

### Maven Project

Populate `target/deps` before invoking this action (adding `-DuseRepositoryLayout=true` is optional, as both flat and repository layouts are supported):

```yaml
jobs:
  verify-deps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'

      - name: Copy Maven dependencies
        run: mvn -B dependency:copy-dependencies -DoutputDirectory=target/deps -DuseRepositoryLayout=true

      - name: Verify Broadcom TrueSource SLSA Provenance
        uses: <your-org>/truesource-slsa-verify@main
        with:
          registry-username: ${{ secrets.BROADCOM_EMAIL }}
          registry-token: ${{ secrets.BROADCOM_REGISTRY_TOKEN }}
```

### Gradle Project

Add a task to copy runtime dependencies into `build/deps`:

**`build.gradle.kts` (Kotlin DSL):**
```kotlin
tasks.register<Copy>("copyDeps") {
    from(configurations.runtimeClasspath)
    into(layout.buildDirectory.dir("deps"))
}
```

**`build.gradle` (Groovy DSL):**
```groovy
tasks.register('copyDeps', Copy) {
    from configurations.runtimeClasspath
    into layout.buildDirectory.dir('deps')
}
```

**Workflow:**
```yaml
jobs:
  verify-deps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'

      - name: Copy Gradle dependencies
        run: ./gradlew copyDeps

      - name: Verify Broadcom TrueSource SLSA Provenance
        uses: <your-org>/truesource-slsa-verify@main
        with:
          registry-username: ${{ secrets.BROADCOM_EMAIL }}
          registry-token: ${{ secrets.BROADCOM_REGISTRY_TOKEN }}
```

### Tanzu Platform (`tanzu-maven`) or Internal Mirror

Override `repository-urls` if you use the bundled `tanzu-maven` repository or an internal Artifactory/Nexus proxy:

```yaml
- name: Verify Broadcom TrueSource SLSA Provenance
  uses: <your-org>/truesource-slsa-verify@main
  with:
    repository-urls: https://packages.broadcom.com/artifactory/tanzu-maven
    registry-username: ${{ secrets.BROADCOM_EMAIL }}
    registry-token: ${{ secrets.BROADCOM_REGISTRY_TOKEN }}
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `deps-dir` | *(auto-detects `target/deps`, `build/deps`)* | Dependency directory (or comma/newline-separated paths) to scan for `.jar` files. |
| `repository-urls` | `spring-enterprise` & `tanzu-spring-dependencies` | Comma or newline-separated Artifactory/Maven repository base URLs. |
| `registry-username` | `''` | Broadcom Support Portal email address (used with `registry-token` for HTTP Basic Auth). |
| `registry-token` | `''` | Broadcom Registry Token (used with `registry-username` for Basic Auth, or as a Bearer token if `registry-username` is omitted). |
| `public-key-url` | `https://storage.googleapis.com/tanzu-signing-bucket/build-factory/public-key.pem` | URL of the Broadcom Build Factory PEM public key. |
| `public-key-path` | `''` | Local path to a PEM public key file (overrides `public-key-url`). |
| `predicate-type` | `https://slsa.dev/provenance/v1` | Expected in-toto SLSA `predicateType`. |
| `fail-on-missing` | `'false'` | Fail if any dependency has no attestation in the configured repositories. Cryptographic failures always fail. |
| `ignore-patterns` | `''` | Comma/newline-separated glob patterns (filename or `groupId:artifactId:version`) to skip. |
| `attestations-dir` | `''` | Optional directory to save downloaded `.attestation.sigstore.json` files. |
| `report-path` | `slsa-verification-report.json` | Path to write the JSON verification report. |
| `max-workers` | `'8'` | Maximum concurrent download/verification workers. |
| `python-version` | `'3.12'` | Python version to use. |

## Outputs

| Output | Description |
| --- | --- |
| `verified-count` | Number of dependencies whose SLSA provenance passed verification. |
| `warning-count` | Number of dependencies not found in Broadcom repositories or missing attestations. |
| `failed-count` | Number of dependencies that failed verification. |
| `total-count` | Total number of dependency JARs scanned. |
| `report-path` | Path to the generated JSON verification report. |
