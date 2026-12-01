"""Unit and end-to-end tests for verify_provenance.py."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify_provenance as vp  # noqa: E402


def generate_ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_pem


def create_jar(
    dest: Path,
    content: bytes = b"dummy class bytes",
    pom_properties: dict[tuple[str, str], str] | None = None,
) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("com/example/Main.class", content)
        if pom_properties:
            for (group_id, artifact_id), version in pom_properties.items():
                props_body = (
                    f"groupId={group_id}\n"
                    f"artifactId={artifact_id}\n"
                    f"version={version}\n"
                )
                zf.writestr(
                    f"META-INF/maven/{group_id}/{artifact_id}/pom.properties",
                    props_body,
                )
    return vp.calculate_sha256(dest)


def create_signed_sigstore_bundle(
    private_key: ec.EllipticCurvePrivateKey,
    subject_name: str,
    sha256_hex: str,
    predicate_type: str = vp.DEFAULT_PREDICATE_TYPE,
    builder_id: str = "https://broadcom.com/build-factory/slsa/v1",
) -> dict:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": sha256_hex},
            }
        ],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {
                "buildType": "https://broadcom.com/build-factory/maven/v1",
            },
            "runDetails": {
                "builder": {"id": builder_id},
            },
        },
    }
    payload_bytes = json.dumps(statement, separators=(",", ":")).encode("utf-8")
    pae = vp.dsse_pae(vp.IN_TOTO_PAYLOAD_TYPE, payload_bytes)
    sig_bytes = private_key.sign(pae, ec.ECDSA(hashes.SHA256()))

    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "publicKey": {"hint": "build-factory-key"},
        },
        "dsseEnvelope": {
            "payloadType": vp.IN_TOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [
                {
                    "sig": base64.b64encode(sig_bytes).decode("ascii"),
                }
            ],
        },
    }


class MockArtifactoryServer:
    """In-process HTTP server simulating Broadcom Artifactory repositories."""

    def __init__(
        self,
        required_bearer: str | None = None,
        required_basic: tuple[str, str] | None = None,
    ) -> None:
        self.required_bearer = required_bearer
        self.required_basic = required_basic
        self.files: dict[str, bytes] = {}
        self.sha256_index: dict[str, list[str]] = {}
        self._server = self._make_server()
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/artifactory"

    def add_artifact(
        self,
        repo: str,
        maven_path: str,
        jar_bytes: bytes,
        bundle: dict | None = None,
    ) -> None:
        jar_url_path = f"/artifactory/{repo}/{maven_path}"
        self.files[jar_url_path] = jar_bytes
        digest = hashlib_sha256(jar_bytes)
        self.sha256_index.setdefault(digest, []).append(f"{repo}/{maven_path}")
        if bundle is not None:
            att_url_path = f"{jar_url_path}{vp.ATTESTATION_SUFFIX}"
            self.files[att_url_path] = json.dumps(bundle).encode("utf-8")

    def _make_server(self) -> ThreadingHTTPServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization", "")
                if outer.required_basic is not None:
                    expected_raw = f"{outer.required_basic[0]}:{outer.required_basic[1]}".encode(
                        "utf-8"
                    )
                    expected = f"Basic {base64.b64encode(expected_raw).decode('ascii')}"
                    if auth == expected:
                        return True
                    self.send_response(401)
                    self.end_headers()
                    return False
                if outer.required_bearer is not None:
                    if auth == f"Bearer {outer.required_bearer}":
                        return True
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def do_HEAD(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                if parsed.path in outer.files:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(outer.files[parsed.path])))
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                if parsed.path == "/artifactory/api/search/checksum":
                    qs = parse_qs(parsed.query)
                    sha = qs.get("sha256", [""])[0]
                    repos = set(qs.get("repos", [""])[0].split(","))
                    results = []
                    for storage_rel in outer.sha256_index.get(sha, []):
                        repo_key = storage_rel.split("/", 1)[0]
                        if not repos or repo_key in repos:
                            results.append(
                                {"uri": f"{outer.base_url}/api/storage/{storage_rel}"}
                            )
                    body = json.dumps({"results": results}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                data = outer.files.get(parsed.path)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def __enter__(self) -> "MockArtifactoryServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._server.shutdown()
        self._server.server_close()


def hashlib_sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


class SigstoreCryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.priv, self.pub_pem = generate_ec_keypair()
        self.pub_key = vp.parse_pem_public_key(self.pub_pem)
        self.sample_sha = "a" * 64

    def test_valid_sigstore_bundle_passes(self) -> None:
        bundle = create_signed_sigstore_bundle(
            self.priv, "spring-boot-amqp-4.2.0-RC1.jar", self.sample_sha
        )
        meta = vp.verify_sigstore_bundle(bundle, self.sample_sha, self.pub_key)
        self.assertEqual(meta["builder_id"], "https://broadcom.com/build-factory/slsa/v1")
        self.assertEqual(meta["predicate_type"], vp.DEFAULT_PREDICATE_TYPE)

    def test_wrong_public_key_fails(self) -> None:
        attacker_priv, _ = generate_ec_keypair()
        bundle = create_signed_sigstore_bundle(
            attacker_priv, "spring-boot-amqp-4.2.0-RC1.jar", self.sample_sha
        )
        with self.assertRaises(vp.VerificationError) as ctx:
            vp.verify_sigstore_bundle(bundle, self.sample_sha, self.pub_key)
        self.assertIn("signature verification failed", str(ctx.exception).lower())

    def test_digest_mismatch_fails(self) -> None:
        bundle = create_signed_sigstore_bundle(
            self.priv, "spring-boot-amqp-4.2.0-RC1.jar", self.sample_sha
        )
        with self.assertRaises(vp.VerificationError) as ctx:
            vp.verify_sigstore_bundle(bundle, "b" * 64, self.pub_key)
        self.assertIn("digest mismatch", str(ctx.exception).lower())

    def test_wrong_predicate_type_fails(self) -> None:
        bundle = create_signed_sigstore_bundle(
            self.priv,
            "spring-boot-amqp-4.2.0-RC1.jar",
            self.sample_sha,
            predicate_type="https://spdx.dev/Document",
        )
        with self.assertRaises(vp.VerificationError) as ctx:
            vp.verify_sigstore_bundle(bundle, self.sample_sha, self.pub_key)
        self.assertIn("predicateType", str(ctx.exception))

    def test_tampered_payload_fails(self) -> None:
        bundle = create_signed_sigstore_bundle(
            self.priv, "spring-boot-amqp-4.2.0-RC1.jar", self.sample_sha
        )
        # Swap payload without re-signing
        tampered_stmt = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        tampered_stmt["subject"][0]["digest"]["sha256"] = "c" * 64
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(
            json.dumps(tampered_stmt).encode("utf-8")
        ).decode("ascii")
        with self.assertRaises(vp.VerificationError):
            vp.verify_sigstore_bundle(bundle, "c" * 64, self.pub_key)

    def test_parse_real_broadcom_public_key_format(self) -> None:
        broadcom_pub_pem = (
            b"-----BEGIN PUBLIC KEY-----\n"
            b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpBqTdWvcId7hGypdObhAK7AQ7mYV\n"
            b"j+BwOdY8XcxithmjZmKyvQm2V0mBw4Zs2zpJxNu2FHNndUK/ZXdhYSwgbw==\n"
            b"-----END PUBLIC KEY-----\n"
        )
        key = vp.parse_pem_public_key(broadcom_pub_pem)
        self.assertIsInstance(key, ec.EllipticCurvePublicKey)
        self.assertEqual(key.curve.key_size, 256)


class CoordinateResolutionTests(unittest.TestCase):
    def test_repo_layout_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            deps = Path(tmp) / "target" / "deps"
            jar = (
                deps
                / "org"
                / "springframework"
                / "boot"
                / "spring-boot-amqp"
                / "4.2.0-RC1"
                / "spring-boot-amqp-4.2.0-RC1.jar"
            )
            create_jar(jar)
            coords = vp.resolve_coords_from_repo_layout(jar, deps)
            self.assertIsNotNone(coords)
            self.assertEqual(coords.gav, "org.springframework.boot:spring-boot-amqp:4.2.0-RC1")
            self.assertEqual(
                coords.maven_path,
                "org/springframework/boot/spring-boot-amqp/4.2.0-RC1/spring-boot-amqp-4.2.0-RC1.jar",
            )

    def test_pom_properties_resolution_including_shaded_jar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            deps = Path(tmp) / "target" / "deps"
            jar = deps / "jackson-databind-2.18.2.jar"
            create_jar(
                jar,
                pom_properties={
                    ("com.embedded.shaded", "other-lib"): "1.0.0",
                    ("com.fasterxml.jackson.core", "jackson-databind"): "2.18.2",
                },
            )
            coords = vp.resolve_coords_from_jar_pom_properties(jar)
            self.assertIsNotNone(coords)
            self.assertEqual(coords.gav, "com.fasterxml.jackson.core:jackson-databind:2.18.2")

    def test_gradle_and_maven_local_cache_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gradle_cache = tmp_path / "gradle-cache"
            maven_repo = tmp_path / "m2"

            # Gradle-built JAR with NO pom.properties
            gradle_cached_jar = (
                gradle_cache
                / "org.springframework.boot"
                / "spring-boot-amqp"
                / "4.2.0-RC1"
                / "abc123hash"
                / "spring-boot-amqp-4.2.0-RC1.jar"
            )
            sha_gradle = create_jar(gradle_cached_jar, content=b"spring-boot-amqp-bytes")

            maven_cached_jar = (
                maven_repo
                / "org"
                / "slf4j"
                / "slf4j-api"
                / "2.0.16"
                / "slf4j-api-2.0.16.jar"
            )
            sha_maven = create_jar(maven_cached_jar, content=b"slf4j-bytes")

            idx = vp.LocalCacheIndex(maven_repo=maven_repo, gradle_cache=gradle_cache)
            c1 = idx.lookup("spring-boot-amqp-4.2.0-RC1.jar", sha_gradle)
            self.assertIsNotNone(c1)
            self.assertEqual(c1.gav, "org.springframework.boot:spring-boot-amqp:4.2.0-RC1")
            self.assertEqual(c1.resolution_source, "gradle-cache")

            c2 = idx.lookup("slf4j-api-2.0.16.jar", sha_maven)
            self.assertIsNotNone(c2)
            self.assertEqual(c2.gav, "org.slf4j:slf4j-api:2.0.16")
            self.assertEqual(c2.resolution_source, "maven-cache")


class EndToEndWorkflowTests(unittest.TestCase):
    def test_mixed_verified_and_non_broadcom_deps_with_mock_artifactory(self) -> None:
        priv, pub_pem = generate_ec_keypair()

        with tempfile.TemporaryDirectory() as tmp, MockArtifactoryServer(
            required_bearer="secret-token"
        ) as server:
            tmp_path = Path(tmp)
            pub_key_file = tmp_path / "public-key.pem"
            pub_key_file.write_bytes(pub_pem)

            deps_dir = tmp_path / "build" / "deps"
            gradle_cache = tmp_path / "gradle-cache"
            att_dir = tmp_path / "downloaded-attestations"
            report_file = tmp_path / "report.json"
            gha_output = tmp_path / "gha_output.txt"
            gha_summary = tmp_path / "gha_summary.md"

            # 1. Broadcom Spring Boot JAR (no pom.properties, resolved via Gradle cache)
            sb_jar = deps_dir / "spring-boot-amqp-4.2.0-RC1.jar"
            sb_sha = create_jar(sb_jar, content=b"spring-boot-amqp-4.2.0-RC1")
            sb_cached = (
                gradle_cache
                / "org.springframework.boot"
                / "spring-boot-amqp"
                / "4.2.0-RC1"
                / "deadbeef"
                / "spring-boot-amqp-4.2.0-RC1.jar"
            )
            sb_cached.parent.mkdir(parents=True, exist_ok=True)
            sb_cached.write_bytes(sb_jar.read_bytes())
            sb_bundle = create_signed_sigstore_bundle(
                priv, "spring-boot-amqp-4.2.0-RC1.jar", sb_sha
            )
            server.add_artifact(
                "spring-enterprise",
                "org/springframework/boot/spring-boot-amqp/4.2.0-RC1/spring-boot-amqp-4.2.0-RC1.jar",
                sb_jar.read_bytes(),
                bundle=sb_bundle,
            )

            # 2. Broadcom transitive dependency (resolved via Artifactory checksum search!)
            dep_jar = deps_dir / "commons-codec-1.17.1.jar"
            dep_sha = create_jar(dep_jar, content=b"commons-codec-1.17.1")
            dep_bundle = create_signed_sigstore_bundle(
                priv, "commons-codec-1.17.1.jar", dep_sha
            )
            server.add_artifact(
                "tanzu-spring-dependencies",
                "commons-codec/commons-codec/1.17.1/commons-codec-1.17.1.jar",
                dep_jar.read_bytes(),
                bundle=dep_bundle,
            )

            # 3. Third-party / non-Broadcom JAR (has pom.properties, 404 on Broadcom)
            third_jar = deps_dir / "my-internal-lib-1.0.0.jar"
            create_jar(
                third_jar,
                content=b"internal-lib",
                pom_properties={("com.acme", "my-internal-lib"): "1.0.0"},
            )

            # 4. Broadcom-hosted JAR whose .attestation.sigstore.json is missing
            no_att_jar = deps_dir / "legacy-helper-1.0.0.jar"
            create_jar(
                no_att_jar,
                content=b"legacy-helper",
                pom_properties={("com.broadcom.legacy", "legacy-helper"): "1.0.0"},
            )
            server.add_artifact(
                "spring-enterprise",
                "com/broadcom/legacy/legacy-helper/1.0.0/legacy-helper-1.0.0.jar",
                no_att_jar.read_bytes(),
                bundle=None,
            )

            # 5. Auxiliary javadoc jar (should be skipped automatically)
            create_jar(deps_dir / "spring-boot-amqp-4.2.0-RC1-javadoc.jar", content=b"docs")

            repos = f"{server.base_url}/spring-enterprise,{server.base_url}/tanzu-spring-dependencies"
            old_env = dict(os.environ)
            try:
                os.environ["BROADCOM_REGISTRY_TOKEN"] = "secret-token"
                os.environ["GITHUB_OUTPUT"] = str(gha_output)
                os.environ["GITHUB_STEP_SUMMARY"] = str(gha_summary)

                rc = vp.main(
                    [
                        "--deps-dir",
                        str(deps_dir),
                        "--repository-urls",
                        repos,
                        "--public-key-path",
                        str(pub_key_file),
                        "--gradle-cache",
                        str(gradle_cache),
                        "--maven-repo",
                        str(tmp_path / "empty-m2"),
                        "--attestations-dir",
                        str(att_dir),
                        "--report-path",
                        str(report_file),
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)

            self.assertEqual(rc, 0)
            report = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total"], 4)
            self.assertEqual(report["summary"]["verified"], 2)
            self.assertEqual(report["summary"]["warnings"], 2)
            self.assertEqual(report["summary"]["failed"], 0)

            by_name = {r["filename"]: r for r in report["results"]}
            self.assertEqual(by_name["spring-boot-amqp-4.2.0-RC1.jar"]["status"], "VERIFIED")
            self.assertEqual(by_name["commons-codec-1.17.1.jar"]["status"], "VERIFIED")
            self.assertEqual(
                by_name["commons-codec-1.17.1.jar"]["coords"]["resolution_source"],
                "artifactory-search",
            )
            self.assertEqual(
                by_name["my-internal-lib-1.0.0.jar"]["warning_category"],
                "not_in_broadcom_repo",
            )
            self.assertEqual(
                by_name["legacy-helper-1.0.0.jar"]["warning_category"],
                "missing_attestation",
            )
            self.assertTrue(
                (
                    att_dir
                    / "org/springframework/boot/spring-boot-amqp/4.2.0-RC1/spring-boot-amqp-4.2.0-RC1.jar.attestation.sigstore.json"
                ).is_file()
            )
            self.assertIn("verified-count=2", gha_output.read_text(encoding="utf-8"))
            self.assertIn("TrueSource SLSA Provenance Verification", gha_summary.read_text(encoding="utf-8"))

            # Re-run with --fail-on-missing -> should fail (exit 1)
            old_env = dict(os.environ)
            try:
                os.environ["BROADCOM_REGISTRY_TOKEN"] = "secret-token"
                rc_strict = vp.main(
                    [
                        "--deps-dir",
                        str(deps_dir),
                        "--repository-urls",
                        repos,
                        "--public-key-path",
                        str(pub_key_file),
                        "--gradle-cache",
                        str(gradle_cache),
                        "--maven-repo",
                        str(tmp_path / "empty-m2"),
                        "--fail-on-missing",
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)
            self.assertEqual(rc_strict, 1)

            # Re-run with --fail-on-missing + --ignore-patterns for the 2 non-attested jars -> should pass!
            old_env = dict(os.environ)
            try:
                os.environ["BROADCOM_REGISTRY_TOKEN"] = "secret-token"
                rc_ignored = vp.main(
                    [
                        "--deps-dir",
                        str(deps_dir),
                        "--repository-urls",
                        repos,
                        "--public-key-path",
                        str(pub_key_file),
                        "--gradle-cache",
                        str(gradle_cache),
                        "--maven-repo",
                        str(tmp_path / "empty-m2"),
                        "--fail-on-missing",
                        "--ignore-patterns",
                        "com.acme:*,legacy-helper-*.jar",
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)
            self.assertEqual(rc_ignored, 0)

    def test_tampered_broadcom_jar_fails_hard(self) -> None:
        priv, pub_pem = generate_ec_keypair()

        with tempfile.TemporaryDirectory() as tmp, MockArtifactoryServer() as server:
            tmp_path = Path(tmp)
            pub_key_file = tmp_path / "public-key.pem"
            pub_key_file.write_bytes(pub_pem)

            deps_dir = tmp_path / "target" / "deps"
            jar = deps_dir / "spring-core-6.2.1.jar"
            real_sha = create_jar(
                jar,
                content=b"legitimate-bytes",
                pom_properties={("org.springframework", "spring-core"): "6.2.1"},
            )
            bundle = create_signed_sigstore_bundle(priv, "spring-core-6.2.1.jar", real_sha)
            server.add_artifact(
                "spring-enterprise",
                "org/springframework/spring-core/6.2.1/spring-core-6.2.1.jar",
                jar.read_bytes(),
                bundle=bundle,
            )

            # Tamper with local JAR after attestation was created
            create_jar(
                jar,
                content=b"tampered-malicious-bytes",
                pom_properties={("org.springframework", "spring-core"): "6.2.1"},
            )

            rc = vp.main(
                [
                    "--deps-dir",
                    str(deps_dir),
                    "--repository-urls",
                    f"{server.base_url}/spring-enterprise",
                    "--public-key-path",
                    str(pub_key_file),
                    "--maven-repo",
                    str(tmp_path / "empty-m2"),
                    "--gradle-cache",
                    str(tmp_path / "empty-gradle"),
                ]
            )
            self.assertEqual(rc, 1)

    def test_bad_credentials_fails_hard(self) -> None:
        priv, pub_pem = generate_ec_keypair()

        with tempfile.TemporaryDirectory() as tmp, MockArtifactoryServer(
            required_bearer="valid-token"
        ) as server:
            tmp_path = Path(tmp)
            pub_key_file = tmp_path / "public-key.pem"
            pub_key_file.write_bytes(pub_pem)

            deps_dir = tmp_path / "target" / "deps"
            jar = deps_dir / "spring-core-6.2.1.jar"
            create_jar(
                jar,
                content=b"bytes",
                pom_properties={("org.springframework", "spring-core"): "6.2.1"},
            )

            old_env = dict(os.environ)
            try:
                os.environ["BROADCOM_REGISTRY_TOKEN"] = "wrong-token"
                rc = vp.main(
                    [
                        "--deps-dir",
                        str(deps_dir),
                        "--repository-urls",
                        f"{server.base_url}/spring-enterprise",
                        "--public-key-path",
                        str(pub_key_file),
                        "--maven-repo",
                        str(tmp_path / "empty-m2"),
                        "--gradle-cache",
                        str(tmp_path / "empty-gradle"),
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)
            self.assertEqual(rc, 1)

    def test_auto_detects_target_deps_and_build_deps(self) -> None:
        priv, pub_pem = generate_ec_keypair()

        with tempfile.TemporaryDirectory() as tmp, MockArtifactoryServer() as server:
            tmp_path = Path(tmp)
            pub_key_file = tmp_path / "public-key.pem"
            pub_key_file.write_bytes(pub_pem)

            # Create Maven target/deps with repo layout
            maven_jar = (
                tmp_path
                / "target"
                / "deps"
                / "org"
                / "springframework"
                / "boot"
                / "spring-boot-amqp"
                / "4.2.0-RC1"
                / "spring-boot-amqp-4.2.0-RC1.jar"
            )
            maven_sha = create_jar(maven_jar, content=b"spring-boot-amqp")
            server.add_artifact(
                "spring-enterprise",
                "org/springframework/boot/spring-boot-amqp/4.2.0-RC1/spring-boot-amqp-4.2.0-RC1.jar",
                maven_jar.read_bytes(),
                bundle=create_signed_sigstore_bundle(
                    priv, "spring-boot-amqp-4.2.0-RC1.jar", maven_sha
                ),
            )

            report_file = tmp_path / "auto-report.json"
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp_path)
                rc = vp.main(
                    [
                        "--repository-urls",
                        f"{server.base_url}/spring-enterprise",
                        "--public-key-path",
                        str(pub_key_file),
                        "--report-path",
                        str(report_file),
                    ]
                )
            finally:
                os.chdir(old_cwd)

            self.assertEqual(rc, 0)
            report = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["verified"], 1)
            self.assertEqual(report["summary"]["failed"], 0)

    def test_basic_auth_with_username_and_registry_token(self) -> None:
        priv, pub_pem = generate_ec_keypair()

        with tempfile.TemporaryDirectory() as tmp, MockArtifactoryServer(
            required_basic=("user@example.com", "my-registry-token")
        ) as server:
            tmp_path = Path(tmp)
            pub_key_file = tmp_path / "public-key.pem"
            pub_key_file.write_bytes(pub_pem)

            deps_dir = tmp_path / "target" / "deps"
            jar = deps_dir / "spring-core-6.2.1.jar"
            jar_sha = create_jar(
                jar,
                content=b"spring-core-bytes",
                pom_properties={("org.springframework", "spring-core"): "6.2.1"},
            )
            server.add_artifact(
                "spring-enterprise",
                "org/springframework/spring-core/6.2.1/spring-core-6.2.1.jar",
                jar.read_bytes(),
                bundle=create_signed_sigstore_bundle(priv, "spring-core-6.2.1.jar", jar_sha),
            )

            old_env = dict(os.environ)
            try:
                os.environ["BROADCOM_REGISTRY_USERNAME"] = "user@example.com"
                os.environ["BROADCOM_REGISTRY_TOKEN"] = "my-registry-token"
                rc = vp.main(
                    [
                        "--deps-dir",
                        str(deps_dir),
                        "--repository-urls",
                        f"{server.base_url}/spring-enterprise",
                        "--public-key-path",
                        str(pub_key_file),
                        "--maven-repo",
                        str(tmp_path / "empty-m2"),
                        "--gradle-cache",
                        str(tmp_path / "empty-gradle"),
                    ]
                )
            finally:
                os.environ.clear()
                os.environ.update(old_env)
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
