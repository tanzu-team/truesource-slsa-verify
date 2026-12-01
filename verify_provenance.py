#!/usr/bin/env python3
"""Verify SLSA v1 build provenance attestations for Maven/Gradle dependencies.

Scans dependency JARs in target/deps (Maven), build/deps (Gradle), or custom
directories, downloads the corresponding Sigstore attestation bundles
(<jar>.attestation.sigstore.json) from Broadcom TrueSource / Spring Enterprise
Artifactory repositories, and cryptographically verifies each bundle against
the Broadcom Build Factory public key.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from enum import Enum
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import threading
from typing import Any, Optional
from urllib.parse import urlparse
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


DEFAULT_PUBLIC_KEY_URL = (
    "https://storage.googleapis.com/tanzu-signing-bucket/build-factory/public-key.pem"
)
DEFAULT_REPOSITORY_URLS = (
    "https://packages.broadcom.com/artifactory/spring-enterprise",
    "https://packages.broadcom.com/artifactory/tanzu-spring-dependencies",
)
DEFAULT_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
ATTESTATION_SUFFIX = ".attestation.sigstore.json"
DEFAULT_DEPS_DIRS = ("target/deps", "build/deps")
AUXILIARY_JAR_SUFFIXES = ("-sources.jar", "-javadoc.jar", "-test-sources.jar")
HTTP_TIMEOUT_SECONDS = 30


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    WARNING = "WARNING"
    FAILED = "FAILED"


class VerificationError(Exception):
    """Raised when cryptographic or SLSA provenance verification fails."""


class AuthenticationError(Exception):
    """Raised when Artifactory rejects authentication or entitlement."""


@dataclass(frozen=True)
class ArtifactCoords:
    group_id: str
    artifact_id: str
    version: str
    filename: str
    resolution_source: str

    @property
    def group_path(self) -> str:
        return self.group_id.replace(".", "/")

    @property
    def maven_path(self) -> str:
        return f"{self.group_path}/{self.artifact_id}/{self.version}/{self.filename}"

    @property
    def gav(self) -> str:
        return f"{self.group_id}:{self.artifact_id}:{self.version}"


@dataclass
class VerificationResult:
    jar_path: str
    filename: str
    sha256: str
    coords: Optional[ArtifactCoords]
    status: VerificationStatus
    reason: str
    repository_url: Optional[str] = None
    attestation_url: Optional[str] = None
    attestation_file: Optional[str] = None
    builder_id: Optional[str] = None
    build_type: Optional[str] = None
    predicate_type: Optional[str] = None
    warning_category: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        if self.coords is not None:
            data["coords"]["gav"] = self.coords.gav
            data["coords"]["maven_path"] = self.coords.maven_path
        return data


def calculate_sha256(file_path: Path) -> str:
    """Calculate the lowercase hex SHA-256 digest of a file."""
    sha256_hash = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def parse_multi_value(raw: Optional[str]) -> list[str]:
    """Split a comma- and/or newline-separated string into trimmed non-empty values."""
    if not raw:
        return []
    values: list[str] = []
    for part in re.split(r"[\n,]+", raw):
        cleaned = part.strip()
        if cleaned:
            values.append(cleaned)
    return values


def create_http_session(
    registry_username: Optional[str] = None,
    registry_token: Optional[str] = None,
    pool_maxsize: int = 16,
) -> requests.Session:
    """Create a configured requests.Session with retry logic and registry token auth.

    Uses HTTP Basic Auth (registry_username, registry_token) when both are provided,
    or Bearer authentication when only registry_token is provided.
    """
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("HEAD", "GET"),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=pool_maxsize,
        pool_maxsize=pool_maxsize,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "truesource-slsa-verify/1.0"})

    if registry_username and registry_token:
        session.auth = (registry_username, registry_token)
    elif registry_token:
        session.headers["Authorization"] = f"Bearer {registry_token}"

    return session


def load_public_key_bytes(
    public_key_path: Optional[str],
    public_key_url: str,
) -> bytes:
    """Load PEM public key bytes from a local file or remote URL."""
    if public_key_path:
        key_file = Path(public_key_path)
        if not key_file.is_file():
            raise FileNotFoundError(f"Public key file not found: {public_key_path}")
        return key_file.read_bytes()

    # Fetch public key without Artifactory credentials (public GCS bucket)
    session = create_http_session()
    resp = session.get(public_key_url, timeout=HTTP_TIMEOUT_SECONDS)
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to download public key from {public_key_url} "
            f"(HTTP {resp.status_code})"
        )
    return resp.content


def parse_pem_public_key(pem_bytes: bytes) -> Any:
    """Parse and validate a PEM-encoded public key."""
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(
        key,
        (ec.EllipticCurvePublicKey, rsa.RSAPublicKey, ed25519.Ed25519PublicKey),
    ):
        raise ValueError(f"Unsupported public key type: {type(key).__name__}")
    return key


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSE v1 Pre-Authentication Encoding (PAE).

    PAE(type, body) = "DSSEv1" + SP + LEN(type) + SP + type + SP + LEN(body) + SP + body
    """
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def verify_raw_signature(public_key: Any, signature: bytes, data: bytes) -> bool:
    """Verify a cryptographic signature over data using the given public key."""
    try:
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            key_size = public_key.curve.key_size
            if key_size <= 256:
                hash_alg: hashes.HashAlgorithm = hashes.SHA256()
            elif key_size <= 384:
                hash_alg = hashes.SHA384()
            else:
                hash_alg = hashes.SHA512()
            public_key.verify(signature, data, ec.ECDSA(hash_alg))
            return True

        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, data)
            return True

        if isinstance(public_key, rsa.RSAPublicKey):
            try:
                public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
                return True
            except InvalidSignature:
                public_key.verify(
                    signature,
                    data,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.AUTO,
                    ),
                    hashes.SHA256(),
                )
                return True

        return False
    except (InvalidSignature, ValueError):
        return False


def verify_sigstore_bundle(
    bundle_data: dict[str, Any],
    artifact_sha256: str,
    public_key: Any,
    expected_predicate_type: str = DEFAULT_PREDICATE_TYPE,
) -> dict[str, Optional[str]]:
    """Verify a Sigstore attestation bundle (or DSSE envelope) against a public key and digest.

    Checks:
      1. Presence of a valid DSSE envelope with payloadType == application/vnd.in-toto+json.
      2. Cryptographic signature verification over DSSE PAE against the pinned public key.
      3. Valid in-toto Statement with expected SLSA predicateType.
      4. Local artifact SHA-256 matches an attested subject digest in the statement.

    Returns extracted provenance metadata on success; raises VerificationError on failure.
    """
    if not isinstance(bundle_data, dict):
        raise VerificationError("Attestation bundle is not a JSON object")

    if "dsseEnvelope" in bundle_data:
        media_type = bundle_data.get("mediaType", "")
        if media_type and not media_type.startswith("application/vnd.dev.sigstore.bundle"):
            raise VerificationError(f"Unexpected bundle mediaType: {media_type}")
        dsse = bundle_data["dsseEnvelope"]
    elif (
        "payloadType" in bundle_data
        and "payload" in bundle_data
        and "signatures" in bundle_data
    ):
        dsse = bundle_data
    else:
        raise VerificationError(
            "Attestation JSON does not contain a Sigstore dsseEnvelope or DSSE envelope"
        )

    if not isinstance(dsse, dict):
        raise VerificationError("dsseEnvelope is not a JSON object")

    payload_type = dsse.get("payloadType")
    if payload_type != IN_TOTO_PAYLOAD_TYPE:
        raise VerificationError(
            f"Unexpected DSSE payloadType: got '{payload_type}', "
            f"expected '{IN_TOTO_PAYLOAD_TYPE}'"
        )

    payload_b64 = dsse.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64:
        raise VerificationError("DSSE envelope is missing base64 payload")

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        raise VerificationError(f"Failed to base64-decode DSSE payload: {exc}") from exc

    signatures = dsse.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise VerificationError("DSSE envelope contains no signatures")

    pae = dsse_pae(payload_type, payload_bytes)
    signature_valid = False
    for sig_entry in signatures:
        if not isinstance(sig_entry, dict):
            continue
        sig_b64 = sig_entry.get("sig")
        if not isinstance(sig_b64, str) or not sig_b64:
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
        except Exception:
            continue
        if verify_raw_signature(public_key, sig_bytes, pae):
            signature_valid = True
            break

    if not signature_valid:
        raise VerificationError(
            "Cryptographic signature verification failed against Build Factory public key"
        )

    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise VerificationError(
            f"Failed to parse decoded in-toto statement as JSON: {exc}"
        ) from exc

    if not isinstance(statement, dict):
        raise VerificationError("Decoded in-toto statement is not a JSON object")

    statement_type = statement.get("_type", "")
    if not isinstance(statement_type, str) or not statement_type.startswith(
        "https://in-toto.io/Statement/"
    ):
        raise VerificationError(f"Unexpected in-toto statement _type: '{statement_type}'")

    predicate_type = statement.get("predicateType", "")
    if expected_predicate_type and predicate_type != expected_predicate_type:
        raise VerificationError(
            f"Unexpected SLSA predicateType: got '{predicate_type}', "
            f"expected '{expected_predicate_type}'"
        )

    subjects = statement.get("subject")
    if isinstance(subjects, dict):
        subjects = [subjects]
    if not isinstance(subjects, list) or not subjects:
        raise VerificationError("in-toto statement has no subjects")

    attested_digests: list[str] = []
    for subj in subjects:
        if not isinstance(subj, dict):
            continue
        digest_map = subj.get("digest")
        if isinstance(digest_map, dict):
            sha256_val = digest_map.get("sha256")
            if isinstance(sha256_val, str) and sha256_val.strip():
                attested_digests.append(sha256_val.strip().lower())

    if not attested_digests:
        raise VerificationError("in-toto statement subjects contain no sha256 digests")

    if artifact_sha256.lower() not in attested_digests:
        raise VerificationError(
            f"SHA-256 digest mismatch: artifact={artifact_sha256.lower()}, "
            f"attested={attested_digests}"
        )

    predicate = statement.get("predicate") or {}
    if not isinstance(predicate, dict):
        predicate = {}

    builder_id = (
        predicate.get("runDetails", {}).get("builder", {}).get("id")
        if isinstance(predicate.get("runDetails"), dict)
        else None
    )
    build_type = (
        predicate.get("buildDefinition", {}).get("buildType")
        if isinstance(predicate.get("buildDefinition"), dict)
        else None
    )

    return {
        "builder_id": builder_id if isinstance(builder_id, str) else None,
        "build_type": build_type if isinstance(build_type, str) else None,
        "predicate_type": predicate_type if isinstance(predicate_type, str) else None,
    }


def _filename_matches_coords(filename: str, artifact_id: str, version: str) -> bool:
    """Check whether a JAR filename corresponds to artifactId and version."""
    stem = filename[:-4] if filename.endswith(".jar") else filename
    prefix = f"{artifact_id}-{version}"
    if stem == prefix or stem.startswith(f"{prefix}-"):
        return True
    if version.endswith("-SNAPSHOT"):
        base_ver = version[: -len("-SNAPSHOT")]
        snap_prefix = f"{artifact_id}-{base_ver}-"
        if stem.startswith(snap_prefix):
            return True
    return False


def _parse_java_properties(text: str) -> dict[str, str]:
    """Parse a Java .properties file (such as META-INF/maven/.../pom.properties)."""
    props: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        sep_idx = -1
        for i, ch in enumerate(line):
            if ch in ("=", ":") and (i == 0 or line[i - 1] != "\\"):
                sep_idx = i
                break
        if sep_idx == -1:
            continue
        key = line[:sep_idx].strip().replace("\\:", ":").replace("\\=", "=")
        val = line[sep_idx + 1 :].strip().replace("\\:", ":").replace("\\=", "=")
        props[key] = val
    return props


def resolve_coords_from_repo_layout(
    jar_path: Path, deps_root: Path
) -> Optional[ArtifactCoords]:
    """Extract coordinates if jar_path is stored in Maven repository layout under deps_root."""
    try:
        rel = jar_path.relative_to(deps_root)
    except ValueError:
        return None

    parts = rel.parts
    if len(parts) < 4:
        return None

    filename = parts[-1]
    version = parts[-2]
    artifact_id = parts[-3]
    group_id = ".".join(parts[:-3])

    if not group_id or not artifact_id or not version:
        return None
    if not _filename_matches_coords(filename, artifact_id, version):
        return None

    return ArtifactCoords(
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        filename=filename,
        resolution_source="repo-layout",
    )


def resolve_coords_from_jar_pom_properties(jar_path: Path) -> Optional[ArtifactCoords]:
    """Extract Maven coordinates from META-INF/maven/<g>/<a>/pom.properties inside a JAR."""
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            pom_prop_entries = [
                name
                for name in zf.namelist()
                if name.startswith("META-INF/maven/") and name.endswith("/pom.properties")
            ]
            if not pom_prop_entries:
                return None

            candidates: list[ArtifactCoords] = []
            for entry in pom_prop_entries:
                try:
                    content = zf.read(entry).decode("utf-8", errors="replace")
                except Exception:
                    continue
                props = _parse_java_properties(content)
                group_id = props.get("groupId", "").strip()
                artifact_id = props.get("artifactId", "").strip()
                version = props.get("version", "").strip()
                if group_id and artifact_id and version:
                    candidates.append(
                        ArtifactCoords(
                            group_id=group_id,
                            artifact_id=artifact_id,
                            version=version,
                            filename=jar_path.name,
                            resolution_source="pom.properties",
                        )
                    )

            for cand in candidates:
                if _filename_matches_coords(jar_path.name, cand.artifact_id, cand.version):
                    return cand

            return None
    except (zipfile.BadZipFile, OSError):
        return None


def _parse_artifactory_repo_url(repo_url: str) -> Optional[tuple[str, str]]:
    """Split an Artifactory repository URL into (artifactory_base_url, repo_key).

    Example:
      https://packages.broadcom.com/artifactory/spring-enterprise
      -> ("https://packages.broadcom.com/artifactory", "spring-enterprise")
    """
    parsed = urlparse(repo_url.rstrip("/"))
    marker = "/artifactory/"
    idx = parsed.path.find(marker)
    if idx == -1:
        return None
    base_path = parsed.path[: idx + len("/artifactory")]
    remainder = parsed.path[idx + len(marker) :].strip("/")
    if not remainder or "/" in remainder:
        return None
    base_url = f"{parsed.scheme}://{parsed.netloc}{base_path}"
    return base_url, remainder


class LocalCacheIndex:
    """Lazily-built thread-safe lookup index over local Maven and Gradle caches."""

    def __init__(
        self,
        maven_repo: Optional[Path] = None,
        gradle_cache: Optional[Path] = None,
    ) -> None:
        self._maven_repo = maven_repo
        self._gradle_cache = gradle_cache
        self._lock = threading.Lock()
        self._built = False
        self._by_filename: dict[str, list[tuple[ArtifactCoords, Path]]] = {}

    def _default_maven_repo(self) -> Path:
        if self._maven_repo is not None:
            return self._maven_repo
        env_repo = os.environ.get("MAVEN_LOCAL_REPO")
        if env_repo:
            return Path(env_repo)
        return Path.home() / ".m2" / "repository"

    def _default_gradle_cache(self) -> Path:
        if self._gradle_cache is not None:
            return self._gradle_cache
        env_cache = os.environ.get("GRADLE_CACHE_DIR")
        if env_cache:
            return Path(env_cache)
        gradle_home = os.environ.get("GRADLE_USER_HOME")
        base = Path(gradle_home) if gradle_home else (Path.home() / ".gradle")
        return base / "caches" / "modules-2" / "files-2.1"

    def _build(self) -> None:
        if self._built:
            return
        with self._lock:
            if self._built:
                return
            self._index_maven_repo(self._default_maven_repo())
            self._index_gradle_cache(self._default_gradle_cache())
            self._built = True

    def _add_entry(self, coords: ArtifactCoords, cached_path: Path) -> None:
        self._by_filename.setdefault(coords.filename, []).append((coords, cached_path))

    def _index_maven_repo(self, repo_root: Path) -> None:
        if not repo_root.is_dir():
            return
        for root, _dirs, files in os.walk(repo_root):
            for fname in files:
                if not fname.endswith(".jar") or fname.endswith(AUXILIARY_JAR_SUFFIXES):
                    continue
                full_path = Path(root) / fname
                try:
                    rel = full_path.relative_to(repo_root)
                except ValueError:
                    continue
                parts = rel.parts
                if len(parts) < 4:
                    continue
                version = parts[-2]
                artifact_id = parts[-3]
                group_id = ".".join(parts[:-3])
                if not _filename_matches_coords(fname, artifact_id, version):
                    continue
                coords = ArtifactCoords(
                    group_id=group_id,
                    artifact_id=artifact_id,
                    version=version,
                    filename=fname,
                    resolution_source="maven-cache",
                )
                self._add_entry(coords, full_path)

    def _index_gradle_cache(self, cache_root: Path) -> None:
        if not cache_root.is_dir():
            return
        # Structure: <cache_root>/<groupId>/<artifactId>/<version>/<hash>/<filename>
        for root, _dirs, files in os.walk(cache_root):
            for fname in files:
                if not fname.endswith(".jar") or fname.endswith(AUXILIARY_JAR_SUFFIXES):
                    continue
                full_path = Path(root) / fname
                try:
                    rel = full_path.relative_to(cache_root)
                except ValueError:
                    continue
                parts = rel.parts
                if len(parts) != 5:
                    continue
                group_id, artifact_id, version, _hash_dir, filename = parts
                if not _filename_matches_coords(filename, artifact_id, version):
                    continue
                coords = ArtifactCoords(
                    group_id=group_id,
                    artifact_id=artifact_id,
                    version=version,
                    filename=filename,
                    resolution_source="gradle-cache",
                )
                self._add_entry(coords, full_path)

    def lookup(self, filename: str, sha256: str) -> Optional[ArtifactCoords]:
        self._build()
        candidates = self._by_filename.get(filename)
        if not candidates:
            return None

        # Prefer exact SHA-256 match
        for coords, cached_path in candidates:
            try:
                if calculate_sha256(cached_path).lower() == sha256.lower():
                    return coords
            except OSError:
                continue

        # Fall back to unique GAV match by filename (crypto verification still validates SHA-256)
        unique_gavs = {c.maven_path: c for c, _ in candidates}
        if len(unique_gavs) == 1:
            return next(iter(unique_gavs.values()))
        return None


def resolve_coords_via_artifactory_search(
    session: requests.Session,
    repository_urls: list[str],
    filename: str,
    sha256: str,
) -> Optional[tuple[ArtifactCoords, str]]:
    """Fallback lookup using JFrog Artifactory checksum/artifact search APIs."""
    grouped: dict[str, list[tuple[str, str]]] = {}
    for url in repository_urls:
        parsed = _parse_artifactory_repo_url(url)
        if parsed:
            base_url, repo_key = parsed
            grouped.setdefault(base_url, []).append((repo_key, url.rstrip("/")))

    for base_url, repo_entries in grouped.items():
        repo_map = {repo_key: full_url for repo_key, full_url in repo_entries}
        repos_param = ",".join(repo_key for repo_key, _ in repo_entries)

        # 1. Try checksum search first (exact match by SHA-256)
        for endpoint, params in (
            (f"{base_url}/api/search/checksum", {"sha256": sha256, "repos": repos_param}),
            (f"{base_url}/api/search/artifact", {"name": filename, "repos": repos_param}),
        ):
            try:
                resp = session.get(endpoint, params=params, timeout=HTTP_TIMEOUT_SECONDS)
            except requests.RequestException:
                continue

            if resp.status_code != 200:
                continue

            try:
                payload = resp.json()
            except ValueError:
                continue

            results = payload.get("results", [])
            if not isinstance(results, list):
                continue

            matched: list[tuple[ArtifactCoords, str]] = []
            for item in results:
                uri = item.get("uri", "") if isinstance(item, dict) else ""
                marker = "/api/storage/"
                idx = uri.find(marker)
                if idx == -1:
                    continue
                storage_path = uri[idx + len(marker) :].strip("/")
                parts = storage_path.split("/")
                # <repo_key>/<g1>/.../<artifactId>/<version>/<filename>
                if len(parts) < 5:
                    continue
                repo_key = parts[0]
                if repo_key not in repo_map:
                    continue
                art_filename = parts[-1]
                if art_filename != filename:
                    continue
                version = parts[-2]
                artifact_id = parts[-3]
                group_id = ".".join(parts[1:-3])
                if not group_id:
                    continue
                coords = ArtifactCoords(
                    group_id=group_id,
                    artifact_id=artifact_id,
                    version=version,
                    filename=art_filename,
                    resolution_source="artifactory-search",
                )
                matched.append((coords, repo_map[repo_key]))

            if len(matched) == 1:
                return matched[0]
            # If checksum search returned multiple repos containing identical artifact, pick first in priority order
            if matched and endpoint.endswith("/checksum"):
                priority = {k: i for i, (k, _) in enumerate(repo_entries)}
                matched.sort(
                    key=lambda pair: priority.get(
                        pair[1].rstrip("/").rsplit("/", 1)[-1], 999
                    )
                )
                return matched[0]

    return None


def resolve_artifact_coords(
    jar_path: Path,
    deps_root: Path,
    sha256: str,
    cache_index: LocalCacheIndex,
    session: requests.Session,
    repository_urls: list[str],
    enable_artifactory_search: bool = True,
) -> tuple[Optional[ArtifactCoords], Optional[str]]:
    """Resolve Maven coordinates for a JAR using layered strategies.

    Returns (ArtifactCoords | None, preferred_repo_url | None).
    """
    coords = resolve_coords_from_repo_layout(jar_path, deps_root)
    if coords is not None:
        return coords, None

    coords = resolve_coords_from_jar_pom_properties(jar_path)
    if coords is not None:
        return coords, None

    coords = cache_index.lookup(jar_path.name, sha256)
    if coords is not None:
        return coords, None

    if enable_artifactory_search:
        found = resolve_coords_via_artifactory_search(
            session=session,
            repository_urls=repository_urls,
            filename=jar_path.name,
            sha256=sha256,
        )
        if found is not None:
            return found

    return None, None


def should_ignore_artifact(
    filename: str,
    coords: Optional[ArtifactCoords],
    ignore_patterns: list[str],
) -> bool:
    """Return True if the artifact matches any configured glob ignore pattern."""
    if not ignore_patterns:
        return False
    targets = [filename]
    if coords is not None:
        targets.extend(
            [
                coords.gav,
                f"{coords.group_id}:{coords.artifact_id}",
                coords.maven_path,
            ]
        )
    for pattern in ignore_patterns:
        for target in targets:
            if fnmatch.fnmatch(target, pattern):
                return True
    return False


def discover_deps_dirs(explicit_dirs: list[str]) -> list[Path]:
    """Resolve dependency directories from explicit inputs or Maven/Gradle defaults."""
    if explicit_dirs:
        dirs = [Path(d) for d in explicit_dirs]
        missing = [str(d) for d in dirs if not d.is_dir()]
        if missing:
            raise FileNotFoundError(
                f"Specified dependency directory(ies) not found: {', '.join(missing)}"
            )
        return dirs

    detected = [Path(d) for d in DEFAULT_DEPS_DIRS if Path(d).is_dir()]
    if not detected:
        raise FileNotFoundError(
            "No dependency directory found. Expected 'target/deps' (Maven) or "
            "'build/deps' (Gradle), or specify --deps-dir.\n"
            "  Maven:  mvn dependency:copy-dependencies -DoutputDirectory=target/deps\n"
            "  Gradle: copy configurations.runtimeClasspath into build/deps"
        )
    return detected


def discover_jars(
    deps_dirs: list[Path],
    include_auxiliary_jars: bool = False,
) -> list[tuple[Path, Path]]:
    """Find all dependency JARs under deps_dirs, returning (jar_path, deps_root) pairs."""
    seen: set[Path] = set()
    jars: list[tuple[Path, Path]] = []
    for deps_root in deps_dirs:
        for jar_path in sorted(deps_root.rglob("*.jar")):
            if not jar_path.is_file():
                continue
            if not include_auxiliary_jars and jar_path.name.endswith(
                AUXILIARY_JAR_SUFFIXES
            ):
                continue
            resolved = jar_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            jars.append((jar_path, deps_root))
    return jars


def verify_single_jar(
    jar_path: Path,
    deps_root: Path,
    public_key: Any,
    session: requests.Session,
    repository_urls: list[str],
    cache_index: LocalCacheIndex,
    predicate_type: str,
    fail_on_missing: bool,
    ignore_patterns: list[str],
    attestations_dir: Optional[Path],
    enable_artifactory_search: bool = True,
) -> Optional[VerificationResult]:
    """Download and verify the SLSA attestation for a single dependency JAR.

    Returns None if the artifact is skipped via ignore_patterns.
    """
    filename = jar_path.name
    if should_ignore_artifact(filename, None, ignore_patterns):
        return None

    sha256 = calculate_sha256(jar_path)
    coords, preferred_repo = resolve_artifact_coords(
        jar_path=jar_path,
        deps_root=deps_root,
        sha256=sha256,
        cache_index=cache_index,
        session=session,
        repository_urls=repository_urls,
        enable_artifactory_search=enable_artifactory_search,
    )

    if coords is not None and should_ignore_artifact(filename, coords, ignore_patterns):
        return None

    if coords is None:
        status = (
            VerificationStatus.FAILED if fail_on_missing else VerificationStatus.WARNING
        )
        return VerificationResult(
            jar_path=str(jar_path),
            filename=filename,
            sha256=sha256,
            coords=None,
            status=status,
            reason=(
                "Could not resolve Maven coordinates (no repo layout, no pom.properties, "
                "not in local Maven/Gradle cache, and not found via Artifactory search)"
            ),
            warning_category="unresolved_coordinates",
        )

    ordered_repos = list(repository_urls)
    if preferred_repo and preferred_repo in ordered_repos:
        ordered_repos.remove(preferred_repo)
        ordered_repos.insert(0, preferred_repo)

    auth_failures: list[tuple[str, int]] = []
    network_errors: list[str] = []

    for repo_url in ordered_repos:
        base = repo_url.rstrip("/")
        att_url = f"{base}/{coords.maven_path}{ATTESTATION_SUFFIX}"
        try:
            resp = session.get(att_url, timeout=HTTP_TIMEOUT_SECONDS)
        except requests.RequestException as exc:
            network_errors.append(f"{att_url}: {exc}")
            continue

        if resp.status_code == 200:
            saved_path: Optional[str] = None
            if attestations_dir is not None:
                dest = attestations_dir / f"{coords.maven_path}{ATTESTATION_SUFFIX}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(resp.content)
                saved_path = str(dest)

            try:
                bundle_data = resp.json()
            except ValueError as exc:
                return VerificationResult(
                    jar_path=str(jar_path),
                    filename=filename,
                    sha256=sha256,
                    coords=coords,
                    status=VerificationStatus.FAILED,
                    reason=f"Attestation bundle is not valid JSON: {exc}",
                    repository_url=base,
                    attestation_url=att_url,
                    attestation_file=saved_path,
                )

            try:
                meta = verify_sigstore_bundle(
                    bundle_data=bundle_data,
                    artifact_sha256=sha256,
                    public_key=public_key,
                    expected_predicate_type=predicate_type,
                )
            except VerificationError as exc:
                return VerificationResult(
                    jar_path=str(jar_path),
                    filename=filename,
                    sha256=sha256,
                    coords=coords,
                    status=VerificationStatus.FAILED,
                    reason=str(exc),
                    repository_url=base,
                    attestation_url=att_url,
                    attestation_file=saved_path,
                )

            return VerificationResult(
                jar_path=str(jar_path),
                filename=filename,
                sha256=sha256,
                coords=coords,
                status=VerificationStatus.VERIFIED,
                reason="SLSA provenance signature and SHA-256 digest verified",
                repository_url=base,
                attestation_url=att_url,
                attestation_file=saved_path,
                builder_id=meta.get("builder_id"),
                build_type=meta.get("build_type"),
                predicate_type=meta.get("predicate_type"),
            )

        if resp.status_code in (401, 403):
            auth_failures.append((base, resp.status_code))
            continue

        if resp.status_code == 404:
            continue

        network_errors.append(f"{att_url}: HTTP {resp.status_code}")

    # If every repository returned 401/403, surface a hard authentication error
    if auth_failures and len(auth_failures) == len(ordered_repos):
        details = ", ".join(f"{u} (HTTP {code})" for u, code in auth_failures)
        raise AuthenticationError(
            f"Authentication/authorization failed for all configured Broadcom repositories: "
            f"{details}. Check registry-username and registry-token "
            f"(BROADCOM_REGISTRY_USERNAME / BROADCOM_REGISTRY_TOKEN)."
        )

    if network_errors and not auth_failures:
        return VerificationResult(
            jar_path=str(jar_path),
            filename=filename,
            sha256=sha256,
            coords=coords,
            status=VerificationStatus.FAILED,
            reason=f"Error fetching attestation: {'; '.join(network_errors)}",
        )

    # Attestation was 404 across all accessible repos; check whether the JAR itself is hosted there
    hosted_in_repo: Optional[str] = None
    for repo_url in ordered_repos:
        base = repo_url.rstrip("/")
        if any(u == base for u, _ in auth_failures):
            continue
        jar_url = f"{base}/{coords.maven_path}"
        try:
            head_resp = session.head(jar_url, timeout=HTTP_TIMEOUT_SECONDS)
            if head_resp.status_code == 200:
                hosted_in_repo = base
                break
        except requests.RequestException:
            continue

    status = VerificationStatus.FAILED if fail_on_missing else VerificationStatus.WARNING
    if hosted_in_repo:
        return VerificationResult(
            jar_path=str(jar_path),
            filename=filename,
            sha256=sha256,
            coords=coords,
            status=status,
            reason=(
                f"Artifact exists in {hosted_in_repo} but "
                f"{coords.filename}{ATTESTATION_SUFFIX} was not found"
            ),
            repository_url=hosted_in_repo,
            warning_category="missing_attestation",
        )

    return VerificationResult(
        jar_path=str(jar_path),
        filename=filename,
        sha256=sha256,
        coords=coords,
        status=status,
        reason="Artifact not found in configured Broadcom repositories",
        warning_category="not_in_broadcom_repo",
    )


def _gha_annotate(level: str, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        safe = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{level}::{safe}")


def write_github_step_summary(results: list[VerificationResult]) -> None:
    """Append a Markdown summary report to $GITHUB_STEP_SUMMARY if configured."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return

    verified = [r for r in results if r.status == VerificationStatus.VERIFIED]
    warnings = [r for r in results if r.status == VerificationStatus.WARNING]
    failed = [r for r in results if r.status == VerificationStatus.FAILED]

    lines = [
        "## TrueSource SLSA Provenance Verification",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total dependencies scanned | {len(results)} |",
        f"| Verified | {len(verified)} |",
        f"| Warnings (non-Broadcom / no attestation) | {len(warnings)} |",
        f"| Failed | {len(failed)} |",
        "",
    ]

    if failed:
        lines.extend(
            [
                "### Failed Verifications",
                "",
                "| Artifact | Coordinates | SHA-256 | Reason |",
                "| --- | --- | --- | --- |",
            ]
        )
        for r in failed:
            gav = r.coords.gav if r.coords else "unresolved"
            lines.append(
                f"| `{r.filename}` | `{gav}` | `{r.sha256[:12]}` | {r.reason} |"
            )
        lines.append("")

    if warnings:
        lines.extend(
            [
                "### Warnings",
                "",
                "| Artifact | Coordinates | SHA-256 | Details |",
                "| --- | --- | --- | --- |",
            ]
        )
        for r in warnings:
            gav = r.coords.gav if r.coords else "unresolved"
            lines.append(
                f"| `{r.filename}` | `{gav}` | `{r.sha256[:12]}` | {r.reason} |"
            )
        lines.append("")

    if verified:
        lines.extend(
            [
                "<details>",
                f"<summary>Verified Dependencies ({len(verified)})</summary>",
                "",
                "| Artifact | Coordinates | SHA-256 | Repository | Builder |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for r in verified:
            gav = r.coords.gav if r.coords else "-"
            repo_name = (
                r.repository_url.rstrip("/").rsplit("/", 1)[-1]
                if r.repository_url
                else "-"
            )
            builder = r.builder_id or "-"
            lines.append(
                f"| `{r.filename}` | `{gav}` | `{r.sha256[:12]}` | `{repo_name}` | `{builder}` |"
            )
        lines.extend(["", "</details>", ""])

    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def write_github_outputs(
    results: list[VerificationResult],
    report_path: Optional[str],
) -> None:
    """Write action outputs to $GITHUB_OUTPUT if configured."""
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return

    verified_count = sum(1 for r in results if r.status == VerificationStatus.VERIFIED)
    warning_count = sum(1 for r in results if r.status == VerificationStatus.WARNING)
    failed_count = sum(1 for r in results if r.status == VerificationStatus.FAILED)

    with open(output_path, "a", encoding="utf-8") as f:
        f.write(f"verified-count={verified_count}\n")
        f.write(f"warning-count={warning_count}\n")
        f.write(f"failed-count={failed_count}\n")
        f.write(f"total-count={len(results)}\n")
        f.write(f"report-path={report_path or ''}\n")


def write_json_report(
    report_path: str,
    results: list[VerificationResult],
    public_key_source: str,
    repository_urls: list[str],
) -> None:
    """Write a structured JSON verification report to disk."""
    dest = Path(report_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "public_key_source": public_key_source,
        "repository_urls": repository_urls,
        "summary": {
            "total": len(results),
            "verified": sum(1 for r in results if r.status == VerificationStatus.VERIFIED),
            "warnings": sum(1 for r in results if r.status == VerificationStatus.WARNING),
            "failed": sum(1 for r in results if r.status == VerificationStatus.FAILED),
        },
        "results": [r.to_dict() for r in results],
    }
    dest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def print_console_report(results: list[VerificationResult]) -> None:
    """Print human-readable verification output and GitHub Actions annotations."""
    for r in results:
        gav = r.coords.gav if r.coords else "unresolved"
        if r.status == VerificationStatus.VERIFIED:
            repo_tag = (
                r.repository_url.rstrip("/").rsplit("/", 1)[-1]
                if r.repository_url
                else "broadcom"
            )
            print(f"[PASS] {r.filename} ({gav}) sha256={r.sha256[:12]} [{repo_tag}]")
        elif r.status == VerificationStatus.WARNING:
            msg = f"{r.filename} ({gav}): {r.reason}"
            print(f"[WARN] {msg}")
            _gha_annotate("warning", msg)
        else:
            msg = f"{r.filename} ({gav}): {r.reason}"
            print(f"[FAIL] {msg}")
            _gha_annotate("error", msg)

    verified = sum(1 for r in results if r.status == VerificationStatus.VERIFIED)
    warnings = sum(1 for r in results if r.status == VerificationStatus.WARNING)
    failed = sum(1 for r in results if r.status == VerificationStatus.FAILED)

    print("")
    print("=== SLSA Provenance Verification Summary ===")
    print(f"Total scanned : {len(results)}")
    print(f"Verified      : {verified}")
    print(f"Warnings      : {warnings}")
    print(f"Failed        : {failed}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify Broadcom TrueSource SLSA v1 provenance attestations for "
            "Maven/Gradle dependency JARs."
        )
    )
    parser.add_argument(
        "--deps-dir",
        default="",
        help=(
            "Dependency directory (or comma/newline-separated directories). "
            "Auto-detects target/deps and build/deps if omitted."
        ),
    )
    parser.add_argument(
        "--repository-urls",
        default="",
        help=(
            "Comma/newline-separated Artifactory/Maven repository base URLs. "
            f"Defaults to: {', '.join(DEFAULT_REPOSITORY_URLS)}"
        ),
    )
    parser.add_argument(
        "--public-key-url",
        default=DEFAULT_PUBLIC_KEY_URL,
        help=f"URL of the Broadcom Build Factory PEM public key (default: {DEFAULT_PUBLIC_KEY_URL})",
    )
    parser.add_argument(
        "--public-key-path",
        default="",
        help="Local path to a PEM public key file (overrides --public-key-url)",
    )
    parser.add_argument(
        "--predicate-type",
        default=DEFAULT_PREDICATE_TYPE,
        help=f"Expected in-toto SLSA predicateType (default: {DEFAULT_PREDICATE_TYPE})",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Fail if any dependency is missing an attestation or not found in Broadcom repos",
    )
    parser.add_argument(
        "--ignore-patterns",
        default="",
        help="Comma/newline-separated glob patterns for artifacts to skip (filename or GAV)",
    )
    parser.add_argument(
        "--attestations-dir",
        default="",
        help="Optional directory to save downloaded .attestation.sigstore.json bundles",
    )
    parser.add_argument(
        "--report-path",
        default="",
        help="Optional path to write a JSON verification report",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=8,
        help="Maximum concurrent verification workers (default: 8)",
    )
    parser.add_argument(
        "--include-auxiliary-jars",
        action="store_true",
        help="Also scan -sources.jar and -javadoc.jar files",
    )
    parser.add_argument(
        "--disable-artifactory-search",
        action="store_true",
        help="Disable JFrog Artifactory checksum/name search fallback for unresolved JARs",
    )
    parser.add_argument(
        "--maven-repo",
        default="",
        help="Override local Maven repository path (default: ~/.m2/repository)",
    )
    parser.add_argument(
        "--gradle-cache",
        default="",
        help="Override local Gradle cache path (default: ~/.gradle/caches/modules-2/files-2.1)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    explicit_dirs = parse_multi_value(args.deps_dir)
    try:
        deps_dirs = discover_deps_dirs(explicit_dirs)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        _gha_annotate("error", str(exc))
        return 1

    repository_urls = parse_multi_value(args.repository_urls) or list(
        DEFAULT_REPOSITORY_URLS
    )
    ignore_patterns = parse_multi_value(args.ignore_patterns)
    attestations_dir = Path(args.attestations_dir) if args.attestations_dir else None
    max_workers = max(1, args.max_workers)

    # Read Broadcom registry credentials from environment variables (never CLI args)
    registry_username = (
        os.environ.get("BROADCOM_REGISTRY_USERNAME")
        or os.environ.get("ARTIFACTORY_USERNAME")
        or None
    )
    registry_token = (
        os.environ.get("BROADCOM_REGISTRY_TOKEN")
        or os.environ.get("ARTIFACTORY_TOKEN")
        or None
    )

    public_key_source = args.public_key_path or args.public_key_url
    print(f"Loading Broadcom Build Factory public key from: {public_key_source}")
    try:
        key_bytes = load_public_key_bytes(
            public_key_path=args.public_key_path or None,
            public_key_url=args.public_key_url,
        )
        public_key = parse_pem_public_key(key_bytes)
    except Exception as exc:
        msg = f"Failed to load Broadcom Build Factory public key: {exc}"
        print(f"ERROR: {msg}", file=sys.stderr)
        _gha_annotate("error", msg)
        return 1

    jars = discover_jars(deps_dirs, include_auxiliary_jars=args.include_auxiliary_jars)
    print(
        f"Scanning {len(jars)} dependency JAR(s) from: "
        f"{', '.join(str(d) for d in deps_dirs)}"
    )
    print(f"Configured repositories: {', '.join(repository_urls)}")

    if not jars:
        print("WARNING: No JAR files found in dependency directories.")
        write_github_outputs([], args.report_path or None)
        return 0

    session = create_http_session(
        registry_username=registry_username,
        registry_token=registry_token,
        pool_maxsize=max(16, max_workers * 2),
    )
    cache_index = LocalCacheIndex(
        maven_repo=Path(args.maven_repo) if args.maven_repo else None,
        gradle_cache=Path(args.gradle_cache) if args.gradle_cache else None,
    )

    results: list[VerificationResult] = []
    try:
        if max_workers == 1 or len(jars) == 1:
            for jar_path, deps_root in jars:
                res = verify_single_jar(
                    jar_path=jar_path,
                    deps_root=deps_root,
                    public_key=public_key,
                    session=session,
                    repository_urls=repository_urls,
                    cache_index=cache_index,
                    predicate_type=args.predicate_type,
                    fail_on_missing=args.fail_on_missing,
                    ignore_patterns=ignore_patterns,
                    attestations_dir=attestations_dir,
                    enable_artifactory_search=not args.disable_artifactory_search,
                )
                if res is not None:
                    results.append(res)
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {
                    executor.submit(
                        verify_single_jar,
                        jar_path,
                        deps_root,
                        public_key,
                        session,
                        repository_urls,
                        cache_index,
                        args.predicate_type,
                        args.fail_on_missing,
                        ignore_patterns,
                        attestations_dir,
                        not args.disable_artifactory_search,
                    ): jar_path
                    for jar_path, deps_root in jars
                }
                for future in as_completed(future_map):
                    res = future.result()
                    if res is not None:
                        results.append(res)
    except AuthenticationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        _gha_annotate("error", str(exc))
        return 1

    # Deterministic output ordering by filename
    results.sort(key=lambda r: (r.status != VerificationStatus.FAILED, r.filename))

    print_console_report(results)
    write_github_step_summary(results)
    if args.report_path:
        write_json_report(args.report_path, results, public_key_source, repository_urls)
    write_github_outputs(results, args.report_path or None)

    failed_count = sum(1 for r in results if r.status == VerificationStatus.FAILED)
    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
