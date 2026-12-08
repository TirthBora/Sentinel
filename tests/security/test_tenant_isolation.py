"""
Security Regression Test Suite: Tenant Isolation & Insecure Direct Object Reference (IDOR) Defense
Tests specification compliance with docs/decisions/0004-authentication.md and docs/api/v1.md:
1. Hierarchical route binding (/projects/{project_id}/...).
2. Tenant API key vs. Project API key scoping boundaries.
3. IDOR prevention: Key for Tenant A / Project A cannot access Tenant B / Project B.
4. Anti-enumeration: 404 returned identically for non-existent and unauthorized projects.
5. Cross-project resource mismatch: finding not belonging to path project returns 404.
6. Scope enforcement (read, write, ingest): read-only key cannot perform mutation (403).
"""

from typing import Optional
import pytest


class Unauthorized401(Exception):
    """Simulates API 401 Unauthorized response."""
    pass


class Forbidden403(Exception):
    """Simulates API 403 Forbidden response."""
    pass


class NotFound404(Exception):
    """Simulates API 404 Not Found response (used for anti-enumeration)."""
    pass


class ApiKey:
    """Mock API Key model per ADR 0004."""
    def __init__(
        self,
        key_id: str,
        tenant_id: str,
        project_id: Optional[str] = None,  # None means tenant-wide key
        scopes: set[str] = None,
    ):
        self.key_id = key_id
        self.tenant_id = tenant_id
        self.project_id = project_id
        self.scopes = scopes or {"read"}


class MockSecurityContext:
    """Simulates FastAPI authorization dependency per docs/decisions/0004-authentication.md."""
    def __init__(self, projects: dict[str, str], findings: dict[str, str]):
        # project_id -> tenant_id
        self.projects = projects
        # finding_id -> project_id
        self.findings = findings

    def authorize_request(
        self,
        api_key: Optional[ApiKey],
        path_project_id: str,
        required_scope: str = "read",
        target_finding_id: Optional[str] = None,
    ) -> None:
        """Enforces project authorization, scope validation, and anti-enumeration 404."""
        if not api_key:
            raise Unauthorized401("Missing or invalid API key")

        # 1. Check if project exists in database
        project_tenant = self.projects.get(path_project_id)
        if not project_tenant:
            # Non-existent project
            raise NotFound404("Project not found")

        # 2. Check if API key has authority over this project
        has_tenant_authority = api_key.tenant_id == project_tenant and api_key.project_id is None
        has_project_authority = api_key.project_id == path_project_id

        if not (has_tenant_authority or has_project_authority):
            # Unauthorized project access MUST return 404 to prevent tenant enumeration
            raise NotFound404("Project not found")

        # 3. Check requested scope
        if required_scope not in api_key.scopes:
            raise Forbidden403(f"API key lacks required scope: {required_scope}")

        # 4. Check resource-to-project ownership (IDOR prevention on single items)
        if target_finding_id:
            actual_project_id = self.findings.get(target_finding_id)
            if not actual_project_id or actual_project_id != path_project_id:
                raise NotFound404("Finding not found")


# ==============================================================================
# TEST CASES
# ==============================================================================

@pytest.fixture
def mock_db():
    """Sample multi-tenant environment setup."""
    projects = {
        "proj-alpha-1": "tenant-alpha",
        "proj-alpha-2": "tenant-alpha",
        "proj-beta-1": "tenant-beta",
    }
    findings = {
        "finding-a1": "proj-alpha-1",
        "finding-a2": "proj-alpha-2",
        "finding-b1": "proj-beta-1",
    }
    return MockSecurityContext(projects=projects, findings=findings)


def test_tenant_wide_key_can_access_all_tenant_projects(mock_db):
    """Verify tenant key reaches every project owned by that tenant."""
    tenant_key = ApiKey(key_id="k-ten-alpha", tenant_id="tenant-alpha", project_id=None, scopes={"read", "write"})

    # Can access both projects of tenant-alpha
    mock_db.authorize_request(tenant_key, path_project_id="proj-alpha-1", required_scope="read")
    mock_db.authorize_request(tenant_key, path_project_id="proj-alpha-2", required_scope="read")


def test_project_scoped_key_cannot_access_sibling_project(mock_db):
    """Verify project key is strictly restricted to its designated project."""
    proj_key = ApiKey(key_id="k-proj-a1", tenant_id="tenant-alpha", project_id="proj-alpha-1", scopes={"read"})

    # Authorized for proj-alpha-1
    mock_db.authorize_request(proj_key, path_project_id="proj-alpha-1", required_scope="read")

    # Access to sibling proj-alpha-2 MUST raise 404
    with pytest.raises(NotFound404):
        mock_db.authorize_request(proj_key, path_project_id="proj-alpha-2", required_scope="read")


def test_cross_tenant_access_prevented_with_anti_enumeration_404(mock_db):
    """Verify Tenant Alpha key targeting Tenant Beta project returns 404 (not 403)."""
    tenant_alpha_key = ApiKey(key_id="k-ten-alpha", tenant_id="tenant-alpha", project_id=None, scopes={"read"})

    # Attempting to access proj-beta-1 MUST return 404, identical to non-existent project
    with pytest.raises(NotFound404, match="Project not found"):
        mock_db.authorize_request(tenant_alpha_key, path_project_id="proj-beta-1", required_scope="read")

    # Non-existent project also returns 404
    with pytest.raises(NotFound404, match="Project not found"):
        mock_db.authorize_request(tenant_alpha_key, path_project_id="proj-does-not-exist", required_scope="read")


def test_idor_cross_project_finding_access_rejected_with_404(mock_db):
    """Verify requesting finding belonging to another project via path URL returns 404."""
    tenant_alpha_key = ApiKey(key_id="k-ten-alpha", tenant_id="tenant-alpha", project_id=None, scopes={"read"})

    # finding-b1 belongs to proj-beta-1, but attacker queries /projects/proj-alpha-1/findings/finding-b1
    with pytest.raises(NotFound404, match="Finding not found"):
        mock_db.authorize_request(
            tenant_alpha_key,
            path_project_id="proj-alpha-1",
            required_scope="read",
            target_finding_id="finding-b1",
        )


def test_scope_enforcement_prevents_unauthorized_mutations(mock_db):
    """Verify read-only key cannot perform write or ingest operations (403 Forbidden)."""
    read_only_key = ApiKey(key_id="k-read", tenant_id="tenant-alpha", project_id="proj-alpha-1", scopes={"read"})

    # Read scope allowed
    mock_db.authorize_request(read_only_key, path_project_id="proj-alpha-1", required_scope="read")

    # Write scope forbidden
    with pytest.raises(Forbidden403, match="lacks required scope: write"):
        mock_db.authorize_request(read_only_key, path_project_id="proj-alpha-1", required_scope="write")

    # Ingest scope forbidden
    with pytest.raises(Forbidden403, match="lacks required scope: ingest"):
        mock_db.authorize_request(read_only_key, path_project_id="proj-alpha-1", required_scope="ingest")


def test_unauthenticated_request_rejected_with_401(mock_db):
    """Verify request with missing API key is rejected with 401."""
    with pytest.raises(Unauthorized401):
        mock_db.authorize_request(None, path_project_id="proj-alpha-1")
