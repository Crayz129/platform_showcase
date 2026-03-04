"""
Global test configuration and fixtures.

Uses PostgreSQL for all tests (same as CI). Requires a running PostgreSQL instance.
Local: `docker-compose up -d postgres` then create DB `app_test`.
CI: PostgreSQL service is configured in .github/workflows/ci-cd.yml.
"""

import os
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

# Ensure required Settings env vars are present before importing app modules.
# Use PostgreSQL by default; fall back to env var if set (e.g., CI overrides).
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+psycopg://user:password@localhost:5432/app_test",
)
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ.setdefault("OBJECT_STORAGE_KEY_ID", "test-key-id")
os.environ.setdefault("OBJECT_STORAGE_SECRET_ACCESS_KEY", "test-secret")
os.environ.setdefault("OBJECT_STORAGE_BUCKET_NAME", "test-bucket")
os.environ.setdefault("EMAIL_API_KEY", "test-email-api-key")
os.environ.setdefault("EMAIL_WEBHOOK_SIGNING_KEY", "test-email-webhook-key")
os.environ.setdefault("EMAIL_PUBLIC_KEY", "test-email-public-key")

from app.config import settings
from app.db import Base, get_async_db
from app.main import app
from app.models import Program, User
from app.password import get_password_hash
from app.security import create_access_token

# ---------------------------------------------------------------------------
# Database URL helpers
# ---------------------------------------------------------------------------

def _get_base_url() -> str:
    """Get base DATABASE_URL and normalize to psycopg driver."""
    url = os.environ.get(
        "DATABASE_URL",
        "postgresql+psycopg://user:password@localhost:5432/app_test",
    )
    if "asyncpg" in url:
        url = url.replace("postgresql+asyncpg", "postgresql+psycopg")
    elif "://" in url and "+psycopg" not in url and "postgresql" in url:
        url = url.replace("postgresql://", "postgresql+psycopg://")
    return url


def _get_worker_db_url() -> URL:
    """Return a SQLAlchemy URL object for this xdist worker.

    Worker gw0 -> app_test_gw0, gw1 -> app_test_gw1, etc.
    Single-process run (no worker_id) -> no suffix.

    Returns a URL object (not str) to preserve the password — SQLAlchemy's
    URL.__str__() redacts the password with *** which breaks create_engine().
    """
    base: URL = make_url(_get_base_url())
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")
    if worker_id:
        base = base.set(database=f"{base.database}_{worker_id}")
    return base


def _get_sync_url() -> URL:
    """Sync psycopg URL object for this worker."""
    return _get_worker_db_url()


def _get_async_url() -> URL:
    """Async asyncpg URL object for this worker."""
    return _get_worker_db_url().set(drivername="postgresql+asyncpg")


# ---------------------------------------------------------------------------
# Worker database creation (for pytest-xdist parallel runs)
# ---------------------------------------------------------------------------

def _ensure_worker_db_exists() -> None:
    """Create the per-worker database if it does not exist yet.

    Connects to the base URL's default DB (e.g. 'postgres') to issue CREATE DATABASE.
    Only relevant when PYTEST_XDIST_WORKER is set (parallel mode).
    """
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")
    if not worker_id:
        return  # single-process run, DB should exist already

    worker_url = make_url(_get_worker_db_url())
    target_db = worker_url.database  # e.g. "app_test_gw0"

    admin_url = worker_url.set(database="postgres")
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :db"),
                {"db": target_db},
            ).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{target_db}"'))
    finally:
        admin_engine.dispose()


# ---------------------------------------------------------------------------
# Production safety guard
# ---------------------------------------------------------------------------

def _assert_not_production() -> None:
    """Abort immediately if we are accidentally pointed at a production database.

    Checks two independent signals:
    1. ENVIRONMENT env var must NOT be 'production'.
    2. DATABASE_URL must contain one of the known test DB name substrings.

    This prevents TRUNCATE from ever touching a production database.
    """
    if os.environ.get("ENVIRONMENT") == "production":
        raise RuntimeError(
            "SAFETY ABORT: ENVIRONMENT=production detected. "
            "Refusing to run tests against production environment."
        )

    db_url = os.environ.get("DATABASE_URL", "")
    safe_db_names = ("app_test", "test_database", "test_db", ":memory:")
    if db_url and not any(name in db_url for name in safe_db_names):
        raise RuntimeError(
            f"SAFETY ABORT: DATABASE_URL does not look like a test database.\n"
            f"  URL: {db_url!r}\n"
            f"  Expected one of {safe_db_names} in the DB name.\n"
            f"  Set ENVIRONMENT=test or use a database named '*test*' to proceed."
        )


_assert_not_production()


# ---------------------------------------------------------------------------
# Session-scoped engines — created once per test run
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def test_engine():
    """Sync PostgreSQL engine (psycopg) — for factory fixtures and direct DB access."""
    _ensure_worker_db_exists()
    engine = create_engine(_get_sync_url(), echo=False, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def test_async_engine(test_engine):
    """Async PostgreSQL engine (asyncpg) — session-scoped for performance.

    loop_scope="session" pins this fixture to the session-wide event loop,
    so all tests share one connection pool instead of creating a new one per test.
    """
    engine = create_async_engine(_get_async_url(), echo=False, pool_pre_ping=True)
    yield engine
    await engine.dispose()


# ---------------------------------------------------------------------------
# Function-scoped sessions with cleanup
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def test_db_session(test_engine):
    """Sync database session. Cleanup: TRUNCATE all tables after each test."""
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        table_names = ", ".join(
            f'"{t.name}"' for t in reversed(Base.metadata.sorted_tables)
        )
        with test_engine.connect() as conn:
            conn.execute(text("SET session_replication_role = 'replica'"))
            conn.execute(text(f"TRUNCATE TABLE {table_names} CASCADE"))
            conn.execute(text("SET session_replication_role = 'origin'"))
            conn.commit()


@pytest_asyncio.fixture(scope="function", loop_scope="function")
async def test_async_db_session(test_engine):
    """Async database session for direct use in async tests.

    Uses NullPool to avoid "Future attached to a different loop" errors between
    the function-scoped test loop and any cached connections.
    """
    from sqlalchemy.pool import NullPool

    async_engine = create_async_engine(_get_async_url(), poolclass=NullPool, echo=False)
    async_session_factory = async_sessionmaker(
        async_engine, class_=AsyncSession, expire_on_commit=False
    )
    async with async_session_factory() as session:
        yield session

    async with async_engine.connect() as conn:
        table_names = ", ".join(
            f'"{t.name}"' for t in reversed(Base.metadata.sorted_tables)
        )
        await conn.execute(text("SET session_replication_role = 'replica'"))
        await conn.execute(text(f"TRUNCATE TABLE {table_names} CASCADE"))
        await conn.execute(text("SET session_replication_role = 'origin'"))
        await conn.commit()
    await async_engine.dispose()


# ---------------------------------------------------------------------------
# Test clients with DB override
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def client(test_db_session):
    """Sync test client with database override.

    Uses NullPool to avoid event loop conflicts between TestClient's per-request
    event loop and the session-scoped asyncpg pool.
    """
    from sqlalchemy.pool import NullPool

    async_engine = create_async_engine(_get_async_url(), poolclass=NullPool, echo=False)
    async_session_factory = async_sessionmaker(
        async_engine, class_=AsyncSession, expire_on_commit=False
    )

    async def override_get_async_db():
        async with async_session_factory() as session:
            yield session

    app.dependency_overrides[get_async_db] = override_get_async_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    async_engine.sync_engine.dispose()


@pytest_asyncio.fixture(scope="function", loop_scope="function")
async def async_client(test_engine):
    """Async test client using httpx.AsyncClient with ASGITransport."""
    from sqlalchemy.pool import NullPool

    async_engine = create_async_engine(_get_async_url(), poolclass=NullPool, echo=False)

    async def override_get_async_db():
        async_session = async_sessionmaker(
            async_engine, class_=AsyncSession, expire_on_commit=False
        )
        async with async_session() as session:
            yield session

    app.dependency_overrides[get_async_db] = override_get_async_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
    await async_engine.dispose()


# ---------------------------------------------------------------------------
# External service mocks
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def auto_mock_email_service():
    """Prevent real email sending in all tests."""
    with patch(
        "app.services.email.email_service.send_email_api", new_callable=AsyncMock
    ) as mock:
        mock.return_value = {"id": "test-message-id", "message": "Queued"}
        yield mock


@pytest.fixture(autouse=True)
def mock_s3_storage():
    """Prevent real S3 calls in all tests."""
    targets = [
        "app.storage.object_storage",
        "app.utils.file_storage.object_storage",
        "app.main.object_storage",
    ]
    with patch(targets[0]) as m0, patch(targets[1]) as m1, patch(targets[2]) as m2:
        for mock in (m0, m1, m2):
            mock.upload_file_from_object = AsyncMock(return_value=(True, "/covers/test-uuid.webp"))
            mock.upload_file_from_path = AsyncMock(return_value=(True, "/schedules/test-uuid.pdf"))
            mock.delete_object = AsyncMock(return_value=True)
            mock.get_object_url = AsyncMock(return_value="https://s3.example.com/test-url")
            mock.object_exists = AsyncMock(return_value=True)
            mock.start = AsyncMock(return_value=None)
            mock.stop = AsyncMock(return_value=None)
        yield m0


@pytest.fixture(autouse=True)
def mock_settings():
    """Override rate limits for tests; DB and other settings stay unchanged."""
    patches = []
    overrides = {
        "SECRET_KEY": "test-secret-key-for-testing-purposes-only",
        "RATE_LIMIT_PER_MINUTE": 1000,
        "RATE_LIMIT_AUTH_PER_MINUTE": 1000,
        "RATE_LIMIT_REGISTRATION_PER_HOUR": 1000,
        "RATE_LIMIT_PASSWORD_RESET_PER_HOUR": 1000,
        "RATE_LIMIT_FILE_UPLOAD_PER_MINUTE": 1000,
        "RATE_LIMIT_API_PER_MINUTE": 1000,
    }
    for attr, value in overrides.items():
        if hasattr(settings, attr):
            p = patch.object(settings, attr, value)
            p.start()
            patches.append(p)
    yield settings
    for p in patches:
        p.stop()


# ---------------------------------------------------------------------------
# Factory fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def create_test_user(test_db_session):
    """Factory fixture: create a User directly in the DB."""

    def _create(
        email="testuser@example.com",
        full_name="Test User",
        password="testpassword123",
        role="user",
        email_verified=True,
        is_active=True,
    ):
        user = User(
            email=email,
            full_name=full_name,
            hashed_password=get_password_hash(password),
            role=role,
            email_verified=email_verified,
            is_active=is_active,
        )
        test_db_session.add(user)
        test_db_session.commit()
        test_db_session.refresh(user)
        return user

    return _create


@pytest_asyncio.fixture(loop_scope="function")
async def create_async_test_user(test_async_db_session):
    """Async factory: use when the test also uses test_async_db_session
    to avoid cross-session deadlocks between psycopg and asyncpg connections.
    """

    async def _create(
        email="testuser@example.com",
        full_name="Test User",
        password="testpassword123",
        role="user",
        email_verified=True,
        is_active=True,
    ):
        user = User(
            email=email,
            full_name=full_name,
            hashed_password=get_password_hash(password),
            role=role,
            email_verified=email_verified,
            is_active=is_active,
        )
        test_async_db_session.add(user)
        await test_async_db_session.commit()
        await test_async_db_session.refresh(user)
        return user

    return _create


@pytest.fixture
def create_test_program(test_db_session):
    """Factory fixture: create a Program directly in the DB."""

    def _create(
        name_ru="Test Program",
        name_en="Test Program",
        description_ru="Test program description",
        description_en="Test program description",
        cover_file=None,
        schedule_file_ru=None,
        schedule_file_en=None,
        start_date_ru=None,
        start_date_en=None,
    ):
        program = Program(
            name_ru=name_ru,
            name_en=name_en,
            description_ru=description_ru,
            description_en=description_en,
            cover_file=cover_file,
            schedule_file_ru=schedule_file_ru,
            schedule_file_en=schedule_file_en,
            start_date_ru=start_date_ru,
            start_date_en=start_date_en,
        )
        test_db_session.add(program)
        test_db_session.commit()
        test_db_session.refresh(program)
        return program

    return _create


# ---------------------------------------------------------------------------
# Convenience fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def authenticated_user(create_test_user):
    return create_test_user()


@pytest.fixture
def admin_user(create_test_user):
    return create_test_user(email="admin@example.com", full_name="Admin User", role="admin")


@pytest.fixture
def test_program(create_test_program):
    return create_test_program()


@pytest.fixture
def user_token(authenticated_user):
    return create_access_token(data={"sub": authenticated_user.email})


@pytest.fixture
def admin_token(admin_user):
    return create_access_token(data={"sub": admin_user.email})


@pytest.fixture
def auth_headers(user_token):
    return {"Authorization": f"Bearer {user_token}"}


@pytest.fixture
def admin_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}
