"""
Direct async function tests for app/routers/auth.py.

Calls endpoint functions directly (bypassing ASGI/HTTP layer) so that
coverage.py tracks the function bodies in the main pytest asyncio event loop.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import User
from app.password import get_password_hash
from app.routers.auth import (
    _create_user_with_hashed_password,
    _get_user_by_email,
    _get_user_by_id,
    _get_user_by_phone,
    autologin,
    forgot_password,
    login,
    login_with_otp,
    logout,
    logout_all_devices,
    refresh_access_token,
    register,
    request_one_time_password,
    resend_verification,
    reset_password,
    verify_email,
)
from app.schemas import (
    EmailVerificationRequest,
    OneTimePasswordLogin,
    OneTimePasswordRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    TokenRefresh,
    UserCreate,
)
from app.services.async_auth_tokens import AsyncAuthTokenService

pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_request(user_agent: str = "test-agent", host: str = "127.0.0.1") -> MagicMock:
    """Create a minimal mock Request object accepted by auth endpoints."""
    request = MagicMock()
    request.headers = {"User-Agent": user_agent}
    request.client = MagicMock()
    request.client.host = host
    return request


class _MockFormData:
    """Minimal stand-in for OAuth2PasswordRequestForm."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        self.grant_type = "password"
        self.scopes = []
        self.client_id = None
        self.client_secret = None


async def _create_db_user(
    db: AsyncSession,
    email: str,
    password: str = "TestPass123!",
    is_active: bool = True,
    email_verified: bool = True,
    phone: str | None = None,
    locked_until: datetime | None = None,
) -> User:
    """Create a user directly via the async DB session."""
    user = User(
        email=email,
        full_name="Direct Test User",
        hashed_password=get_password_hash(password),
        role="user",
        is_active=is_active,
        email_verified=email_verified,
        phone=phone,
        locked_until=locked_until,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


# ---------------------------------------------------------------------------
# Helper function unit tests
# ---------------------------------------------------------------------------


class TestAuthHelpers:
    async def test_get_user_by_email_found(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "helper_found@example.com")
        result = await _get_user_by_email(test_async_db_session, "helper_found@example.com")
        assert result is not None
        assert result.email == "helper_found@example.com"

    async def test_get_user_by_email_not_found(self, test_async_db_session: AsyncSession) -> None:
        result = await _get_user_by_email(test_async_db_session, "ghost@example.com")
        assert result is None

    async def test_get_user_by_phone_found(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "phone_found@example.com", phone="+79161234567")
        result = await _get_user_by_phone(test_async_db_session, "+79161234567")
        assert result is not None

    async def test_get_user_by_phone_not_found(self, test_async_db_session: AsyncSession) -> None:
        result = await _get_user_by_phone(test_async_db_session, "+70000000000")
        assert result is None

    async def test_get_user_by_id_found(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "byid_found@example.com")
        result = await _get_user_by_id(test_async_db_session, user.id)
        assert result is not None
        assert result.id == user.id

    async def test_get_user_by_id_not_found(self, test_async_db_session: AsyncSession) -> None:
        result = await _get_user_by_id(test_async_db_session, 999_999)
        assert result is None

    async def test_create_user_with_hashed_password(self, test_async_db_session: AsyncSession) -> None:
        user_create = UserCreate(
            email="created_direct@example.com",
            full_name="Created Direct",
            password="SomePass123!",
        )
        result = await _create_user_with_hashed_password(test_async_db_session, user_create)
        assert result.email == "created_direct@example.com"
        assert result.hashed_password != "SomePass123!"
        assert result.role == "user"

    async def test_create_user_with_phone(self, test_async_db_session: AsyncSession) -> None:
        user_create = UserCreate(
            email="created_with_phone@example.com",
            full_name="Phone Direct",
            password="PhonePass123!",
            phone="+79161234599",
        )
        result = await _create_user_with_hashed_password(test_async_db_session, user_create)
        assert result.phone is not None


# ---------------------------------------------------------------------------
# login
# ---------------------------------------------------------------------------


class TestLoginDirect:
    async def test_login_success(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "login_ok@direct.com", "Pass123!")
        form = _MockFormData("login_ok@direct.com", "Pass123!")
        result = await login(form, _make_request(), test_async_db_session)
        assert "access_token" in result
        assert result["token_type"] == "bearer"
        assert "refresh_token" in result

    async def test_login_wrong_password(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "login_bad@direct.com", "RealPass123!")
        form = _MockFormData("login_bad@direct.com", "WrongPassword!")
        with pytest.raises(HTTPException) as exc:
            await login(form, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_user_not_found(self, test_async_db_session: AsyncSession) -> None:
        form = _MockFormData("no_such_user@direct.com", "Pass123!")
        with pytest.raises(HTTPException) as exc:
            await login(form, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_inactive_user(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "inactive_login@direct.com", "Pass123!", is_active=False)
        form = _MockFormData("inactive_login@direct.com", "Pass123!")
        with pytest.raises(HTTPException) as exc:
            await login(form, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_locked_user(self, test_async_db_session: AsyncSession) -> None:
        locked = datetime.now(UTC) + timedelta(hours=1)
        await _create_db_user(
            test_async_db_session,
            "locked_login@direct.com",
            "Pass123!",
            locked_until=locked,
        )
        form = _MockFormData("locked_login@direct.com", "Pass123!")
        with pytest.raises(HTTPException) as exc:
            await login(form, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401


# ---------------------------------------------------------------------------
# register
# ---------------------------------------------------------------------------


class TestRegisterDirect:
    async def test_register_success(self, test_async_db_session: AsyncSession) -> None:
        user_create = UserCreate(
            email="reg_ok@direct.com",
            full_name="Register OK",
            password="StrongPass123!",
        )
        result = await register(user_create, test_async_db_session)
        assert result.email == "reg_ok@direct.com"

    async def test_register_duplicate_email(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "reg_dup@direct.com")
        user_create = UserCreate(
            email="reg_dup@direct.com",
            full_name="Dup",
            password="StrongPass123!",
        )
        with pytest.raises(HTTPException) as exc:
            await register(user_create, test_async_db_session)
        assert exc.value.status_code == 400

    async def test_register_duplicate_phone(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "reg_phone1@direct.com", phone="+79161234568")
        user_create = UserCreate(
            email="reg_phone2@direct.com",
            full_name="Phone Dup",
            password="StrongPass123!",
            phone="+79161234568",
        )
        with pytest.raises(HTTPException) as exc:
            await register(user_create, test_async_db_session)
        assert exc.value.status_code == 400


# ---------------------------------------------------------------------------
# verify_email / resend_verification
# ---------------------------------------------------------------------------


class TestEmailVerificationDirect:
    async def test_verify_email_invalid_token(self, test_async_db_session: AsyncSession) -> None:
        payload = EmailVerificationRequest(token="completely-invalid-token")
        with pytest.raises(HTTPException) as exc:
            await verify_email(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 400

    async def test_verify_email_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "verifyok@direct.com", email_verified=False)
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.EMAIL_VERIFICATION)
        payload = EmailVerificationRequest(token=token.token)
        result = await verify_email(payload, _make_request(), test_async_db_session)
        assert "access_token" in result

    async def test_resend_verification_user_not_found(self, test_async_db_session: AsyncSession) -> None:
        payload = PasswordResetRequest(email="nobody_resend@direct.com")
        result = await resend_verification(payload, test_async_db_session)
        assert "message" in result

    async def test_resend_verification_already_verified(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(
            test_async_db_session, "already_verified@direct.com", email_verified=True
        )
        payload = PasswordResetRequest(email="already_verified@direct.com")
        with pytest.raises(HTTPException) as exc:
            await resend_verification(payload, test_async_db_session)
        assert exc.value.status_code == 400

    async def test_resend_verification_ok(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(
            test_async_db_session, "resend_ok@direct.com", email_verified=False
        )
        payload = PasswordResetRequest(email="resend_ok@direct.com")
        result = await resend_verification(payload, test_async_db_session)
        assert "message" in result


# ---------------------------------------------------------------------------
# forgot_password / reset_password
# ---------------------------------------------------------------------------


class TestPasswordResetDirect:
    async def test_forgot_password_user_not_found(self, test_async_db_session: AsyncSession) -> None:
        payload = PasswordResetRequest(email="nobody_forgot@direct.com")
        result = await forgot_password(payload, test_async_db_session)
        assert "message" in result

    async def test_forgot_password_ok(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "forgot_ok@direct.com")
        payload = PasswordResetRequest(email="forgot_ok@direct.com")
        result = await forgot_password(payload, test_async_db_session)
        assert "message" in result

    async def test_reset_password_invalid_token(self, test_async_db_session: AsyncSession) -> None:
        payload = PasswordResetConfirm(token="bad-reset-token", new_password="NewPass123!")
        with pytest.raises(HTTPException) as exc:
            await reset_password(payload, test_async_db_session)
        assert exc.value.status_code == 400

    async def test_reset_password_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "resetpwd_ok@direct.com")
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.PASSWORD_RESET)
        payload = PasswordResetConfirm(token=token.token, new_password="NewPass456!")
        result = await reset_password(payload, test_async_db_session)
        assert "message" in result


# ---------------------------------------------------------------------------
# OTP
# ---------------------------------------------------------------------------


class TestOtpDirect:
    async def test_request_otp_user_not_found(self, test_async_db_session: AsyncSession) -> None:
        payload = OneTimePasswordRequest(email="nootp@direct.com")
        result = await request_one_time_password(payload, test_async_db_session)
        assert "message" in result

    async def test_request_otp_inactive_user(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "otp_inactive@direct.com", is_active=False)
        payload = OneTimePasswordRequest(email="otp_inactive@direct.com")
        with pytest.raises(HTTPException) as exc:
            await request_one_time_password(payload, test_async_db_session)
        assert exc.value.status_code == 400

    async def test_request_otp_ok(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "otp_ok@direct.com", is_active=True)
        payload = OneTimePasswordRequest(email="otp_ok@direct.com")
        result = await request_one_time_password(payload, test_async_db_session)
        assert "message" in result

    async def test_login_otp_user_not_found(self, test_async_db_session: AsyncSession) -> None:
        payload = OneTimePasswordLogin(
            email="nouser_otp@direct.com", one_time_password="123456"
        )
        with pytest.raises(HTTPException) as exc:
            await login_with_otp(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_otp_invalid_otp(self, test_async_db_session: AsyncSession) -> None:
        await _create_db_user(test_async_db_session, "otp_bad@direct.com")
        payload = OneTimePasswordLogin(email="otp_bad@direct.com", one_time_password="000000")
        with pytest.raises(HTTPException) as exc:
            await login_with_otp(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_otp_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "otp_login_ok@direct.com", is_active=True)
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.ONE_TIME_PASSWORD)
        payload = OneTimePasswordLogin(
            email="otp_login_ok@direct.com", one_time_password=token.token
        )
        result = await login_with_otp(payload, _make_request(), test_async_db_session)
        assert "access_token" in result

    async def test_login_otp_inactive_user(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(
            test_async_db_session, "otp_inactive_login@direct.com", is_active=False
        )
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.ONE_TIME_PASSWORD)
        payload = OneTimePasswordLogin(
            email="otp_inactive_login@direct.com", one_time_password=token.token
        )
        with pytest.raises(HTTPException) as exc:
            await login_with_otp(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_otp_locked_user(self, test_async_db_session: AsyncSession) -> None:
        locked = datetime.now(UTC) + timedelta(hours=2)
        user = await _create_db_user(
            test_async_db_session,
            "otp_locked@direct.com",
            is_active=True,
            locked_until=locked,
        )
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.ONE_TIME_PASSWORD)
        payload = OneTimePasswordLogin(
            email="otp_locked@direct.com", one_time_password=token.token
        )
        with pytest.raises(HTTPException) as exc:
            await login_with_otp(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_login_otp_token_for_different_user(self, test_async_db_session: AsyncSession) -> None:
        """Token belongs to another user — mismatch check."""
        user_a = await _create_db_user(test_async_db_session, "otp_usera@direct.com")
        await _create_db_user(test_async_db_session, "otp_userb@direct.com")
        svc = AsyncAuthTokenService(test_async_db_session)
        # Create token for user_a but login with user_b's email
        token = await svc.create_token(user_a.id, AsyncAuthTokenService.ONE_TIME_PASSWORD)
        payload = OneTimePasswordLogin(
            email="otp_userb@direct.com", one_time_password=token.token
        )
        with pytest.raises(HTTPException) as exc:
            await login_with_otp(payload, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401


# ---------------------------------------------------------------------------
# refresh / logout
# ---------------------------------------------------------------------------


class TestRefreshLogoutDirect:
    async def test_refresh_invalid_token(self, test_async_db_session: AsyncSession) -> None:
        payload = TokenRefresh(refresh_token="invalid.jwt.token")
        with pytest.raises(HTTPException) as exc:
            await refresh_access_token(payload, test_async_db_session)
        assert exc.value.status_code == 401

    async def test_refresh_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "refresh_ok@direct.com")
        form = _MockFormData("refresh_ok@direct.com", "TestPass123!")
        tokens = await login(form, _make_request(), test_async_db_session)
        payload = TokenRefresh(refresh_token=tokens["refresh_token"])
        result = await refresh_access_token(payload, test_async_db_session)
        assert "access_token" in result

    async def test_refresh_inactive_user(self, test_async_db_session: AsyncSession) -> None:
        """Inactive user after valid token is in DB → should fail."""
        user = await _create_db_user(test_async_db_session, "refresh_inactive@direct.com")
        form = _MockFormData("refresh_inactive@direct.com", "TestPass123!")
        tokens = await login(form, _make_request(), test_async_db_session)

        # Deactivate user after token is saved
        user.is_active = False
        await test_async_db_session.commit()

        payload = TokenRefresh(refresh_token=tokens["refresh_token"])
        with pytest.raises(HTTPException) as exc:
            await refresh_access_token(payload, test_async_db_session)
        assert exc.value.status_code == 401

    async def test_logout_token_not_found(self, test_async_db_session: AsyncSession) -> None:
        payload = TokenRefresh(refresh_token="non.existent.token.xyz")
        with pytest.raises(HTTPException) as exc:
            await logout(payload, test_async_db_session)
        assert exc.value.status_code == 404

    async def test_logout_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "logout_ok@direct.com")
        form = _MockFormData("logout_ok@direct.com", "TestPass123!")
        tokens = await login(form, _make_request(), test_async_db_session)
        payload = TokenRefresh(refresh_token=tokens["refresh_token"])
        result = await logout(payload, test_async_db_session)
        assert "message" in result

    async def test_logout_all_devices(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "logoutall@direct.com")
        form = _MockFormData("logoutall@direct.com", "TestPass123!")
        await login(form, _make_request(), test_async_db_session)
        result = await logout_all_devices(user, test_async_db_session)
        assert "message" in result


# ---------------------------------------------------------------------------
# autologin
# ---------------------------------------------------------------------------


class TestAutologinDirect:
    async def test_autologin_invalid_token(self, test_async_db_session: AsyncSession) -> None:
        with pytest.raises(HTTPException) as exc:
            await autologin("bad-token-xyz", _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_autologin_success(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(test_async_db_session, "autologin_ok@direct.com", is_active=True)
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.AUTO_LOGIN)
        result = await autologin(token.token, _make_request(), test_async_db_session)
        # Should return a RedirectResponse (302)
        assert result.status_code == 302

    async def test_autologin_inactive_user(self, test_async_db_session: AsyncSession) -> None:
        user = await _create_db_user(
            test_async_db_session, "autologin_inactive@direct.com", is_active=False
        )
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.AUTO_LOGIN)
        with pytest.raises(HTTPException) as exc:
            await autologin(token.token, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401

    async def test_autologin_locked_user(self, test_async_db_session: AsyncSession) -> None:
        locked = datetime.now(UTC) + timedelta(hours=3)
        user = await _create_db_user(
            test_async_db_session,
            "autologin_locked@direct.com",
            is_active=True,
            locked_until=locked,
        )
        svc = AsyncAuthTokenService(test_async_db_session)
        token = await svc.create_token(user.id, AsyncAuthTokenService.AUTO_LOGIN)
        with pytest.raises(HTTPException) as exc:
            await autologin(token.token, _make_request(), test_async_db_session)
        assert exc.value.status_code == 401
