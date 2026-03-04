import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError, jwt
from sqlalchemy.ext.asyncio import AsyncSession

from .. import schemas
from ..config import settings
from ..db import get_async_db
from ..models import User
from ..password import get_password_hash, verify_password
from ..repositories.users import async_user_repo
from ..security import create_access_token, create_refresh_token, get_current_user
from ..services.auth_tokens import AsyncAuthTokenService
from ..services.refresh_tokens import AsyncRefreshTokenService
from ..services.email import (
    send_otp_email,
    send_password_changed_notification,
    send_password_reset_email,
    send_verification_email,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Authentication"])

_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


def _get_callback_html() -> str:
    """Функция для ленивой загрузки HTML-шаблона для callback с кешированием на уровне модуля"""
    if not hasattr(_get_callback_html, "_cache"):
        template_path = _TEMPLATE_DIR / "callback.html"
        try:
            _get_callback_html._cache = template_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            logger.error("callback.html template not found")
            _get_callback_html._cache = (
                "<html><body><h1>System error: template not found</h1></body></html>"
            )
    return _get_callback_html._cache


async def _issue_tokens_for_user(
    user: User, db: AsyncSession, request: Request
) -> tuple[str, str]:
    """Вспомогательная функция для создания access и refresh токенов для пользователя"""
    access_token = create_access_token(data={"sub": user.email})
    refresh_token = create_refresh_token(data={"sub": user.email})

    refresh_token_service = AsyncRefreshTokenService(db)
    device_info = request.headers.get("User-Agent")
    client_host = request.client.host if request.client else None

    await refresh_token_service.create_refresh_token(
        user_id=user.id,
        token=refresh_token,
        device_info=device_info,
        ip_address=client_host,
    )
    return access_token, refresh_token


@router.post("/login", response_model=schemas.Token)
async def login(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    user = await async_user_repo.get_by_email(db, email=form_data.username)

    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account is disabled"
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked",
        )

    access_token, refresh_token = await _issue_tokens_for_user(user, db, request)

    logger.info(f"User {user.id} logged in successfully")

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post("/register", response_model=schemas.User)
async def register(
    user_in: schemas.UserCreate,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    if await async_user_repo.get_by_email(db, email=user_in.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists",
        )

    if user_in.phone and await async_user_repo.get_by_phone(
        db, phone=str(user_in.phone)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this phone already exists",
        )

    user = await async_user_repo.create(db, obj_in=user_in)

    try:
        token_service = AsyncAuthTokenService(db)
        token = await token_service.create_token(
            user.id, AsyncAuthTokenService.EMAIL_VERIFICATION
        )
        send_verification_email(
            user_email=user.email,
            user_name=user.full_name,
            verification_token=token.token,
        )
        logger.info(f"Verification email sent to user {user.id}")
    except Exception as e:
        logger.error(f"Registration failed for {user.email}: {str(e)}")
        await async_user_repo.delete(db, id=user.id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to complete registration process. Please try again.",
        ) from e

    return user


@router.post("/verify-email", response_model=schemas.Token)
async def verify_email(
    verification_request: schemas.EmailVerificationRequest,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Подтверждение email по токену и автоматический вход"""
    token_service = AsyncAuthTokenService(db)
    auth_token = await token_service.verify_token(
        verification_request.token, AsyncAuthTokenService.EMAIL_VERIFICATION
    )

    if not auth_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token",
        )

    user = await async_user_repo.get(db, id=auth_token.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked",
        )

    user.email_verified = True
    user.email_verified_at = datetime.now(UTC)
    await db.commit()

    access_token, refresh_token = await _issue_tokens_for_user(user, db, request)

    logger.info(f"Email verified and auto-logged in for user {user.id}")

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post("/resend-verification")
async def resend_verification(
    email: schemas.PasswordResetRequest,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Повторная отправка письма с подтверждением"""
    user = await async_user_repo.get_by_email(db, email=email.email)
    if not user:
        return {"message": "If the email exists, verification link has been sent"}

    if user.email_verified:
        return {"message": "If the email exists, verification link has been sent"}

    try:
        token_service = AsyncAuthTokenService(db)
        token = await token_service.create_token(
            user.id, AsyncAuthTokenService.EMAIL_VERIFICATION
        )
        send_verification_email(
            user_email=user.email,
            user_name=user.full_name,
            verification_token=token.token,
        )
        logger.info(f"Verification email resent to user {user.id}")
    except Exception as e:
        logger.error(f"Failed to resend verification email: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send verification email",
        ) from e

    return {"message": "If the email exists, verification link has been sent"}


@router.post("/forgot-password")
async def forgot_password(
    request: schemas.PasswordResetRequest,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Запрос на сброс пароля"""
    user = await async_user_repo.get_by_email(db, email=request.email)
    if not user:
        return {"message": "Password reset email sent"}

    try:
        token_service = AsyncAuthTokenService(db)
        token = await token_service.create_token(
            user.id, AsyncAuthTokenService.PASSWORD_RESET
        )
        send_password_reset_email(user.email, user.full_name, token.token)
        logger.info(f"Password reset email sent to user {user.id}")
    except Exception as e:
        logger.error(f"Failed to send password reset email: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send password reset email",
        ) from e

    return {"message": "Password reset email sent"}


@router.post("/reset-password")
async def reset_password(
    request: schemas.PasswordResetConfirm,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Сброс пароля по токену"""
    token_service = AsyncAuthTokenService(db)
    auth_token = await token_service.verify_token(
        request.token, AsyncAuthTokenService.PASSWORD_RESET
    )

    if not auth_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    user = await async_user_repo.get(db, id=auth_token.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    user.hashed_password = get_password_hash(request.new_password)
    await db.commit()

    try:
        send_password_changed_notification(user.email, user.full_name)
    except Exception as e:
        logger.error(f"Failed to send password change notification: {str(e)}")

    logger.info(f"Password reset for user {user.id}")
    return {"message": "Password reset successfully"}


@router.post("/request-otp")
async def request_one_time_password(
    request: schemas.OneTimePasswordRequest,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Запрос одноразового пароля"""
    user = await async_user_repo.get_by_email(db, email=request.email)
    if not user:
        return {"message": "If the email exists, one-time password has been sent"}

    if not user.is_active:
        return {"message": "If the email exists, one-time password has been sent"}

    if user.locked_until and user.locked_until > datetime.now(UTC):
        return {"message": "If the email exists, one-time password has been sent"}

    try:
        token_service = AsyncAuthTokenService(db)
        token = await token_service.create_token(
            user.id, AsyncAuthTokenService.ONE_TIME_PASSWORD
        )
        send_otp_email(user.email, user.full_name, token.token)
        logger.info(f"One-time password sent to user {user.id}")
    except Exception as e:
        logger.error(f"Failed to send one-time password: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send one-time password",
        ) from e

    return {"message": "If the email exists, one-time password has been sent"}


@router.post("/login-otp", response_model=schemas.Token)
async def login_with_otp(
    request_data: schemas.OneTimePasswordLogin,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Вход по одноразовому паролю"""
    user = await async_user_repo.get_by_email(db, email=request_data.email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials"
        )

    token_service = AsyncAuthTokenService(db)
    auth_token = await token_service.verify_token(
        request_data.one_time_password, AsyncAuthTokenService.ONE_TIME_PASSWORD
    )

    if not auth_token or auth_token.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired one-time password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account is disabled"
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked",
        )

    access_token, refresh_token = await _issue_tokens_for_user(user, db, request)

    logger.info(f"User {user.id} logged in with OTP")

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
    }


@router.post("/refresh", response_model=schemas.AccessToken)
async def refresh_access_token(
    token_data: schemas.TokenRefresh,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Обновление access токена с помощью refresh токена"""

    refresh_token_service = AsyncRefreshTokenService(db)
    refresh_token_record = await refresh_token_service.verify_refresh_token(
        token_data.refresh_token
    )

    if not refresh_token_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = jwt.decode(
            token_data.refresh_token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
        username: str = payload.get("sub")
        token_type: str = payload.get("type")

        if username is None or token_type != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    except jwt.ExpiredSignatureError as exc:
        await refresh_token_service.revoke_token(token_data.refresh_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = await async_user_repo.get_by_email(db, email=username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account is disabled"
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked",
        )

    new_access_token = create_access_token(data={"sub": user.email})

    logger.info(f"Access token refreshed for user {user.id}")

    return {"access_token": new_access_token, "token_type": "bearer"}


@router.post("/logout")
async def logout(
    token_data: schemas.TokenRefresh,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Выход из системы - отзыв refresh токена"""

    refresh_token_service = AsyncRefreshTokenService(db)
    revoked = await refresh_token_service.revoke_token(token_data.refresh_token)

    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Refresh token not found"
        )

    logger.info("User logged out, refresh token revoked")

    return {"message": "Successfully logged out"}


@router.post("/logout-all")
async def logout_all_devices(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """Выход из всех устройств - отзыв всех refresh токенов пользователя"""

    refresh_token_service = AsyncRefreshTokenService(db)
    count = await refresh_token_service.revoke_all_user_tokens(current_user.id)

    logger.info(
        f"User {current_user.id} logged out from all devices, {count} tokens revoked"
    )

    return {"message": f"Successfully logged out from {count} device(s)"}


@router.get("/autologin/{token}")
async def autologin(
    token: str,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_async_db)],
):
    """
    Автоматический вход по токену автологина
    """
    token_service = AsyncAuthTokenService(db)
    auth_token = await token_service.validate_autologin_token(token)

    if not auth_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired autologin token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = await async_user_repo.get(db, id=auth_token.user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Account is disabled"
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is temporarily locked",
        )

    access_token, refresh_token = await _issue_tokens_for_user(user, db, request)

    logger.warning(
        f"SECURITY: User {user.id} logged in via autologin token, "
        f"token_id={auth_token.id}"
    )

    redirect_params = urlencode(
        {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
        }
    )

    redirect_url = f"{settings.BASE_URL}/auth/callback#{redirect_params}"

    return RedirectResponse(url=redirect_url, status_code=302)


@router.get("/callback", include_in_schema=False)
async def auth_callback() -> HTMLResponse:
    """
    Вспомогательный endpoint для обработки редиректа после автологина.
    Загружает и возвращает HTML шаблон, который извлекает токены из URL
    """
    html_content = _get_callback_html()

    return HTMLResponse(
        content=html_content,
        status_code=status.HTTP_200_OK,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
        },
    )
