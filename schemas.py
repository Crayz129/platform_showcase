from datetime import date, datetime
from typing import Annotated, Any, Literal, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    HttpUrl,
    SkipValidation,
    TypeAdapter,
    computed_field,
    field_validator,
    model_validator,
)

from app.config import settings
from app.utils import ensure_db_path, normalize_s3_key
from app.utils.phone_utils import normalize_phone

LanguageCode = Literal["en", "ru", "ar"]
ThemeCode = Literal["light", "dark"]
_http_url_adapter = TypeAdapter(HttpUrl)
_TEMP_FILE_STATUSES = ("uploading", "upload_failed", "upload_error")


# ---------------------------------------------------------------------------
# Reusable validators & helpers
# ---------------------------------------------------------------------------


def _coerce_to_date(value: Any) -> date | None:
    """Coerces datetime objects to date (needed for DateTime(timezone=True) ORM columns)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    return value


def _validate_http_url(value: Any) -> str:
    """Validates http(s) URL and returns a plain string."""
    parsed = _http_url_adapter.validate_python(value)
    return str(parsed)


def _validate_optional_http_url(value: Any) -> str | None:
    if value is None:
        return None
    return _validate_http_url(value)


HttpUrlStr = Annotated[str, BeforeValidator(_validate_http_url)]
OptionalHttpUrlStr = Annotated[str | None, BeforeValidator(_validate_optional_http_url)]


def _validate_phone_number(v: str | None) -> str | None:
    """
    Normalizes a phone number to E.164 format using libphonenumber.

    Examples:
        "+7 915 460 52 65" -> "+79154605265"
        "+77 701 234 56 78" -> "+777012345678"

    Raises:
        ValueError: If the number does not match any supported country format.
    """
    if v is None:
        return None

    normalized = normalize_phone(v)
    if normalized is None:
        raise ValueError(
            "Invalid phone number format. Expected E.164 with '+', e.g., +79154605265. "
            f"Got: {v}"
        )
    return normalized


ValidatedPhoneNumber = Annotated[str | None, BeforeValidator(_validate_phone_number)]
RawPhoneNumber = Annotated[str | None, SkipValidation]


def _normalize_storage_path(value: str | None) -> str | None:
    """Normalizes user-supplied file paths into a safe DB format (leading '/')."""
    if value is None:
        return None

    sanitized = value.strip()
    if not sanitized:
        return None

    sanitized = sanitized.replace("\\", "/")

    # Keep legacy local and external paths as-is
    if sanitized.startswith(("/static/", "http://", "https://")):
        return sanitized

    # Basic path-traversal protection
    parts = [segment for segment in sanitized.split("/") if segment]
    if any(part == ".." for part in parts):
        raise ValueError("Path traversal sequences are not allowed in file paths")

    normalized_key = normalize_s3_key(sanitized)
    return ensure_db_path(normalized_key)


def _validate_storage_file_value(value: Any) -> str:
    """Accepts temporary upload_* statuses, S3 keys, and HTTP URLs."""
    if value is None:
        raise ValueError("File path is required")

    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")

    sanitized = str(value).strip()
    if not sanitized:
        raise ValueError("File path cannot be empty")

    lowered = sanitized.lower()
    if any(lowered.startswith(status) for status in _TEMP_FILE_STATUSES):
        return sanitized

    if sanitized.startswith("/static/"):
        return sanitized

    if sanitized.startswith(("http://", "https://")):
        return _validate_http_url(sanitized)

    normalized = _normalize_storage_path(sanitized)
    if not normalized:
        raise ValueError("File path cannot be empty")
    return normalized


def _validate_optional_storage_file_value(value: Any) -> str | None:
    if value is None:
        return None
    return _validate_storage_file_value(value)


StorageFileStr = Annotated[str, BeforeValidator(_validate_storage_file_value)]
OptionalStorageFileStr = Annotated[
    str | None, BeforeValidator(_validate_optional_storage_file_value)
]


def _resolve_storage_url(path: str | None) -> str | None:
    """Converts a DB file path to a full CDN URL for API responses.

    Handles four path formats:
    - Legacy full URLs (LEGACY_APP_URL prefix) -> re-mapped to S3_CDN_URL
    - Already-absolute http(s) URLs -> returned as-is
    - Legacy local paths (/static/...) -> prefixed with BASE_URL
    - S3 keys (with or without leading '/') -> prefixed with S3_CDN_URL
    """
    if not path:
        return None

    legacy_url = settings.LEGACY_APP_URL
    if path.startswith(legacy_url):
        s3_key = path.removeprefix(f"{legacy_url}/")
        return f"{settings.S3_CDN_URL}/{s3_key}"

    if path.startswith(("http://", "https://")):
        return path

    if path.startswith("/static/"):
        return f"{settings.BASE_URL}{path}"

    s3_key = path.lstrip("/")
    return f"{settings.S3_CDN_URL}/{s3_key}"


# ---------------------------------------------------------------------------
# Auth schemas
# ---------------------------------------------------------------------------


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"


class TokenRefresh(BaseModel):
    refresh_token: str


class AccessToken(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"


class EmailVerificationRequest(BaseModel):
    token: str


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str


class OneTimePasswordRequest(BaseModel):
    email: EmailStr


class OneTimePasswordLogin(BaseModel):
    email: EmailStr
    one_time_password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class AutoLoginTokenRequest(BaseModel):
    """Request to generate an autologin token (admin-only)."""

    ttl_hours: int = Field(default=1000, ge=1, le=10000)


class AutoLoginTokenResponse(BaseModel):
    """Response containing an autologin token."""

    token: str
    login_url: str
    expires_at: datetime
    target_user_id: int
    target_user_email: str


# ---------------------------------------------------------------------------
# User schemas
# ---------------------------------------------------------------------------


class UserBase(BaseModel):
    """Base user schema for output (no input validation)."""

    email: str  # No EmailStr re-validation on read
    full_name: str
    city: str | None = None
    industry: str | None = None
    businesses: list[str] | None = None
    business_link: list[str | None] | None = None
    profile_picture: str | None = None
    phone: RawPhoneNumber = None
    role: str | None = None
    about: str | None = None
    region: str | None = None
    theme: ThemeCode = "light"

    model_config = ConfigDict(from_attributes=True, validate_assignment=False)


class UserCreate(BaseModel):
    """User creation schema (with input validation)."""

    email: EmailStr
    full_name: str = Field(max_length=255)
    city: str | None = Field(default=None, max_length=100)
    industry: str | None = Field(default=None, max_length=200)
    businesses: list[str] | None = None
    business_link: list[OptionalHttpUrlStr] | None = None
    profile_picture: str | None = None
    phone: ValidatedPhoneNumber = None
    password: str = Field(min_length=6, max_length=72)

    @model_validator(mode="after")
    def validate_business_links_alignment(self) -> Self:
        if self.businesses is not None and self.business_link is not None:
            if len(self.business_link) != len(self.businesses):
                raise ValueError(
                    "business_link must have the same length as businesses"
                )
        return self

    @field_validator("profile_picture", mode="before")
    @classmethod
    def normalize_profile_picture(cls, value: str | None) -> str | None:
        return _normalize_storage_path(value)


class UserUpdate(BaseModel):
    """User update schema (with input validation)."""

    email: EmailStr | None = None
    full_name: str | None = Field(default=None, max_length=255)
    city: str | None = Field(default=None, max_length=100)
    industry: str | None = Field(default=None, max_length=200)
    businesses: list[str] | None = None
    business_link: list[OptionalHttpUrlStr] | None = None
    profile_picture: str | None = None
    phone: ValidatedPhoneNumber = None
    password: str | None = Field(default=None, max_length=72)
    current_password: str | None = None
    role: str | None = None
    email_verified: bool | None = None
    preferred_language: LanguageCode | None = None
    about: str | None = None
    region: str | None = None
    theme: ThemeCode | None = None

    @field_validator("password", mode="before")
    @classmethod
    def empty_password_to_none(cls, v: str | None) -> str | None:
        """Convert empty string password to None (means: do not change password)."""
        if v == "":
            return None
        return v

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str | None) -> str | None:
        if v is not None and v not in ("user", "admin"):
            raise ValueError('Role must be either "user" or "admin"')
        return v

    @field_validator("profile_picture", mode="before")
    @classmethod
    def normalize_profile_picture(cls, value: str | None) -> str | None:
        return _normalize_storage_path(value)

    @model_validator(mode="after")
    def validate_business_links_alignment(self) -> Self:
        if self.businesses is not None and self.business_link is not None:
            if len(self.business_link) != len(self.businesses):
                raise ValueError(
                    "business_link must have the same length as businesses"
                )
        return self


class UserProfileUpdate(BaseModel):
    """Profile update schema (user-facing subset, with validation)."""

    email: EmailStr | None = None
    full_name: str | None = Field(default=None, max_length=255)
    city: str | None = Field(default=None, max_length=100)
    industry: str | None = Field(default=None, max_length=200)
    businesses: list[str] | None = None
    business_link: list[OptionalHttpUrlStr] | None = None
    phone: ValidatedPhoneNumber = None
    about: str | None = None
    region: str | None = None
    theme: ThemeCode | None = None

    @model_validator(mode="after")
    def validate_business_links_alignment(self) -> Self:
        if self.businesses is not None and self.business_link is not None:
            if len(self.business_link) != len(self.businesses):
                raise ValueError(
                    "business_link must have the same length as businesses"
                )
        return self


class UserProgramInfo(BaseModel):
    """Compact program info embedded in User responses."""

    id: int
    name_ru: str | None = None
    name_en: str | None = None
    description_ru: str | None = None
    description_en: str | None = None
    cover_file: str | None = None
    start_date_ru: date | None = None
    start_date_en: date | None = None
    is_active: bool
    access_granted_at: datetime

    @field_validator("start_date_ru", "start_date_en", mode="before")
    @classmethod
    def coerce_datetime_to_date(cls, v: Any) -> date | None:
        return _coerce_to_date(v)

    @computed_field
    @property
    def cover_file_url(self) -> str | None:
        return _resolve_storage_url(self.cover_file)

    model_config = ConfigDict(from_attributes=True)


class User(UserBase):
    """Full User response schema with computed CDN URLs."""

    id: int
    phone: RawPhoneNumber = None
    email_verified: bool
    email_verified_at: datetime | None = None
    is_active: bool
    preferred_language: LanguageCode = "en"
    programs: list[UserProgramInfo] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def profile_picture_url(self) -> str | None:
        return _resolve_storage_url(self.profile_picture)

    model_config = ConfigDict(from_attributes=True, validate_assignment=False)


# ---------------------------------------------------------------------------
# Program schemas
# ---------------------------------------------------------------------------


class ProgramBase(BaseModel):
    name_ru: str | None = None
    name_en: str | None = None
    description_ru: str | None = None
    description_en: str | None = None
    start_date_ru: date | None = None
    start_date_en: date | None = None

    @model_validator(mode="after")
    def validate_at_least_one_language(self) -> Self:
        """At least one language (name_ru or name_en) must be provided."""
        if not self.name_ru and not self.name_en:
            raise ValueError(
                "At least one language (name_ru or name_en) must be provided"
            )
        return self


class ProgramCreate(ProgramBase):
    pass


class ProgramCreateInternal(ProgramBase):
    """Internal schema with file paths (used by service layer, not API)."""

    cover_file: str | None = None
    schedule_file_ru: str | None = None
    schedule_file_en: str | None = None
    is_active: bool = True

    @field_validator(
        "cover_file", "schedule_file_ru", "schedule_file_en", mode="before"
    )
    @classmethod
    def normalize_file_paths(cls, value: str | None) -> str | None:
        return _normalize_storage_path(value)


class ProgramUpdate(BaseModel):
    name_ru: str | None = None
    name_en: str | None = None
    description_ru: str | None = None
    description_en: str | None = None
    start_date_ru: date | None = None
    start_date_en: date | None = None
    is_active: bool | None = None


class ProgramUpdateInternal(ProgramUpdate):
    """Internal schema with file paths (used by service layer, not API)."""

    cover_file: str | None = None
    schedule_file_ru: str | None = None
    schedule_file_en: str | None = None

    @field_validator(
        "cover_file", "schedule_file_ru", "schedule_file_en", mode="before"
    )
    @classmethod
    def normalize_file_paths(cls, value: str | None) -> str | None:
        return _normalize_storage_path(value)


class Program(BaseModel):
    """Full Program response schema."""

    id: int
    name_ru: str | None = None
    name_en: str | None = None
    description_ru: str | None = None
    description_en: str | None = None
    cover_file: str | None = None
    schedule_file_ru: str | None = None
    schedule_file_en: str | None = None
    start_date_ru: date | None = None
    start_date_en: date | None = None
    is_active: bool
    created_at: datetime
    updated_at: datetime

    @field_validator("start_date_ru", "start_date_en", mode="before")
    @classmethod
    def coerce_datetime_to_date(cls, v: Any) -> date | None:
        return _coerce_to_date(v)

    @computed_field
    @property
    def cover_file_url(self) -> str | None:
        return _resolve_storage_url(self.cover_file)

    model_config = ConfigDict(from_attributes=True)


class ProgramInviteLinkCreate(BaseModel):
    """Create an invite link for a program."""

    max_uses: int | None = Field(default=None, ge=1)


class ProgramInviteLinkResponse(BaseModel):
    """Invite link details."""

    id: int
    token: str
    join_url: str
    program_id: int
    program_name: str | None = None
    created_by_id: int
    created_by_email: str | None = None
    max_uses: int | None
    use_count: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ProgramInviteLinkList(BaseModel):
    """Paginated list of invite links."""

    items: list[ProgramInviteLinkResponse]
    total: int


class ProgramJoinResult(BaseModel):
    """Result of joining a program via invite link."""

    success: bool
    message: str
    program_id: int
    program_name: str | None = None
    already_had_access: bool = False
