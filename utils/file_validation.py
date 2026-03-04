"""
Модуль для валидации загружаемых файлов
"""

import logging
from io import BytesIO

from fastapi import HTTPException, UploadFile, status
from PIL import Image, UnidentifiedImageError

from ..config import settings

logger = logging.getLogger(__name__)

try:
    import magic

    MAGIC_AVAILABLE = True
except ImportError:
    MAGIC_AVAILABLE = False
    logger.warning("python-magic not available, using fallback validation")


class FileValidator:
    """Валидатор загружаемых файлов"""

    def __init__(self):
        self.max_file_size = settings.MAX_FILE_SIZE_MB * 1024 * 1024
        self.allowed_types = settings.ALLOWED_FILE_TYPES.split(",")
        self.allowed_extensions = self._get_allowed_extensions()

    def _get_allowed_extensions(self) -> list[str]:
        """Получить список разрешенных расширений файлов"""
        extension_map = {
            "image/jpeg": [".jpg", ".jpeg"],
            "image/png": [".png"],
            "image/gif": [".gif"],
            "application/pdf": [".pdf"],
            "application/msword": [".doc"],
            "application/vnd.ms-powerpoint": [".ppt"],
            "application/vnd.openxmlformats-officedocument.presentationml.presentation": [
                ".pptx"
            ],
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document": [
                ".docx"
            ],
        }

        extensions = []
        for mime_type in self.allowed_types:
            if mime_type in extension_map:
                extensions.extend(extension_map[mime_type])

        return extensions

    async def validate_file(
        self, file: UploadFile, file_type: str | None = None
    ) -> tuple[bool, str, str | None]:
        """
        Валидировать загружаемый файл.

        Args:
            file: Загружаемый файл
            file_type: Тип файла (cover, schedule, presentation)

        Returns:
            Tuple[bool, str, str | None]: (is_valid, error_message, detected_mime_type)
        """
        if not file or not file.filename:
            return False, "Файл не предоставлен", None

        # Предварительная проверка по заявленному размеру (Content-Length)
        if file.size and file.size > self.max_file_size:
            return (
                False,
                f"Файл слишком большой. Максимальный размер: {settings.MAX_FILE_SIZE_MB}MB",
                None,
            )

        file_extension = file.filename.rsplit(".", 1)[-1].lower()
        file_extension = f".{file_extension}" if "." in file.filename else ""
        if file_extension not in self.allowed_extensions:
            return (
                False,
                f"Неподдерживаемый тип файла. Разрешенные типы: {', '.join(self.allowed_extensions)}",
                None,
            )

        await file.seek(0)
        file_content = await file.read()
        await file.seek(0)

        # Точная проверка размера по фактическому содержимому
        if len(file_content) > self.max_file_size:
            return (
                False,
                f"Файл слишком большой. Максимальный размер: {settings.MAX_FILE_SIZE_MB}MB",
                None,
            )

        if MAGIC_AVAILABLE:
            mime_type = magic.from_buffer(file_content, mime=True)
        else:
            mime_type = self._guess_mime_from_extension_and_content(
                file_extension, file_content
            )
            if mime_type is None:
                logger.warning(
                    "python-magic not available, fallback validation failed for file"
                )
                return (
                    False,
                    "Cannot determine file type. Please install python-magic for better validation.",
                    None,
                )

        if mime_type not in self.allowed_types:
            return (
                False,
                f"Неподдерживаемый MIME тип: {mime_type}. Разрешенные типы: {', '.join(self.allowed_types)}",
                None,
            )

        if file_type == "cover":
            if not self._validate_image_file(file_content, mime_type):
                return False, "Неверный формат изображения для обложки", None
        elif file_type == "schedule":
            if not self._validate_document_file(file_content, mime_type):
                return False, "Неверный формат документа для расписания", None
        elif file_type == "presentation":
            if not self._validate_document_file(file_content, mime_type):
                return False, "Неверный формат документа для презентации", None
        elif file_type == "profile_picture":
            if not self._validate_image_file(file_content, mime_type):
                return False, "Неверный формат изображения для профиля", None

        return True, "Файл прошел валидацию", mime_type

    def _guess_mime_from_extension_and_content(
        self, extension: str, content: bytes
    ) -> str | None:
        """
        Fallback определения MIME-типа по расширению и валидации содержимого.
        Используется когда python-magic недоступен.
        """
        extension_to_mime = {
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".png": "image/png",
            ".gif": "image/gif",
            ".pdf": "application/pdf",
            ".doc": "application/msword",
            ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".ppt": "application/vnd.ms-powerpoint",
            ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        }

        mime_type = extension_to_mime.get(extension)
        if not mime_type:
            return None

        # Дополнительная валидация содержимого по magic bytes
        if mime_type.startswith("image/"):
            try:
                image = Image.open(BytesIO(content))
                image.verify()
                return mime_type
            except (UnidentifiedImageError, OSError, ValueError):
                logger.warning(
                    f"Image content validation failed for extension {extension}"
                )
                return None
        elif mime_type == "application/pdf":
            return mime_type if content[:4] == b"%PDF" else None
        elif mime_type in (
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.ms-powerpoint",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ):
            # DOCX/PPTX — ZIP-контейнер (PK); DOC/PPT — OLE2 (D0CF)
            if content[:2] in (b"PK", b"\xd0\xcf"):
                return mime_type
            return None

        return mime_type

    def _validate_image_file(self, file_content: bytes, mime_type: str) -> bool:
        """Валидация изображения"""
        if not mime_type.startswith("image/"):
            return False

        try:
            with Image.open(BytesIO(file_content)) as image:
                width, height = image.size
                if width < 100 or height < 100:
                    logger.warning(f"Изображение слишком маленькое: {width}x{height}")
                    return False
                if width > 4000 or height > 4000:
                    logger.warning(f"Изображение слишком большое: {width}x{height}")
                    return False
            return True
        except (UnidentifiedImageError, OSError, ValueError) as e:
            logger.error(f"Ошибка валидации изображения: {str(e)}")
            return False

    def _validate_document_file(self, file_content: bytes, mime_type: str) -> bool:
        """Валидация документа"""
        if not (
            mime_type.startswith("application/pdf")
            or mime_type.startswith("application/msword")
            or mime_type.startswith("application/vnd.openxmlformats-officedocument")
            or mime_type == "application/vnd.ms-powerpoint"
        ):
            return False

        if len(file_content) < 100:
            logger.warning("Документ слишком маленький")
            return False

        return True


# Глобальный экземпляр валидатора
file_validator = FileValidator()


async def validate_upload_file(file: UploadFile, file_type: str | None = None) -> UploadFile:
    """
    Валидировать загружаемый файл и вернуть его или выбросить исключение.

    Записывает обнаруженный MIME-тип в file.content_type для последующего
    использования при загрузке в S3.

    Args:
        file: Загружаемый файл
        file_type: Тип файла (cover, schedule, presentation)

    Returns:
        UploadFile: Валидный файл с обновлённым content_type

    Raises:
        HTTPException: Если файл не прошел валидацию
    """
    is_valid, error_message, detected_mime = await file_validator.validate_file(
        file, file_type
    )

    if not is_valid:
        logger.warning(
            f"Security event: invalid_file_upload - "
            f"Attempted to upload invalid file: {file.filename if file else 'None'} - "
            f"{error_message}",
            extra={
                "event_type": "invalid_file_upload",
                "details": f"Attempted to upload invalid file: {file.filename if file else 'None'} - {error_message}",
            },
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=error_message
        )

    # Перезаписываем content_type верифицированным значением из magic bytes
    if detected_mime:
        file.content_type = detected_mime

    return file
