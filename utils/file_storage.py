"""
Async interface for S3 file operations

All files are stored in S3 with automatic folder organization.
Image files (covers, profile pictures) are automatically converted to WebP.

DB paths have a leading '/' (e.g. '/profile_pictures/uuid.jpg'),
S3 keys do not ('profile_pictures/uuid.jpg').
"""

import asyncio
import logging
import os
import uuid
from io import BytesIO

from fastapi import UploadFile

from ..storage import object_storage
from .image_processing import ImageProcessor
from .url_helpers import normalize_s3_key

logger = logging.getLogger(__name__)


class FileStorage:
    """
    Unified async interface for S3 file operations.

    Files are automatically placed in folders by type:
    - covers/ - program and article covers
    - profile_pictures/ - profile photos
    - schedules/ - program schedules
    - presentations/ - video presentations
    """

    VALID_FILE_TYPES = ["cover", "schedule", "profile_picture", "presentation"]

    @staticmethod
    async def save(file: UploadFile, file_type: str) -> str | None:
        """
        Save file to S3 with automatic WebP conversion for images.

        Args:
            file: Uploaded file
            file_type: File type (cover, schedule, profile_picture, presentation)

        Returns:
            S3 key (with folder prefix) or None on error

        Raises:
            ValueError: If file_type is invalid
        """
        if file_type not in FileStorage.VALID_FILE_TYPES:
            raise ValueError(
                f"file_type должен быть одним из {FileStorage.VALID_FILE_TYPES}, "
                f"получен: {file_type}"
            )

        if not file.filename:
            logger.error("Filename is empty")
            return None

        try:
            await file.seek(0)
            file_content = await file.read()
            # content_type верифицирован magic bytes в validate_upload_file()
            content_type: str | None = file.content_type or None

            should_convert = ImageProcessor.should_convert_to_webp(
                file.filename, file_type
            )

            if should_convert:
                try:
                    webp_buffer, webp_filename = await asyncio.to_thread(
                        ImageProcessor.convert_to_webp,
                        file_content,
                        file_type,
                        file.filename,
                    )

                    file_extension = os.path.splitext(webp_filename)[1]
                    unique_filename = f"{uuid.uuid4()}{file_extension}"

                    success, file_key = await object_storage.upload_file_from_object(
                        webp_buffer,
                        unique_filename,
                        storage_class="STANDARD",
                        file_type=file_type,
                        content_type="image/webp",
                    )

                    if success:
                        logger.info(
                            f"Image converted to WebP and uploaded: {file_key} "
                            f"(original: {file.filename})"
                        )
                        return file_key
                    else:
                        logger.error(
                            f"Failed to upload WebP file to S3: {unique_filename}"
                        )
                        return None

                except Exception as e:
                    logger.warning(
                        f"Failed to convert image to WebP, uploading original: {str(e)}"
                    )
                    should_convert = False

            if not should_convert:
                file_extension = os.path.splitext(file.filename)[1]
                unique_filename = f"{uuid.uuid4()}{file_extension}"

                file_obj = BytesIO(file_content)

                success, file_key = await object_storage.upload_file_from_object(
                    file_obj,
                    unique_filename,
                    storage_class="STANDARD",
                    file_type=file_type,
                    content_type=content_type,
                )

                if success:
                    logger.info(f"File uploaded to S3: {file_key} (type: {file_type})")
                    return file_key
                else:
                    logger.error(f"Failed to upload file to S3: {unique_filename}")
                    return None

        except (OSError, RuntimeError) as e:
            logger.error(f"Error saving file to S3: {str(e)}", exc_info=True)
            return None

    @staticmethod
    async def delete(file_key: str) -> bool:
        """Delete file from S3."""
        if not file_key:
            return False

        if file_key.startswith("/static/"):
            logger.info(f"Skipping deletion of legacy local file: {file_key}")
            return True

        s3_key = normalize_s3_key(file_key)
        if not s3_key:
            return False

        try:
            success = await object_storage.delete_object(s3_key)
            if success:
                logger.info(f"File deleted from S3: {s3_key}")
            else:
                logger.warning(f"Failed to delete file from S3: {s3_key}")
            return success
        except Exception as e:
            logger.error(f"Error deleting file from S3: {str(e)}", exc_info=True)
            return False

    @staticmethod
    async def get_url(file_key: str, expires_in: int = 3600) -> str | None:
        """Generate presigned URL for file access."""
        if not file_key:
            return None

        if file_key.startswith("/static/"):
            logger.warning(f"Cannot generate URL for legacy local file: {file_key}")
            return None

        s3_key = normalize_s3_key(file_key)
        if not s3_key:
            return None

        try:
            url = await object_storage.get_object_url(s3_key, expires_in)
            if url:
                logger.debug(f"Generated presigned URL for: {s3_key}")
            else:
                logger.warning(f"Failed to generate presigned URL for: {s3_key}")
            return url
        except Exception as e:
            logger.error(f"Error generating presigned URL: {str(e)}", exc_info=True)
            return None

    @staticmethod
    async def exists(file_key: str) -> bool:
        """Check if file exists in S3."""
        if not file_key:
            return False

        if file_key.startswith("/static/"):
            return False

        s3_key = normalize_s3_key(file_key)
        if not s3_key:
            return False

        try:
            return await object_storage.object_exists(s3_key)
        except Exception as e:
            logger.error(f"Error checking file existence: {str(e)}", exc_info=True)
            return False


async def save_file(file: UploadFile, file_type: str) -> str | None:
    """Save file to S3"""
    return await FileStorage.save(file, file_type)


async def delete_file(file_key: str) -> bool:
    """Delete file from S3"""
    return await FileStorage.delete(file_key)


async def get_file_url(file_key: str, expires_in: int = 3600) -> str | None:
    """Get presigned URL for file"""
    return await FileStorage.get_url(file_key, expires_in)
