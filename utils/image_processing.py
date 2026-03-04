"""
Модуль для обработки изображений: конвертация в WebP, ресайзинг, оптимизация
"""

import logging
from io import BytesIO

from PIL import Image

logger = logging.getLogger(__name__)


class ImageProcessor:
    """
    Обработчик изображений для оптимизации перед загрузкой в S3

    Основные функции:
    - Конвертация в WebP с оптимизацией качества
    - Ресайзинг с сохранением пропорций
    - Создание нескольких размеров для адаптивной загрузки
    """

    # Настройки качества для разных типов изображений
    QUALITY_SETTINGS = {
        "cover": 85,  # Обложки программ и статей - высокое качество
        "profile_picture": 80,  # Фото профилей - среднее-высокое
        "author_photo": 80,  # Фото авторов - среднее-высокое
    }

    # Максимальные размеры для разных типов изображений
    MAX_DIMENSIONS = {
        "cover": (1920, 1080),  # Full HD для обложек
        "profile_picture": (800, 800),  # Достаточно для аватаров
        "author_photo": (800, 800),  # Достаточно для аватаров
    }

    @staticmethod
    def should_convert_to_webp(filename: str, file_type: str) -> bool:
        """
        Проверяет, нужно ли конвертировать файл в WebP

        Args:
            filename: Имя файла
            file_type: Тип файла (cover, profile_picture, etc.)

        Returns:
            bool: True если файл является изображением и нужна конвертация
        """
        # Только для типов изображений
        if file_type not in ["cover", "profile_picture", "author_photo"]:
            return False

        # Проверяем расширение файла
        image_extensions = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff"]
        return any(filename.lower().endswith(ext) for ext in image_extensions)

    @staticmethod
    def convert_to_webp(
        image_data: bytes, file_type: str, filename: str
    ) -> tuple[BytesIO, str]:
        """
        Конвертирует изображение в WebP с оптимизацией

        Args:
            image_data: Исходные байты изображения
            file_type: Тип файла для определения качества
            filename: Оригинальное имя файла

        Returns:
            Tuple[BytesIO, str]: (WebP файл в памяти, новое имя файла с .webp)

        Raises:
            Exception: При ошибке обработки изображения
        """
        try:
            # Открываем изображение
            image = Image.open(BytesIO(image_data))

            # Конвертируем в RGB если необходимо (для прозрачности)
            if image.mode in ("RGBA", "LA", "P"):
                # Для изображений с прозрачностью сохраняем альфа-канал
                if image.mode == "P":
                    image = image.convert("RGBA")
            elif image.mode != "RGB":
                image = image.convert("RGB")

            # Ресайзим если изображение слишком большое
            max_width, max_height = ImageProcessor.MAX_DIMENSIONS.get(
                file_type, (1920, 1080)  # Дефолтное значение
            )

            if image.width > max_width or image.height > max_height:
                image.thumbnail((max_width, max_height), Image.Resampling.LANCZOS)
                logger.info(
                    f"Resized image from original to {image.width}x{image.height}"
                )

            # Получаем качество для типа изображения
            quality = ImageProcessor.QUALITY_SETTINGS.get(file_type, 80)

            # Конвертируем в WebP
            webp_buffer = BytesIO()

            # Настройки сохранения
            save_kwargs = {
                "format": "WEBP",
                "method": 6,  # Максимальная компрессия (медленнее, но лучше)
            }

            # Для изображений с альфа-каналом используем lossless для сохранения прозрачности
            if image.mode in ("RGBA", "LA"):
                save_kwargs["lossless"] = True  # Lossless для сохранения альфа-канала
            else:
                save_kwargs["quality"] = quality  # Lossy для RGB

            image.save(webp_buffer, **save_kwargs)

            # Возвращаем буфер в начало
            webp_buffer.seek(0)

            # Создаем новое имя файла с расширением .webp
            name_without_ext = (
                filename.rsplit(".", 1)[0] if "." in filename else filename
            )
            new_filename = f"{name_without_ext}.webp"

            original_size = len(image_data)
            webp_size = webp_buffer.getbuffer().nbytes
            compression_ratio = (1 - webp_size / original_size) * 100

            logger.info(
                f"Converted {filename} to WebP: "
                f"{original_size/1024:.1f}KB → {webp_size/1024:.1f}KB "
                f"({compression_ratio:.1f}% reduction)"
            )

            return webp_buffer, new_filename

        except Exception as e:
            logger.error(f"Error converting image to WebP: {str(e)}", exc_info=True)
            raise

    @staticmethod
    def get_image_info(image_data: bytes) -> dict:
        """
        Получает информацию об изображении

        Args:
            image_data: Байты изображения

        Returns:
            dict: Словарь с информацией (format, width, height, mode)
        """
        try:
            image = Image.open(BytesIO(image_data))
            return {
                "format": image.format,
                "width": image.width,
                "height": image.height,
                "mode": image.mode,
                "size_bytes": len(image_data),
            }
        except Exception as e:
            logger.error(f"Error getting image info: {str(e)}")
            return {}
