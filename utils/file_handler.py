
"""In-memory validation and text extraction for TXT, PDF and DOCX uploads."""

from __future__ import annotations

from io import BytesIO
from typing import AbstractSet

from werkzeug.datastructures import FileStorage
from pypdf import PdfReader
from docx import Document


class UploadError(ValueError):
    """Base class for expected file-upload validation failures."""


class NoFileSelectedError(UploadError):
    pass


class UnsupportedFileTypeError(UploadError):
    pass


class UploadTooLargeError(UploadError):
    pass


class InvalidTextFileError(UploadError):
    pass


def read_uploaded_text(
    uploaded_file: FileStorage,
    max_size: int,
    allowed_extensions: AbstractSet[str] = frozenset({"txt", "pdf", "docx"}),
) -> str:
    """Validate and extract text from an upload without saving it to disk."""

    if not uploaded_file or not uploaded_file.filename:
        raise NoFileSelectedError("No file was selected.")

    extension = uploaded_file.filename.rpartition(".")[2].lower()

    allowed = {item.lower().lstrip(".") for item in allowed_extensions}
    if extension not in allowed:
        raise UnsupportedFileTypeError(
            "Unsupported file type. Upload a TXT, PDF or DOCX file."
        )

    if max_size < 0:
        raise ValueError("max_size must not be negative.")

    content = uploaded_file.stream.read(max_size + 1)

    if len(content) > max_size:
        raise UploadTooLargeError("The uploaded file exceeds the 2 MB limit.")

    try:
        if extension == "txt":
            text = content.decode("utf-8-sig")
            if "\x00" in text:
                raise InvalidTextFileError("The uploaded file is not valid text.")

        elif extension == "pdf":
            reader = PdfReader(BytesIO(content))

            if reader.is_encrypted:
                raise InvalidTextFileError(
                    "Password-protected PDFs are not supported."
                )

            text = "\n".join(page.extract_text() or "" for page in reader.pages)

            if not text.strip():
                raise InvalidTextFileError(
                    "No readable text found in PDF. Scanned image PDFs are not supported."
                )

        elif extension == "docx":
            document = Document(BytesIO(content))
            paragraphs = [
                paragraph.text
                for paragraph in document.paragraphs
                if paragraph.text.strip()
            ]

            for table in document.tables:
                for row in table.rows:
                    paragraphs.append(" | ".join(cell.text for cell in row.cells))

            text = "\n".join(paragraphs)

            if not text.strip():
                raise InvalidTextFileError("No readable text found in DOCX.")

        else:
            raise UnsupportedFileTypeError("Unsupported file type.")

    except InvalidTextFileError:
        raise
    except Exception as exc:
        raise InvalidTextFileError(
            "The uploaded file is invalid, corrupted or cannot be read."
        ) from exc

    return text
