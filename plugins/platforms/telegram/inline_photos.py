"""dlz: public photos written inside prose (``![alt](https://….jpg)``) shown in place by a rich message.

The gateway keeps such tags in the final text (``preserves_inline_images``) and holds the photos back as
attachments. A rich send or edit that carried them says so (``inline_images_consumed``); when the text goes
out as MarkdownV2 instead, the tags are cut from it and the gateway sends the photos as an album.
"""
import re
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

from gateway.platforms.base import BasePlatformAdapter, SendResult
from plugins.platforms.telegram.rich_code_regions import rich_code_regions

_INLINE_PHOTO_RE = re.compile(r'!\[([^\]\n]*)\]\((https?://[^\s)]+)\)')
_PHOTO_FORMATS = ('jpg', 'jpeg', 'png', 'webp')
# Other media, directives and non-public images keep the attachment path for the whole message.
_NOT_INLINE_RE = re.compile(r'MEDIA:|\[\[|<img\b|!\[[^\]]*\]\((?!https?://)')


def _outside_code(content: str) -> str:
    """*content* with its Markdown code blanked (same length): a tag shown as code is an example."""
    masked = list(content)
    for start, end in rich_code_regions(content):
        masked[start:end] = ['\n' if c == '\n' else ' ' for c in content[start:end]]
    return ''.join(masked)


def _public_photo_matches(content: str) -> list:
    """Photo tags outside code whose URL is public and names a still-image format."""
    matches = []
    for match in _INLINE_PHOTO_RE.finditer(_outside_code(content)):
        try:
            url = urlsplit(match.group(2))
            query = parse_qs(url.query)
        except ValueError:
            continue
        formats = [value.lower() for key in ('fmt', 'format') for value in query.get(key, [])]
        if (url.hostname and not url.username and not url.password
                and (url.path.lower().endswith(tuple(f'.{ext}' for ext in _PHOTO_FORMATS))
                     or any(value in _PHOTO_FORMATS for value in formats))):
            matches.append(match)
    return matches


class TelegramInlinePhotosMixin:
    @staticmethod
    def extract_images(content: str) -> tuple[list[tuple[str, str]], str]:
        """The base extraction, minus tags shown as code, plus photos named only by ``fmt=``/``format=``."""
        protected = {}
        for index, (start, end) in reversed(list(enumerate(rich_code_regions(content)))):
            token = f'\x00telegram_photo_code_{index}\x00'
            protected[token] = content[start:end]
            content = content[:start] + token + content[end:]
        matches = _public_photo_matches(content)
        images = [(m.group(2), m.group(1)) for m in matches]
        for match in reversed(matches):
            content = content[:match.start()] + content[match.end():]
        legacy_images, content = BasePlatformAdapter.extract_images(content)
        if images:
            content = re.sub(r'\n{3,}', '\n\n', content).strip()
        for token, literal in protected.items():
            content = content.replace(token, literal)
        return images + legacy_images, content

    def _inline_photos(self, content: str) -> list:
        """The photo tags of a message that mixes prose with one to ten public photos, else ``[]``."""
        scan = _outside_code(content or '')
        if '![' not in scan or _NOT_INLINE_RE.search(scan):
            return []
        matches = _public_photo_matches(content)
        if (not 0 < len(matches) <= 10 or len(matches) != len(_INLINE_PHOTO_RE.findall(scan))
                or not _INLINE_PHOTO_RE.sub('', scan).strip()):
            return []
        return matches

    def preserves_inline_images(self, content: str) -> bool:
        return bool(self._inline_photos(content) and self._rich_eligible(content))  # ty: ignore[missing-attribute]

    def _consumed_inline_photos(self, content: str, result: SendResult) -> SendResult:
        """Mark a rich ``result`` whose message carried the photos. Also when it failed: the request may
        have landed, or its retry carries them again, so a separate album would duplicate them."""
        if self._inline_photos(content):
            raw = result.raw_response if isinstance(result.raw_response, dict) else {}
            result.raw_response = {**raw, "inline_images_consumed": True}
        return result

    def _text_beside_photo_fallback(self, content: str, metadata: Optional[dict[str, Any]]) -> str:
        """The MarkdownV2 text when the gateway sends the photos itself: without their links."""
        if (metadata or {}).get("inline_images_fallback") and self._inline_photos(content):
            return self.extract_images(content)[1]
        return content
