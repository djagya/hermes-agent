"""dlz: the text part of a final reply, for adapters that show the reply's photos inside it."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from gateway.platforms.base import BasePlatformAdapter, _ExtractedResponse
    from gateway.platforms.event import MessageEvent

# Send metadata: the gateway delivers the photos itself if this send cannot show them in place.
INLINE_IMAGES_FALLBACK = {"inline_images_fallback": True}


def inline_images_consumed(result: Any) -> bool:
    """Whether a send or edit carried the reply's photos (or may have), so sending them again would repeat them."""
    raw = getattr(result, "raw_response", None)
    return isinstance(raw, dict) and bool(raw.get("inline_images_consumed"))


async def send_final_text_part(
    adapter: BasePlatformAdapter, event: MessageEvent, session_key: str, extracted: _ExtractedResponse,
    metadata: dict[str, Any], is_ephemeral_response: bool, ephemeral_ttl: int, record_delivery: Callable) -> None:
    """Send ``extracted.text_content``; photos it showed in place leave ``extracted.images``."""
    if extracted.images and adapter.extract_images(extracted.text_content)[0]:
        metadata = {**metadata, **INLINE_IMAGES_FALLBACK}
    result = await adapter._send_final_text(
        event, session_key, extracted.text_content, metadata, is_ephemeral_response, ephemeral_ttl, record_delivery)
    if inline_images_consumed(result):
        extracted.images = []
