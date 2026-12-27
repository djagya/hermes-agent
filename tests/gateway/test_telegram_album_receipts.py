"""dlz: an album chunk is confirmed only by Telegram's exact receipts.

``sendMediaGroup`` answers one Message per photo, all sharing one non-null ``media_group_id``. A short,
empty, split or id-less answer proves nothing about what is in the chat: the chunk is reported
ambiguous (it may be posted) and is never resent photo by photo. Only confirmed receipts give an id.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from gateway.config import PlatformConfig
from gateway.platforms.base import SendResult
from plugins.platforms.telegram.adapter import TelegramAdapter


def _adapter(answer):
    import telegram
    telegram.InputMediaPhoto = MagicMock(side_effect=lambda media, caption=None: {"media": media})
    adapter = TelegramAdapter(PlatformConfig(enabled=True, token="fake-token"))
    adapter._bot = MagicMock()
    adapter._bot.send_media_group = AsyncMock(return_value=answer)
    adapter.send_image = AsyncMock()
    adapter.send_image_file = AsyncMock()
    return adapter


_PHOTOS = [(f"https://x.com/{i}.png", "") for i in range(2)]


@pytest.mark.asyncio
async def test_confirmed_album_reports_the_last_receipt_id():
    adapter = _adapter([SimpleNamespace(message_id=5, media_group_id="g"),
                        SimpleNamespace(message_id=6, media_group_id="g")])
    result = await adapter.send_multiple_images("1", _PHOTOS)
    assert result.success is True
    assert result.message_id == "6"
    assert not (result.raw_response or {}).get("ambiguous")


@pytest.mark.asyncio
async def test_a_single_leftover_photo_is_confirmed_without_a_group_id():
    """Eleven photos are an album of ten and one plain message, which carries no ``media_group_id``."""
    adapter = _adapter(None)
    adapter._bot.send_media_group.side_effect = [
        [SimpleNamespace(message_id=n, media_group_id="g") for n in range(1, 11)],
        [SimpleNamespace(message_id=11, media_group_id=None)]]
    result = await adapter.send_multiple_images("1", [(f"https://x.com/{i}.png", "") for i in range(11)])
    assert (result.success, result.message_id) == (True, "11")
    assert not (result.raw_response or {}).get("ambiguous")


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    None, [], True,
    [SimpleNamespace(message_id=5, media_group_id="g")],                                     # short
    [SimpleNamespace(message_id=5, media_group_id="g"), SimpleNamespace(message_id=6, media_group_id="h")],
    [SimpleNamespace(message_id=5, media_group_id=None), SimpleNamespace(message_id=6, media_group_id=None)],
], ids=["none", "empty", "not-a-list", "short", "split-group", "no-group-id"])
async def test_malformed_album_ack_is_uncertain_and_never_resent(answer):
    adapter = _adapter(answer)
    result = await adapter.send_multiple_images("1", _PHOTOS)
    # Uncertain, not failed: it may be in the chat, so no caller may resend it.
    assert result.success is True
    assert result.raw_response["ambiguous"] is True
    assert result.message_id is None
    assert adapter._bot.send_media_group.await_count == 1
    adapter.send_image.assert_not_awaited()
    adapter.send_image_file.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("problem", ["refused", "missing file"])
async def test_a_required_album_lands_whole_or_is_reported_failed(tmp_path, problem):
    """``_require_native_media_group``: an album Telegram refuses, or one short of a photo, is a failure and is
    never made up for with loose photos. An ordinary refused album still falls back photo by photo."""
    from telegram.error import BadRequest
    for name in ("a.png", "b.png"):
        (tmp_path / name).write_bytes(b"png")
    names = ["a.png", "b.png"] + (["gone.png"] if problem == "missing file" else [])
    photos = [((tmp_path / name).as_uri(), "") for name in names]
    adapter = _adapter([SimpleNamespace(message_id=n, media_group_id="g") for n in (5, 6)])
    adapter._compress_image_to_jpeg = lambda _path: None
    if problem == "refused":
        adapter._bot.send_media_group.side_effect = BadRequest("wrong file identifier")
    result = await adapter.send_multiple_images("1", photos, metadata={"_require_native_media_group": True})
    assert not result.success
    assert ("gone.png" if problem == "missing file" else "wrong file identifier") in result.error.lower()
    assert adapter._bot.send_media_group.await_count == (0 if problem == "missing file" else 1)
    adapter.send_image_file.assert_not_awaited()
    adapter.send_image_file.return_value = SendResult(success=True, message_id="7")
    assert (await adapter.send_multiple_images("1", photos)).success
    assert adapter.send_image_file.await_count == (2 if problem == "refused" else 0)


@pytest.mark.asyncio
async def test_a_required_set_posts_no_first_album_when_a_later_photo_is_gone(tmp_path):
    """Eleven photos go out as two albums: a missing eleventh is found before the first one is sent."""
    for n in range(10):
        (tmp_path / f"{n}.png").write_bytes(b"png")
    adapter = _adapter([SimpleNamespace(message_id=n, media_group_id="g") for n in range(10)])
    adapter._compress_image_to_jpeg = lambda _path: None
    result = await adapter.send_multiple_images(
        "1", [((tmp_path / f"{n}.png").as_uri(), "") for n in range(11)], metadata={"_require_native_media_group": True})
    assert not result.success and "10.png" in result.error
    adapter._bot.send_media_group.assert_not_awaited()
