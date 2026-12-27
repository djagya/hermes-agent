"""Ordinary and queued finals share authored photo order; transport is synthetic."""
import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from telegram.error import BadRequest, NetworkError, RetryAfter, TelegramError, TimedOut

from gateway.platforms.base import SendResult
from gateway.platforms.base_response import send_final_text_part
from gateway.run import GatewayRunner
from tests.gateway.test_telegram_inline_photos import KNIFE_URLS, event
from tests.gateway.test_telegram_rich_messages import _make_adapter

# Public image URLs only; descriptions and labels are deliberately synthetic.
PRODUCT_URLS = [
    "https://www.metmo.co.uk/cdn/shop/files/Pocket-driver-productpage-Hero-HD.jpg?v=1754468260",
    "https://thumbs.static-thomann.de/thumb/padthumb600x600/pics/bdb/_43/431590/12905228_800.jpg",
    "https://www.kaweco-pen.com/media/a1/28/59/1738853687/Kaweco-Brass-Sport-FP-s.webp?ts=1738853687",
    "https://siebenstein-spiele.com/cdn/shop/files/Huzzle_Cast_Infinity.png?v=1743674973",
    "https://d2j6dbq0eux0bg.cloudfront.net/images/22582377/3300831411.jpg",
    "https://www.fotoimpex.de/shop/images/products/main/63755.jpg",
    "https://cdn.shopify.com/s/files/1/0627/7051/2130/products/GreenX32-491946.jpg?v=1751255664",
    "https://thumbs.static-thomann.de/thumb/padthumb600x600/pics/bdb/_59/597998/19405816_800.jpg",
]


def response(urls):
    return '\n\n'.join(
        f'## Item {i}\n\n![image {i}]({url})\n\nDescription {i}; SKU `sample`'
        for i, url in enumerate(urls))


def prepared_adapter(monkeypatch):
    adapter = _make_adapter()
    adapter.config.typing_indicator = False
    adapter._get_human_delay = lambda: 0
    adapter._stop_typing_refresh = AsyncMock()
    adapter.send_multiple_images = AsyncMock(return_value=SendResult(success=True))
    monkeypatch.setattr(adapter, '_record_sent_text', AsyncMock())
    monkeypatch.setattr(adapter, '_wants_auto_tts', lambda *args: False)

    async def ledgered(evt, key, text, metadata, **kwargs):
        return await adapter.send(evt.source.chat_id, text, metadata=metadata), adapter

    monkeypatch.setattr(adapter, 'send_final_ledgered', ledgered)
    return adapter


async def ordinary_final(adapter, content):
    adapter.set_message_handler(AsyncMock(return_value=content))
    await adapter._process_message_background(event(), 'photo-route-test')


@pytest.mark.asyncio
@pytest.mark.parametrize('urls', [PRODUCT_URLS, KNIFE_URLS])
async def test_ordinary_and_queued_finals_have_identical_native_photo_order(monkeypatch, urls):
    adapter = prepared_adapter(monkeypatch)
    content = response(urls)
    await ordinary_final(adapter, content)
    adapter._bot.do_api_request.assert_awaited_once()
    ordinary = adapter._bot.do_api_request.call_args.kwargs['api_kwargs']['rich_message']
    adapter._bot.do_api_request.reset_mock()

    runner = object.__new__(GatewayRunner)
    delivered = await runner._deliver_queued_first_response(
        content, source=event().source, adapter=adapter, metadata={}, event_message_id='2')
    assert delivered
    adapter._bot.do_api_request.assert_awaited_once()
    queued = adapter._bot.do_api_request.call_args.kwargs['api_kwargs']['rich_message']
    assert ordinary == queued
    assert 'media' not in ordinary
    positions = [ordinary['markdown'].index(part) for i, url in enumerate(urls)
                 for part in (f'## Item {i}', f'![image {i}]({url})', f'Description {i}')]
    assert positions == sorted(positions)
    adapter.send_multiple_images.assert_not_called()
    adapter._bot.send_message.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', [BadRequest('invalid rich media'), TypeError('no endpoint'),
                                     TimedOut('timed out')])
async def test_eight_photos_fallback_once_or_no_replay_on_uncertain_send(monkeypatch, failure):
    adapter = prepared_adapter(monkeypatch)
    adapter._bot.do_api_request.side_effect = failure
    await ordinary_final(adapter, response(PRODUCT_URLS))
    adapter._bot.do_api_request.assert_awaited_once()
    if isinstance(failure, TimedOut):
        adapter.send_multiple_images.assert_not_called()
        adapter._bot.send_message.assert_not_called()
    else:
        adapter.send_multiple_images.assert_awaited_once()
        assert adapter.send_multiple_images.call_args.kwargs['images'] == [
            (url, f'image {i}') for i, url in enumerate(PRODUCT_URLS)]
        adapter._bot.send_message.assert_awaited_once()
        text = adapter._bot.send_message.call_args.kwargs['text']
        assert all(f'Description {i}' in text for i in range(len(PRODUCT_URLS)))
        assert '![' not in text
        assert not any(url in text for url in PRODUCT_URLS)


@pytest.mark.asyncio
async def test_capability_latched_off_after_extraction_retains_single_fallback(monkeypatch):
    adapter = prepared_adapter(monkeypatch)
    original = adapter._extract_response_content

    async def extract(*args, **kwargs):
        extracted = await original(*args, **kwargs)
        adapter._rich_send_disabled = True
        return extracted

    monkeypatch.setattr(adapter, '_extract_response_content', extract)
    await ordinary_final(adapter, response(PRODUCT_URLS))
    adapter._bot.do_api_request.assert_not_called()
    adapter.send_multiple_images.assert_awaited_once()
    assert adapter.send_multiple_images.call_args.kwargs['images'] == [
        (url, f'image {i}') for i, url in enumerate(PRODUCT_URLS)]
    assert '![' not in adapter._bot.send_message.call_args.kwargs['text']


@pytest.mark.asyncio
@pytest.mark.parametrize('text, attached, flagged', [
    ('Plain reply', {}, False),
    ('Plain reply', {'media_files': [('speech.ogg', True)]}, False),
    ('Plain reply', {'images': [(PRODUCT_URLS[0], 'image 0')]}, False),  # already cut from the text
    (response(PRODUCT_URLS[:1]), {'images': [(PRODUCT_URLS[0], 'image 0')]}, True),
])
async def test_only_a_text_that_kept_its_photos_carries_the_fallback_flag(text, attached, flagged):
    adapter = _make_adapter()
    adapter._send_final_text = AsyncMock(return_value=SendResult(success=True, message_id='1'))
    metadata = {'thread_id': 'topic', 'notify': True}
    extracted = SimpleNamespace(**{'text_content': text, 'images': [], 'media_files': [], **attached})
    await send_final_text_part(adapter, event(), 'key', extracted, metadata, False, 0, lambda _r: None)
    sent = adapter._send_final_text.await_args.args[3]
    assert sent == ({**metadata, 'inline_images_fallback': True} if flagged else metadata)
    assert metadata == {'thread_id': 'topic', 'notify': True}  # the attachments get the unflagged one
    assert extracted.images == attached.get('images', [])


def _chained(error, cause):
    """PTB raises its own error ``from`` the transport's."""
    error.__cause__ = cause
    return error


def _pool_timeout():
    return _chained(TimedOut('Pool timeout: All connections in the connection pool are occupied.'),
                    httpx.PoolTimeout('pool'))


def _reset():
    return _chained(NetworkError('httpx.ReadError: Connection reset by peer'), httpx.ReadError('reset'))


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', [TimedOut('timed out'), _reset(), _pool_timeout()])
async def test_a_failed_queued_rich_send_adds_neither_plain_text_nor_an_album(monkeypatch, failure):
    """The delivery ledger owns the resend, and its text carries the photos: nothing goes out beside it."""
    adapter = prepared_adapter(monkeypatch)
    adapter._bot.do_api_request.side_effect = failure
    runner = object.__new__(GatewayRunner)
    delivered = await runner._deliver_queued_first_response(
        response(PRODUCT_URLS), source=event().source, adapter=adapter, metadata={}, event_message_id='2')
    adapter._bot.do_api_request.assert_awaited_once()
    assert not delivered
    adapter._bot.send_message.assert_not_called()
    adapter.send_multiple_images.assert_not_called()


@pytest.mark.asyncio
async def test_queued_edit_reconcile_keeps_inline_photos(monkeypatch):
    """The reconcile edit carries the same native photo layout; no follow-up attachment batch."""
    adapter = prepared_adapter(monkeypatch)
    content = response(PRODUCT_URLS)
    runner = object.__new__(GatewayRunner)
    delivered = await runner._deliver_queued_first_response(
        content, source=event().source, adapter=adapter, metadata={}, event_message_id='2',
        stream_consumer=SimpleNamespace(message_id='41'))
    assert delivered
    adapter._bot.do_api_request.assert_awaited_once()
    method = adapter._bot.do_api_request.call_args.args[0]
    rich = adapter._bot.do_api_request.call_args.kwargs['api_kwargs']['rich_message']
    assert method == 'editMessageText'
    assert all(f'![image {i}]({url})' in rich['markdown'] for i, url in enumerate(PRODUCT_URLS))
    adapter.send_multiple_images.assert_not_called()
    adapter._bot.send_message.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('failure, sends', [
    (_reset(), 1),
    (TelegramError('Invalid server response'), 1),  # PTB: unparseable ack after HTTP success
    (_pool_timeout(), 2),
    (RetryAfter(1), 2),  # Telegram's own refusal: the message was not accepted
])
async def test_a_rich_send_is_retried_at_once_only_when_it_was_never_accepted(monkeypatch, failure, sends):
    """An uncertain rich send is neither retried nor re-sent as plain text by the send loop."""
    adapter = prepared_adapter(monkeypatch)
    monkeypatch.setattr(asyncio, 'sleep', AsyncMock())
    adapter._bot.do_api_request.side_effect = [failure, {'message_id': 9}]
    result = await adapter._send_with_retry(chat_id='111', content=response(PRODUCT_URLS), metadata={})
    assert adapter._bot.do_api_request.await_count == sends
    assert result.success is (sends == 2)
    adapter._bot.send_message.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('content, method', [
    ('A plain reply.', 'send_message'), (response(PRODUCT_URLS), 'do_api_request')])
async def test_unparseable_ack_counts_as_uncertain(monkeypatch, content, method):
    """Telegram answered with success but PTB could not read the body: the reply may be in the chat. It is
    not resent on the spot; the delivery ledger sends the same text once more, with its duplicate marker."""
    from gateway import delivery_ledger
    monkeypatch.setattr(asyncio, 'sleep', AsyncMock())
    adapter = _make_adapter()
    request = getattr(adapter._bot, method)
    request.side_effect = TelegramError('Invalid server response')
    result, _ = await adapter.send_final_ledgered(event(), 'agent:main:telegram:dm:111', content, {}, reply_to=None)
    assert not result.success and not result.retryable and result.raw_response['delivery_uncertain']
    assert request.await_count == 1
    later = time.time() + 60
    [row] = await asyncio.to_thread(delivery_ledger.sweep_failed_for_runtime, 'telegram', later)
    assert (row['content'], row['needs_marker'], row['marker']) == (content, True, delivery_ledger.RECONNECTED_MARKER)
    assert await asyncio.to_thread(delivery_ledger.sweep_failed_for_runtime, 'telegram', later) == []


@pytest.mark.asyncio
@pytest.mark.parametrize('failure, album', [(None, False), (BadRequest('invalid rich media'), True)])
async def test_a_reply_of_the_shared_runtime_shows_its_photos_the_same_way(monkeypatch, failure, album):
    """``session_ingress.deliver_response`` is the second final-delivery path: in place, or one album."""
    from gateway.session_ingress import deliver_response
    adapter = prepared_adapter(monkeypatch)
    adapter._bot.do_api_request.side_effect = failure
    assert await deliver_response(adapter, event(), 'photo-route-test', response(PRODUCT_URLS))
    rich = adapter._bot.do_api_request.await_args.kwargs['api_kwargs']['rich_message']['markdown']
    assert all(f'![image {i}]({url})' in rich for i, url in enumerate(PRODUCT_URLS))
    assert adapter.send_multiple_images.await_count == int(album)
    assert adapter._bot.send_message.await_count == int(album)
    if album:
        assert '![' not in adapter._bot.send_message.await_args.kwargs['text']
