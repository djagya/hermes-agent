"""``VaultStore._read_all`` must surface every decryptable-but-malformed vault
file as ``VaultError`` so callers that catch ``VaultError`` (the ``hermes vault``
commands, ``vault.*`` RPC handlers) get the designed error path instead of a raw
traceback. Corruption arrives via partial-write survivors, manual edits of the
envelope, or format drift."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

import pytest

from agent.vault_store import VaultError, VaultRevisionConflict, VaultStore


def _corrupt(store: VaultStore, payload: bytes) -> None:
    store._vault_path.write_bytes(store._fernet().encrypt(payload))


def _store(tmp_path) -> VaultStore:
    store = VaultStore(tmp_path / "vault")
    store.add_item(
        "login",
        "Example login",
        {"identifier_type": "email", "identifier": "u@example.com", "password": "pw"},
        origin="https://example.com",
    )
    return store


def test_only_one_concurrent_update_can_save_the_same_revision(tmp_path):
    store = _store(tmp_path)
    item = store.list_items()[0]
    ready = Barrier(2, timeout=10)

    def rename(label):
        writer = VaultStore(tmp_path / "vault")
        ready.wait()
        try:
            return writer.update_item(item.id, label=label, expected_revision=item.revision)
        except VaultRevisionConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(rename, ("First", "Second")))

    assert results.count(None) == 1
    assert store.list_items() == [result for result in results if result is not None]


@pytest.mark.parametrize(
    "op",
    ["list_items", "get_meta", "remove_item", "resolve_secret", "add_item"],
)
def test_corrupt_vault_raises_vault_error_on_every_reader(tmp_path, op):
    """Every ``_read_all`` consumer must see the same VaultError contract so
    callers that catch VaultError all get the designed error path."""
    store = _store(tmp_path)
    _corrupt(store, b"{not json")
    call = {
        "list_items": lambda: store.list_items(),
        "get_meta": lambda: store.get_meta("vault_x"),
        "remove_item": lambda: store.remove_item("vault_x"),
        "resolve_secret": lambda: store.resolve_secret("vault_x"),
        "add_item": lambda: store.add_item(
            "login",
            "x",
            {"identifier_type": "email", "identifier": "u", "password": "p"},
            origin="https://x.example",
        ),
    }[op]
    with pytest.raises(VaultError):
        call()


def test_a_card_edited_after_the_prompt_has_another_revision(tmp_path):
    """The metadata a payment prompt binds and the card read after it carry the same edit of the item; an edit
    between the two is ``changed``, and the revision holds no card digits."""
    from agent.vault_backends.local import LocalLoginBackend
    from agent.vault_store import revision_verdict

    store = VaultStore(tmp_path / "vault")
    backend = LocalLoginBackend.__new__(LocalLoginBackend)
    card = {"card_number": "4242424242424242", "exp_month": "07", "exp_year": "2035", "cvc": "837"}
    meta = store.add_item("payment", "Synthetic card", card, origin="https://shop.example.test")
    with patch("agent.vault_backends.local._store", lambda: store):
        bound = backend.payment_revision(backend.get_meta(meta.id))
        secret, read = backend.resolve_payment_secret(meta.id)
        assert secret["cvc"] == "837" and revision_verdict(bound, read) == "match"
        store.update_item(meta.id, secret={**card, "cvc": "838"}, expected_revision=meta.revision)
        secret, read = backend.resolve_payment_secret(meta.id)
    assert secret["cvc"] == "838" and revision_verdict(bound, read) == "changed"
    assert bound == "local=0"
