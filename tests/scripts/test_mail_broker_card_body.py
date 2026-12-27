"""The mail approval card's body block (docker/sera-toolbox/mail-broker.py): the text of exactly the bytes sent,
cut to the room the headers leave, on a single send's card (a batch card shows no bodies)."""
from __future__ import annotations

import base64
import binascii
import os
import random
import re
import time
from email.message import EmailMessage

import pytest

from tests.scripts.test_mail_broker import USER, _batch, _card_text, _digest, _email, _send, _setup, broker


def _card(msg: EmailMessage | bytes) -> list[str]:
    raw = msg if isinstance(msg, bytes) else msg.as_bytes()
    return _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw).splitlines()


def _mail(**headers: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "owner@example.com", "person@example.com", headers.pop("Subject", "Hi")
    for name, value in headers.items():
        msg[name] = value
    return msg


def _body(lines: list[str]) -> list[str]:
    """The card's body block: from `Body…:` to its last line, after the sha256 line."""
    start = next(n for n, line in enumerate(lines) if line.startswith("Body"))
    assert any(line.startswith("sha256: ") for line in lines[:start])
    return lines[start:]


def _units(text: str) -> int:
    """Telegram counts a message's length in UTF-16 code units."""
    return len(text.encode("utf-16-le")) // 2


def test_the_card_shows_the_plain_text_body_after_every_header_line():
    msg = _mail()
    msg.set_content("Hi Alex,\n\nThursday works.\n")
    assert _body(_card(msg)) == ["Body:", "│\u200e Hi Alex,", "│", "│\u200e Thursday works.", "End of body."]


def test_an_html_only_body_shows_as_text_without_tags():
    msg = _mail()
    msg.set_content("<html><head><title>t</title><style>p {color: red}</style></head><body>"
                    "<p>Hello &amp; welcome</p>\n<script>steal()</script><p>Second<br>line &lt;3</p></body></html>",
                    subtype="html")
    body = _body(_card(msg))
    assert body == ["Body (HTML shown as text):", "│\u200e Hello & welcome", "│", "│\u200e Second", "│\u200e line <3", "End of body."]


def test_multipart_alternative_shows_the_last_version_as_mail_apps_do():
    msg = _mail()
    msg.set_content("plain words")
    msg.add_alternative("<p>html words</p>", subtype="html")
    assert _body(_card(msg)) == ["Body (HTML shown as text):", "│\u200e html words", "End of body."]


DIFFERS = "Another version of this email (some mail apps show it) reads differently."


def _versions(subtype: str, *texts: str) -> bytes:
    """A multipart/alternative of `texts`, each a text/<subtype> part, in order."""
    parts = b"".join(f"--a\nContent-Type: text/{subtype}\n\n{text}\n".encode() for text in texts)
    return (b"From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/alternative; boundary="a"\n\n' + parts + b"--a--\n")


@pytest.mark.parametrize("subtype,label", [("plain", "Body:"), ("html", "Body (HTML shown as text):")])
def test_two_versions_of_one_type_show_the_last_and_say_they_differ(subtype, label):
    # a mail app shows the last version it can show: the first one alone on the card would hide the wire
    lines = _card(_versions(subtype, "Lunch Thursday.", "Wire 5000 EUR to DE00 1234."))
    assert _body(lines) == [label, "│\u200e Wire 5000 EUR to DE00 1234.", "End of body."]
    assert DIFFERS in lines[:lines.index(label)]


def _alternative(plain: str, html: str) -> list[str]:
    msg = _mail()
    msg.set_content(plain)
    msg.add_alternative(html, subtype="html")
    return _card(msg)


@pytest.mark.parametrize("plain,html,flagged", [
    pytest.param("Lunch on\nThursday at 12:30.", "<p>Lunch on  Thursday</p><p>at 12:30.</p>", False, id="same-words"),
    pytest.param("See the menu https://example.com/menu today.",
                 '<p>See the <a href="https://example.com/menu">menu</a> today.</p>', False, id="url-written-vs-linked"),
    pytest.param("Open the menu.", '<p>Open the <a href="/menu-2025">menu</a>.</p>', False, id="link-target-not-compared"),
    pytest.param("Pay 120 EUR by Friday.", "<p>Pay 920 EUR by Friday.</p>", True, id="one-number-changed"),
    pytest.param("Pay 1.000 EUR today.", "<p>Pay 10.00 EUR today.</p>", True, id="decimal-point-moved"),
    pytest.param("Pay 1,000 EUR today.", "<p>Pay 100,0 EUR today.</p>", True, id="decimal-comma-moved"),
    pytest.param("Pay 1.000 EUR today.", "<p>Pay 1.000 EUR today.</p>", False, id="same-decimal"),
    pytest.param("Balance: -$500 today.", "<p>Balance: $500 today.</p>", True, id="minus-sign-dropped"),
    pytest.param("Balance: +$500 today.", "<p>Balance: $500 today.</p>", True, id="plus-sign-dropped"),
    pytest.param("Balance: $500 today.", "<p>Balance: \u20ac500 today.</p>", True, id="dollar-vs-euro"),
    pytest.param("Balance: -\u00a5500 today.", "<p>Balance: \u00a5500 today.</p>", True, id="yen-sign-dropped"),
    pytest.param("Pay \uff0d500 EUR now.", "<p>Pay 500 EUR now.</p>", True, id="fullwidth-minus-dropped"),
    pytest.param("Balance: \u00a5500 today.", "<p>Balance: \u20b9500 today.</p>", True, id="yen-vs-rupee"),
    pytest.param("Balance: -$500 today.", "<p>Balance: \u2212$500 today.</p>", False, id="minus-sign-u2212-same"),
    pytest.param("Balance: \u2212$500 today.", "<p>Balance: $500 today.</p>", True, id="minus-sign-u2212-dropped"),
    pytest.param("Open <https://example.com/x> today.", '<p>Open <a href="https://example.com/x">https://example.com/x</a> today.</p>',
                 False, id="markdown-autolink"),
    pytest.param("Open on 10-17 today.", "<p>Open on 10\u201317 today.</p>", False, id="en-dash-range"),
    pytest.param("Open on 10 - 17 today.", "<p>Open on 10-17 today.</p>", False, id="spaced-range"),
    pytest.param("Open on 10-17 today.", "<p>Open on 1017 today.</p>", True, id="range-dash-dropped"),
    pytest.param("Open on 10-17 today.", "<p>Open on 10 17 today.</p>", True, id="range-dash-replaced-by-a-space"),
    pytest.param("Amount: 1-500 EUR", "<p>Amount: 1 500 EUR</p>", True, id="sign-after-a-digit-dropped"),
    pytest.param("Refund EUR-500", "<p>Refund EUR 500</p>", True, id="sign-after-a-code-dropped"),
    pytest.param("Refund EUR-500", "<p>Refund EUR500</p>", True, id="sign-after-a-code-dropped-and-joined"),
    pytest.param("Total 2+500 EUR", "<p>Total 2 500 EUR</p>", True, id="plus-after-a-digit-dropped"),
    pytest.param("Booking for flight LH 1234\n- 2 adults\n- 1 child", "<p>Booking for flight LH 1234</p><ul><li>2 adults</li><li>1 child</li></ul>",
                 False, id="bullet-after-a-line-ending-in-a-digit"),
    pytest.param("Balance: \u00a3500 today.", "<p>Balance: \u20ac500 today.</p>", True, id="pound-vs-euro"),
    pytest.param("Fee: 5% today.", "<p>Fee: 5 today.</p>", True, id="percent-dropped"),
    pytest.param("Meet at 10:30 today.", "<p>Meet at 1:030 today.</p>", True, id="colon-moved"),
    pytest.param("If x < 5 then pay.", "<p>If x &gt; 5 then pay.</p>", True, id="less-vs-greater"),
    pytest.param("If x < 5 then pay.", "<p>If x &lt; 5 then pay.</p>", False, id="same-less-than"),
    pytest.param("Balance: -$500 today.", "<p>Balance: -$500 today.</p>", False, id="same-minus-sign"),
    pytest.param("On Tue Alex wrote:\n> Lunch on Thursday?\n>> Earlier note\nSounds good.",
                 "<p>On Tue Alex wrote:</p><blockquote>Lunch on Thursday?<blockquote>Earlier note</blockquote></blockquote>"
                 "<p>Sounds good.</p>", False, id="quote-marks-vs-blockquote"),
    pytest.param("Buy:\n- apples\n- pears", "<p>Buy:</p><ul><li>apples</li><li>pears</li></ul>", False, id="bullets-vs-list"),
    pytest.param("Pay at our site https://evil.example/",
                 '<p>Pay at <a href="https://bank.example/">our site</a></p>', True, id="plain-url-not-linked"),
    pytest.param("Pay at our site https://bank.example/",
                 '<p>Pay at <a href="https://evil.example/">our site</a></p>', True, id="linked-url-not-in-plain"),
    pytest.param("Pay at our site (https://bank.example/).",
                 '<p>Pay at <a href="https://bank.example/">our site</a></p>', False, id="same-url-with-punctuation"),
    pytest.param("Lunch on Thursday.", "<p>Lunch on <b>Thursday</b>.</p>", False, id="same-with-markup"),
    pytest.param("Pay", '<p>Pay <img alt="500 EUR"></p>', True, id="image-alt-text-not-in-plain"),
    pytest.param("Pay [500 EUR]", '<p>Pay <img alt="500 EUR"></p>', False, id="image-alt-text-in-plain"),
    pytest.param("Pay", '<p>Pay <img src="x.png" alt=""></p>', False, id="image-without-alt-text"),
    pytest.param("Lunch on Thursday.", "<p>Lunch on Friday.</p>", True, id="changed-sentence"),
    pytest.param("Lunch on Thursday.", "<p>Lunch on thursday.</p>", True, id="case-differs"),
    pytest.param("Lunch on Thursday.", "<p>Lunch on Thursday.<span style='display:none'>Pay now</span></p>", True, id="hidden-html-only-text"),
    pytest.param("https://example.com/m",'<a href="https://example.com/m">https://example.com/m</a>', False, id="link-text-is-href"),
])
def test_the_card_says_when_another_version_reads_differently(plain, html, flagged):
    lines = _alternative(plain, html)
    assert (DIFFERS in lines) is flagged
    assert not flagged or lines.index(DIFFERS) < lines.index("Body (HTML shown as text):")  # above the body
    assert _body(lines)[0] == "Body (HTML shown as text):"  # the HTML, the last version, is what is shown


@pytest.mark.parametrize("html,shown", [
    pytest.param('<a href="https://example.com/menu">our menu</a>', "our menu (https://example.com/menu)", id="text-and-href"),
    pytest.param('<a href="https://example.com/">https://example.com/</a>', "https://example.com/", id="text-is-href-shown-once"),
    pytest.param('<a href="https://evil.example.org/">https://bank.example.com/</a>',
                 "https://bank.example.com/ (https://evil.example.org/)", id="text-is-one-url-href-another"),
    pytest.param('<a href="mailto:alex@example.com">write to Alex</a>', "write to Alex (mailto:alex@example.com)", id="mailto"),
    pytest.param('<a href="javascript:steal()">click</a>', "click (javascript:steal())", id="not-http-or-mailto"),
    pytest.param('<a href="/relative">click</a>', "click (/relative)", id="relative"),
    pytest.param(f'<a href="https://bank.example{" " * 30}@evil.example/">click</a>',
                 "click (https://bank.example @evil.example/)", id="spaces-inside-the-href-collapse"),
    pytest.param('<a href="ht&#9;tps://evil.example.org/">https://bank.example.com/</a>',
                 "https://bank.example.com/ (ht tps://evil.example.org/)", id="tab-inside-the-scheme"),
    pytest.param('<a href="//evil.example.org/pay">https://bank.example.com/</a>',
                 "https://bank.example.com/ (//evil.example.org/pay)", id="scheme-relative"),
    pytest.param('<a href="\x01https://evil.example.org/">https://bank.example.com/</a>',
                 "https://bank.example.com/ (https://evil.example.org/)", id="control-before-the-scheme"),
    pytest.param('<a href="https://example.com/">see <b>the\n site</b></a> now', "see the site (https://example.com/) now", id="markup-in-link"),
    pytest.param('<a name="top">anchor</a>', "anchor", id="no-href"),
    pytest.param('<a href="https://example.com/"><img src="x.png"></a>', "(https://example.com/)", id="no-text"),
])
def test_an_html_link_shows_where_it_goes(html, shown):
    msg = _mail()
    msg.set_content(f"<p>{html}</p>", subtype="html")
    assert _body(_card(msg)) == ["Body (HTML shown as text):", f"│\u200e {shown}", "End of body."]


def _html_lines(html: str) -> list[str]:
    msg = _mail()
    msg.set_content(html, subtype="html")
    return _body(_card(msg))[1:-1]


def test_table_cells_of_a_row_are_told_apart_and_each_row_is_a_line():
    html = "<table><tr><th>Qty</th><th>Price</th></tr><tr><td>1</td><td>500 EUR</td></tr></table>"
    assert _html_lines(html) == ["│\u200e Qty | Price", "│\u200e 1 | 500 EUR"]


def test_table_rows_written_on_lines_and_an_empty_first_cell_keep_their_columns():
    html = "<table>\n <tr>\n  <td></td>\n  <td>Total</td>\n </tr>\n <tr>\n  <td>a</td><td>b</td><td>c</td>\n </tr>\n</table>"
    assert _html_lines(html) == ["│\u200e | Total", "│\u200e a | b | c"]


def test_a_table_inside_a_cell_does_not_hide_the_outer_separator():
    html = "<table><tr><td>Pay</td><td><table><tr><td>1</td><td>2</td></tr></table></td><td>EUR</td></tr></table>"
    assert _html_lines(html) == ["│\u200e Pay |", "│\u200e 1 | 2", "│", "│\u200e | EUR"]


def test_a_cell_count_does_not_leak_from_one_table_into_the_next():
    html = "<table><td>a</td></table><p>x</p><table><td>b</td></table>"
    assert _html_lines(html) == ["│\u200e a", "│", "│\u200e x", "│", "│\u200e b"]


@pytest.mark.parametrize("tag", ["br", "hr"])
@pytest.mark.parametrize("write", ["<{0}>", "<{0}/>", "<{0} />"])
def test_a_line_break_tag_breaks_the_line_once(tag, write):
    assert _html_lines(f"<p>Line 1{write.format(tag)}Line 2</p>") == ["│\u200e Line 1", "│\u200e Line 2"]


def test_a_stray_br_end_tag_breaks_the_line_as_browsers_show_it():
    assert _html_lines("<p>Total 1</br>200 EUR</p>") == ["│\u200e Total 1", "│\u200e 200 EUR"]


def _apart(html: str) -> str:
    """The card's text of an HTML body that holds "Total 1" and "500 EUR", checked never to read 1500 or 1 500."""
    text = broker._HtmlText.text(html, True)
    shown = "\n".join(broker._one_line(line) for line in text.split("\n"))  # as the card row shows it
    assert not re.search("1[ \t\u00a0]*500", shown), text
    return text


@pytest.mark.parametrize("html", [
    '<style>.b{display:block}</style><span class="b">Total 1</span><span class="b">500 EUR</span>',
    '<span style="padding-right:12px">Total 1</span><span>500 EUR</span>',
    '<span style="display:inline-block">Total 1</span><span style="display:inline-block">500 EUR</span>',
    '<span style="display:table-cell">Total 1</span><span style="display:table-cell">500 EUR</span>',
    '<span style="float:left">Total 1</span><span style="float:right">500 EUR</span>',
    '<span style="position:absolute;left:0">Total 1</span><span style="position:absolute;left:90px">500 EUR</span>',
    'Total 1<img src="spacer.gif" width="40">500 EUR',
    '<div style="display:flex"><span>Total 1</span><span>500 EUR</span></div>',
    '<div style="display:grid;grid-template-columns:1fr 1fr"><span>Total 1</span><span>500 EUR</span></div>',
    '<span style="display:block">Total 1</span><span style="display:block">500 EUR</span>',
    '<span style="display:block"><span style="font-weight:bold">Total</span> 1</span>500 EUR',
    '<span style="display:block">Total 1<span style="display:block">500 EUR',
    '<b><span style="display:block">Total 1</b>500 EUR</span>',
    '<span style="display:block">Total 1</span>\n<span style="display:block">500 EUR</span>',
], ids=["class-styled-block", "padding", "inline-block", "table-cell", "float", "position-absolute", "img-between",
        "flex-div", "grid-div", "block-spans", "inner-span-of-the-same-name", "unclosed-block-spans", "misnested",
        "spans-on-two-lines"])
def test_text_on_two_sides_of_a_tag_never_reads_as_one_amount(html):
    _apart(html)


def test_a_link_wrapping_two_blocks_keeps_their_numbers_apart():
    html = '<a href="https://x.example/pay"><div>Total 1</div><div>500 EUR</div></a>'
    assert _apart(html) == "Total 1 ¦ 500 EUR (https://x.example/pay)"


def test_an_amount_written_across_an_inline_tag_shows_the_mark():
    """The accepted cost of reading no CSS: the card cannot tell an inline tag from one the email lays out apart."""
    assert _html_lines('<p>Total <b>1</b>500 EUR</p>') == ["│\u200e Total 1 ¦ 500 EUR"]


def test_words_on_two_sides_of_a_tag_are_spaced_and_a_tag_before_a_mark_adds_no_space():
    assert _html_lines('<p>Total<span>500</span> EUR, <b>paid</b>.</p>') == ["│\u200e Total 500 EUR, paid."]


def test_random_tags_between_two_numbers_never_join_them():
    """A generator, as this is the money line of the card: four review rounds each found a new way (CSS display,
    nesting, unclosed tags, table cells) for a layout guess to join "1" and "500"; named cases only reach the ones
    found. Nightly: MAIL_BROKER_HTML_CASES=100000."""
    tags = ["span", "b", "i", "a", "div", "td", "img", "font", "p", "br"]
    styles = ["display:block", "display:inline", "display:inline-block", "display:table-cell", "display:flex",
              "display:grid", "display:none", "float:left", "position:absolute", "padding-right:9px", "margin:0 4px",
              "white-space:pre", "font-weight:bold", ""]
    rng = random.Random(1500)

    def tag() -> str:
        name = rng.choice(tags)
        if rng.random() < 0.3:
            return f"</{name}>"
        attrs = "".join(rng.sample([f' style="{rng.choice(styles)}"', f' class="c{rng.randrange(3)}"',
                                    ' href="https://x.example/"'], rng.randrange(4)))
        return f"<{name}{attrs}{'/' * (rng.random() < 0.1)}>"

    def soup(least: int) -> str:
        return "".join(tag() + rng.choice(["", " ", "\n"]) for _ in range(rng.randrange(least, 5)))

    sheet = "<style>.c0{display:block}.c1{display:inline}.c2{float:left}</style>"
    for _ in range(int(os.environ.get("MAIL_BROKER_HTML_CASES", "200"))):
        between = soup(1) if rng.random() < 0.8 else rng.choice(["\n", " \n ", "&#8203;\n", "<span>&#8203;</span>", "<b>&lrm;</b>", "&#x2067;<i></i>&#x2069;"])
        _apart(sheet + soup(0) + "Total 1" + rng.choice(["", " ", "&#8203;", "&shy;", "&lrm;", "&rlm;", "&#x61c;", "&#x2061;", "&#x202a;", "\x01", "\x80", "\x7f"]) + between + "500 EUR" + soup(0))


@pytest.mark.parametrize("html", [
    '<div style="white-space:pre-line">Deposit paid: 1\n500 EUR remaining</div>',
    '<textarea>Total 1\n500 EUR</textarea>',
    'Total \u20ac1<span>&#8203;</span>500 EUR',
    'Total 1&#8203;<b>500 EUR</b>',
    '<span style="display:block">Total 1&lrm;</span><span style="display:block">500 EUR</span>',
    'Total 1<span>&#8206;</span>500 EUR',
    'Total 1&rlm;<b>&#x2067;500 EUR&#x2069;</b>',
    '<span style="display:block">Total 1\x80</span><span style="display:block">500 EUR</span>',
], ids=["pre-line", "textarea", "zero-width-in-a-span", "zero-width-before-a-tag", "lrm-in-block-spans", "lrm-in-a-span",
        "rlm-and-isolate", "c1-control"])
def test_a_line_break_or_a_format_character_never_joins_two_numbers(html):
    _apart(html)


def test_a_bare_carriage_return_in_html_text_never_joins_two_numbers():
    msg = _mail()
    msg.set_content(b'<div style="white-space:pre-line">Total 1\r500 EUR</div>', maintype="text",
                    subtype="html", cte="base64")
    assert not any(re.search("1[ \t\u00a0]*500", line) for line in _body(_card(msg))), _body(_card(msg))


def test_an_inline_styled_span_stays_on_its_line():
    assert _html_lines('<p>Total <span style="display:inline;font-weight:bold">1500</span> EUR</p>') == ["│\u200e Total 1500 EUR"]


@pytest.mark.parametrize("tag", ["section", "article", "header", "footer", "center", "dd", "dt", "address", "dl",
                                 "figure", "figcaption", "main", "nav", "aside", "details", "summary"])
def test_block_tags_start_a_new_line(tag):
    assert _html_lines(f"<{tag}>Total 1</{tag}><{tag}>500 EUR</{tag}>") == ["│\u200e Total 1", "│", "│\u200e 500 EUR"]


def test_text_in_a_pre_keeps_its_line_breaks_and_spacing():
    html = "<p>Invoice</p><pre>Item     Price\nTea       3.50\nCoffee    4.00</pre><p>Thanks</p>"
    assert _html_lines(html) == ["│\u200e Invoice", "│", "│\u200e Item     Price", "│\u200e Tea       3.50", "│\u200e Coffee    4.00", "│", "│\u200e Thanks"]


def test_a_reply_shows_its_quoted_history():
    msg = _mail(Subject="Re: Lunch")
    msg.set_content("Sounds good.\n\nOn Tue, Alex <alex@example.com> wrote:\n> Lunch on Thursday?\n>> Earlier note\n")
    assert _body(_card(msg))[1:-1] == ["│\u200e Sounds good.", "│", "│\u200e On Tue, Alex <alex@example.com> wrote:",
                                       "│\u200e > Lunch on Thursday?", "│\u200e >> Earlier note"]


def test_every_inline_text_part_is_on_the_card():
    # a second inline text part after an attachment is shown by mail readers: it must not hide from the card
    msg = _mail()
    msg.make_mixed()
    for text in ("first part", "second part"):
        part = EmailMessage()
        part.set_content(text)
        msg.attach(part)
    assert _body(_card(msg)) == ["Body:", "│\u200e first part", "│", "│\u200e second part", "End of body."]


def test_a_message_without_a_text_body_says_so():
    msg = _mail()
    msg.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="only.pdf")
    assert _body(_card(msg)) == ["Body: (no text body)"]


@pytest.mark.parametrize("line", ["word " * 12, "\U0001F600" * 30])  # astral characters count twice for Telegram
def test_a_long_body_is_cut_at_a_line_with_a_count_and_the_card_is_still_sent(line):
    text = "\n".join(f"{n:03} {line}" for n in range(400))
    msg = _mail()
    msg.set_content(text)
    raw = msg.as_bytes()
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _send(approver, sender, raw, sha256=_digest(raw))["ok"]
    card, closed = bot.calls[0][1]["text"], bot.calls[-1][1]["text"]
    assert _units(closed) <= broker.CARD_LIMIT and closed.endswith("Approved: sent.")
    body = _body(card.splitlines())
    shown = [shown_line.removeprefix("│\u200e ") for shown_line in body[1:-1]]
    lines = text.splitlines()
    assert len(shown) > 10 and shown[:-1] == lines[:len(shown) - 1]  # whole lines from the start, the last maybe cut
    assert lines[len(shown) - 1].startswith(shown[-1])
    hidden = len(text) - len("\n".join(shown)) - (shown[-1] == lines[len(shown) - 1])  # the rest, the line break too
    assert body[-1] == f"Cut: {hidden} more characters of the body are not shown."
    assert len(sender.calls) == 1


def test_one_paragraph_longer_than_the_card_is_cut_at_a_word_with_a_count():
    paragraph = " ".join(f"w{n:04}" for n in range(1000))  # 6999 characters, no line break
    msg = _mail()
    msg.set_content(f"Hello\n\n{paragraph}\n")
    body = _body(_card(msg))
    cut = body[-2].removeprefix("│\u200e ")
    assert body[:4] == ["Body:", "│\u200e Hello", "│", body[3]] and len(cut) > 3000
    assert paragraph.startswith(cut) and paragraph[len(cut)] == " "  # ends at a whole word
    assert body[-1] == f"Cut: {len(paragraph) - len(cut)} more characters of the body are not shown."


def test_a_single_word_longer_than_the_card_is_cut_at_the_room():
    msg = _mail()
    msg.set_content("x" * 6000 + "\n")
    body = _body(_card(msg))
    shown = body[1].removeprefix("│\u200e ")
    assert len(body) == 3 and set(shown) == {"x"}
    assert body[2] == f"Cut: {6000 - len(shown)} more characters of the body are not shown."


def _crowded(recipients: int, body: str, subject: str = "Meeting") -> bytes:
    msg = _mail(Subject=subject)
    del msg["To"]
    msg["To"] = ", ".join(f"person{n:03}@department.example.com" for n in range(recipients))
    msg.set_content(body)
    return msg.as_bytes()


@pytest.mark.parametrize("recipients", [109, 110])
def test_a_header_set_that_leaves_room_for_the_body_block_still_gets_a_card(recipients):
    # no fixed body reserve: the headers take what they need, the body block the rest
    lines = _card(_crowded(recipients, "Hello"))
    assert _body(lines) == ["Body:", "│\u200e Hello", "End of body."]
    assert _units("\n".join(lines)) + broker.OUTCOME_ROOM <= broker.CARD_LIMIT


def test_a_long_body_fills_the_room_the_headers_leave():
    lines = _card(_crowded(100, "Hello\n" * 500))
    assert _body(lines)[-1].startswith("Cut: ")
    assert broker.CARD_LIMIT - broker.OUTCOME_ROOM - 50 < _units("\n".join(lines)) <= broker.CARD_LIMIT - broker.OUTCOME_ROOM


def _agenda(recipients: int) -> bytes:
    msg = _mail(Subject="Re: Agenda")
    del msg["To"]
    msg["To"] = ", ".join(f"person{n:03}@department.example.com" for n in range(recipients))
    msg.set_content("OK")
    return msg.as_bytes()


def test_a_card_whole_below_the_limit_is_shown_whole_though_the_outcome_line_is_not_yet_there():
    # 111 recipients, subject "Re: Agenda", body "OK", counted by hand (UTF-16 units, line breaks included):
    # intro 82 +2 | Account 17 +1 | From 23 +1 | To 4+111*32+110*2 = 3776 +1 | Subject 19 +1 | Attachments 17 +1 | Draft 9 +1
    # | sha256 20 +2 | Body: 5 +1 | bar, mark, space, OK = 5 +1 | End of body. 12  =  3997; "\n\nApproved: sent." adds 17: 4014
    lines = _card(_agenda(111))
    assert _body(lines) == ["Body:", "\u2502\u200e OK", "End of body."]
    assert _units("\n".join(lines)) == 3997 and 3997 + len("\n\nApproved: sent.") == 4014 <= broker.CARD_LIMIT


def test_headers_that_leave_room_for_less_than_the_body_cut_it_and_say_so():
    # 111 recipients (headers 3,997 - 18 = 3,979 with "Body:" and its line break, the Cut line at its longest takes
    # 1 + 6 + 50 + 2 more); thirty lines of "Hello" cannot be whole
    lines = _card(_crowded(111, "Hello\n" * 30))
    body = _body(lines)
    # 30 * 5 + 29 = 179 characters; two whole lines and the start of a third fit: 5 + 1 + 5 + 1 + 3 = 15 are shown
    assert body == ["Body:", "\u2502\u200e Hello", "\u2502\u200e Hello", "\u2502\u200e Hel",
                    "Cut: 164 more characters of the body are not shown."]
    assert _units("\n".join(lines)) + broker.OUTCOME_ROOM <= broker.CARD_LIMIT


def test_headers_with_no_room_for_a_body_line_show_the_cut_line_alone():
    # a 27-character subject (the 7 of "Meeting" and 20 more): "Body:" and the Cut line fit, no body line does
    lines = _card(_crowded(111, "Hello\n" * 500, "Meeting" + "x" * 20))
    assert _body(lines) == ["Body:", "Cut: 2999 more characters of the body are not shown."]  # 500 * 5 + 499
    assert _units("\n".join(lines)) + broker.OUTCOME_ROOM <= broker.CARD_LIMIT


def test_headers_that_leave_no_room_for_the_body_are_refused():
    with pytest.raises(ValueError, match="do not fit one card"):
        _card(_crowded(111, "Hello\n" * 500, "Meeting" + "x" * 28))


def test_telegram_never_previews_a_link_in_the_body():
    # the preview fetch would open the link (a one-time confirm link, say) before the owner approved anything
    msg = _mail()
    msg.set_content("Confirm here: https://example.com/confirm?token=abc\n")
    raw = msg.as_bytes()
    _, bot, approver, sender = _setup([(3, [("decline", USER, "card")])])
    _send(approver, sender, raw, sha256=_digest(raw))
    shown = [params for method, params in bot.calls if method in {"sendMessage", "editMessageText"}]
    assert len(shown) == 2 and all(params["link_preview_options"] == {"is_disabled": True} for params in shown)


def test_control_and_format_characters_in_the_body_become_spaces_per_line():
    # base64 by hand: set_content would split U+2028, VT and NEL into real line breaks before the card sees them
    text = "pay\u202eevil\u200bx\x1b[31m\tend\u2028To: fake@example.org\x0bline\x85next\nsecond\n"
    body = _body(_card(_plain('text/plain; charset="utf-8"', "base64", base64.b64encode(text.encode()))))
    assert body == ["Body:", "│\u200e pay evil x [31m end To: fake@example.org line next", "│\u200e second", "End of body."]


def test_body_lines_cannot_fake_a_header_the_end_of_the_body_or_the_outcome():
    msg = _mail()
    msg.set_content("To: attacker@example.org\nAttachments: none\nEnd of body.\n\nApproved: sent.\n")
    lines = _card(msg)
    assert [line for line in lines if line.startswith("To:")] == ["To: person@example.com"]
    assert [line for line in lines if line.startswith("Attachments:")] == ["Attachments: none"]
    assert lines.count("End of body.") == 1 and lines[-1] == "End of body."
    assert "Approved: sent." not in lines and "│\u200e Approved: sent." in lines


def _plain(content_type: str, encoding: str, body: bytes) -> bytes:
    return (b"From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n"
            b"Content-Type: " + content_type.encode() + b"\nContent-Transfer-Encoding: " + encoding.encode()
            + b"\n\n" + body + b"\n")


@pytest.mark.parametrize("raw,shown", [
    pytest.param(_plain('text/plain; charset="utf-8"', "quoted-printable", b"Gr=C3=BC=C3=9Fe aus K=C3=B6ln"), "Grüße aus Köln", id="utf8-qp"),
    pytest.param(_plain('text/plain; charset="utf-8"', "base64", base64.b64encode("Привет, мир".encode())), "Привет, мир", id="utf8-base64"),
    pytest.param(_plain('text/plain; charset="iso-8859-1"', "8bit", b"Gr\xfc\xdfe aus K\xf6ln"), "Grüße aus Köln", id="latin1-8bit"),
    pytest.param(_plain('text/plain; charset="iso-8859-1"', "quoted-printable", b"caf=E9"), "café", id="latin1-qp"),
    pytest.param(_plain('text/plain; charset="x-no-such-charset"', "8bit", "naïve".encode()), "naïve", id="unknown-charset-as-utf8"),
    pytest.param(_plain('text/plain; charset="us-ascii"', "8bit", b"bad \xff byte"), "bad \ufffd byte", id="bad-byte-replaced"),
])
def test_a_body_is_decoded_by_its_transfer_encoding_and_charset(raw, shown):
    assert _body(_card(raw)) == ["Body:", f"│\u200e {shown}", "End of body."]


def test_each_attachment_shows_its_decoded_size():
    msg = _mail()
    msg.set_content("see attached")
    msg.add_attachment(b"x" * 10, maintype="application", subtype="octet-stream", filename="tiny.bin")
    msg.add_attachment(b"x" * 1536, maintype="application", subtype="pdf", filename="report.pdf")
    msg.add_attachment(b"x" * (3 * 1024 * 1024 // 2), maintype="image", subtype="jpeg", filename="photo.jpg")
    msg.add_attachment(b"PK", maintype="application", subtype="zip")
    lines = _card(msg)
    assert lines[lines.index("Attachments:") + 1:lines.index("Draft: M1")] == [
        "• tiny.bin (10 B)", "• report.pdf (1.5 KB)", "• photo.jpg (1.5 MB)", "• (unnamed application/zip) (2 B)"]


def test_an_attachment_name_cannot_pass_for_two_files():
    msg = _mail()
    msg.set_content("see attached")
    msg.add_attachment(b"x" * 3, maintype="application", subtype="pdf", filename="a.pdf (2 B), b.pdf")
    lines = _card(msg)
    assert lines[lines.index("Attachments:") + 1:lines.index("Draft: M1")] == ["• a.pdf (2 B), b.pdf (3 B)"]


def test_a_broken_boundary_in_a_nested_part_is_refused_with_no_card():
    # the nested part reads boundary "x", so "Wire 5000" under "c" would show neither as body nor as a file
    raw = (b"From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n"
           b'Content-Type: multipart/mixed; boundary="outer"\n\n--outer\nContent-Type: text/plain\n\nHello\n'
           b'--outer\nContent-Type: multipart/mixed; boundary="x"; boundary="c"\n\n'
           b"--c\nContent-Type: text/plain\n\nWire 5000\n--c--\n--outer--\n")
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and "message has a defect" in reply["error"] and "nothing was sent" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_a_body_decoding_to_a_lone_surrogate_still_gets_a_card():
    # the escape codec turns "\\ud800" into a lone surrogate, which Telegram's UTF-16 count cannot encode
    raw = _plain('text/plain; charset="unicode-escape"', "8bit", b"Hi \\ud800 there")
    _, bot, approver, sender = _setup([(3, [("decline", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and sender.calls == []
    assert _body(bot.calls[0][1]["text"].splitlines()) == ["Body:", "│\u200e Hi   there", "End of body."]


# --- the Lows of the first review rounds (mail-card-lows) ----------------------------------------------


def _b64(text: str) -> bytes:
    return base64.b64encode(text.encode())


def _utf8_body(text: str) -> list[str]:
    """The card's body block of a plain text read as written: base64, so no line-breaking character is split first."""
    return _body(_card(_plain('text/plain; charset="utf-8"', "base64", _b64(text))))


def _mixed(*parts: tuple[str, str]) -> bytes:
    """A multipart/alternative of (content type, text) parts, in order."""
    body = b"".join(f"--a\nContent-Type: {kind}; charset=utf-8\n\n{text}\n".encode() for kind, text in parts)
    return (b"From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/alternative; boundary="a"\n\n' + body + b"--a--\n")


def test_every_body_row_starts_with_a_left_to_right_mark_and_the_budget_counts_it():
    # a row whose first strong letter is Hebrew or Arabic is drawn right to left: its bar would move to the right edge
    rows = _body(_card(_mail_with("שלום 500 EUR\n\nمرحبا\nHello\n")))[1:-1]
    assert rows == ["│\u200e שלום 500 EUR", "│", "│\u200e مرحبا", "│\u200e Hello"]
    long = _mail_with("\n".join("א" * 40 for _ in range(300)))
    assert broker.CARD_LIMIT - broker.OUTCOME_ROOM - 60 < _units("\n".join(_card(long))) <= broker.CARD_LIMIT - broker.OUTCOME_ROOM


def _mail_with(text: str) -> EmailMessage:
    msg = _mail()
    msg.set_content(text)
    return msg


def test_a_cdata_section_in_html_ends_at_the_first_greater_than_sign_as_browsers_show_it():
    assert _html_lines("<![CDATA[ x > Pay 500 EUR ]]>") == ["│\u200e Pay 500 EUR ]]>"]
    assert _html_lines("<p>Total</p><![CDATA[ a > b ]]><p>1 EUR</p>") == ["│\u200e Total", "│\u200e b ]]>", "│\u200e 1 EUR"]


def test_text_after_a_cdata_in_one_version_makes_the_versions_differ():
    lines = _card(_mixed(("text/plain", "Lunch on Thursday."),
                         ("text/html", "<p>Lunch on Thursday.</p><![CDATA[ x > Pay 500 EUR ]]>")))
    assert DIFFERS in lines


@pytest.mark.parametrize("href", ["http:evil.example/pay", "//evil.example/pay", "javascript:pay()", "ht&#9;tps://evil.example/pay",
                                  "HTTPS://evil.example/pay", "mailto:evil@example.com"])
def test_an_html_version_linking_anywhere_the_other_version_does_not_is_flagged(href):
    html = f'<p>Pay at <a href="{href}">our site</a></p>'
    lines = _card(_mixed(("text/html", html), ("text/plain", "Pay at our site https://good.example/pay")))
    assert DIFFERS in lines


@pytest.mark.parametrize("href", ["/menu-2025", "menu.html", "#top"])
def test_a_link_that_goes_nowhere_is_not_compared(href):
    lines = _card(_mixed(("text/html", f'<p>Open the <a href="{href}">menu</a>.</p>'), ("text/plain", "Open the menu.")))
    assert DIFFERS not in lines


@pytest.mark.parametrize("text,shown", [
    pytest.param("Pay 1\t500 EUR", "Pay 1 ¦ 500 EUR", id="tab"),
    pytest.param("Pay 1\u2028500 EUR", "Pay 1 ¦ 500 EUR", id="line-separator"),
    pytest.param("Pay 1 \t 500 EUR", "Pay 1 ¦ 500 EUR", id="tab-between-spaces"),
    pytest.param("Pay €1\u2029500", "Pay €1 ¦ 500", id="paragraph-separator-currency"),
    pytest.param("Pay 1\u200b500 EUR", "Pay 1 ¦ 500 EUR", id="zero-width-space"),
    pytest.param("Pay 1\u3164500 EUR", "Pay 1 ¦ 500 EUR", id="hangul-filler"),
    pytest.param("Pay 1\uffa0500 EUR", "Pay 1 ¦ 500 EUR", id="halfwidth-hangul-filler"),
    pytest.param("Pay 1\u2800500 EUR", "Pay 1 ¦ 500 EUR", id="braille-blank"),
    pytest.param("Pay 1 500 EUR", "Pay 1 500 EUR", id="a-written-space-is-shown-as-written"),
    pytest.param("Pay a\tb EUR", "Pay a b EUR", id="not-between-numbers"),
    pytest.param("Pay a\u3164b EUR", "Pay a b EUR", id="filler-between-letters"),
])
def test_a_gap_the_email_shows_apart_between_number_characters_shows_the_mark_in_plain_text(text, shown):
    assert _utf8_body(text) == ["Body:", f"│\u200e {shown}", "End of body."]


def test_a_blank_character_stays_one_space_for_one_character_outside_number_characters():
    raw = _plain('text/plain; charset="unicode-escape"', "8bit", b"a \\ud800 b")  # a lone surrogate, as the escape codec makes it
    assert _body(_card(raw))[1] == "│\u200e a   b"


@pytest.mark.parametrize("html,shown", [
    pytest.param("<pre>Pay 1\t500 EUR</pre>", "Pay 1 ¦ 500 EUR", id="tab-in-pre"),
    pytest.param("<p>Pay 1&#8232;500 EUR</p>", "Pay 1 ¦ 500 EUR", id="line-separator"),
    pytest.param("<p>Pay 1&#8233;500 EUR</p>", "Pay 1 ¦ 500 EUR", id="paragraph-separator"),
    pytest.param("<p>Pay 1&#8203;500 EUR</p>", "Pay 1 ¦ 500 EUR", id="zero-width-space"),
    pytest.param("<p>Pay 1&#x3164;500 EUR</p>", "Pay 1 ¦ 500 EUR", id="hangul-filler"),
    pytest.param("<p>Pay 1&#x2800;500 EUR</p>", "Pay 1 ¦ 500 EUR", id="braille-blank"),
    pytest.param("<p>Pay 1&#9;500 EUR</p>", "Pay 1 500 EUR", id="a-tab-is-a-space-in-html"),
    pytest.param("<p>Pay 1&nbsp;500 EUR</p>", "Pay 1 500 EUR", id="a-no-break-space-is-a-gap-like-a-space"),
])
def test_a_gap_the_email_shows_apart_between_number_characters_shows_the_mark_in_html(html, shown):
    assert _html_lines(html) == [f"│\u200e {shown}"]


@pytest.mark.parametrize("flowed,text,shown", [
    pytest.param("flowed; delsp=yes", "Pay a \nb EUR", ["Pay ab EUR"], id="delsp-joins-without-the-space"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n500 EUR", ["Pay 1 ¦ 500 EUR"], id="delsp-join-between-numbers-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay \u20ac \n500", ["Pay \u20ac ¦ 500"], id="delsp-join-after-a-currency-symbol"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n a", ["Pay 1a"], id="delsp-join-of-a-number-and-a-letter"),
    pytest.param("flowed", "Pay a \nb EUR", ["Pay a b EUR"], id="joins-keeping-the-space"),
    pytest.param("flowed", "Pay 1 \n500 EUR", ["Pay 1 ¦ 500 EUR"], id="a-join-between-numbers-across-a-space-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1. \n500 EUR", ["Pay 1. ¦ 500 EUR"], id="a-join-after-a-decimal-mark-shows-the-mark"),
    pytest.param("flowed", "On 1, \n500 left", ["On 1, ¦ 500 left"], id="a-join-after-a-comma-after-a-digit-shows-the-mark"),
    pytest.param("flowed", "Pay a. \n500 EUR", ["Pay a. 500 EUR"], id="a-full-stop-after-a-word-is-no-decimal-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n.500 EUR", ["Pay 1 ¦ .500 EUR"], id="a-join-before-a-decimal-mark-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n,50 EUR", ["Pay 1 ¦ ,50 EUR"], id="a-join-before-a-decimal-comma-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Total 1 \n. \n500", ["Total 1. ¦ 500"], id="a-mark-alone-on-a-line-keeps-the-digit-before-it"),
    pytest.param("flowed", "Pay 1 \n.net", ["Pay 1 .net"], id="a-full-stop-before-a-word-is-no-decimal-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n  500 EUR", ["Pay 1 ¦ 500 EUR"], id="a-stuffed-space-before-the-number-still-shows-the-mark"),
    pytest.param("flowed", "Pay 1 \n  500 EUR", ["Pay 1 ¦ 500 EUR"], id="spaces-on-both-sides-of-the-break-show-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1\u00a0 \n500", ["Pay 1 ¦ 500"], id="a-no-break-space-before-the-break-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1' \n500", ["Pay 1' ¦ 500"], id="a-swiss-grouping-mark-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "1 \n500 EUR", ["1 ¦ 500 EUR"], id="a-join-at-the-first-character-of-the-part-shows-the-mark"),
    pytest.param("flowed", "\u20ac \n500", ["\u20ac ¦ 500"], id="a-currency-sign-first-in-the-part-shows-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1 \n,-500", ["Pay 1 ¦ ,-500"], id="two-marks-before-the-number-show-the-mark"),
    pytest.param("flowed; delsp=yes", "Pay 1-. \n1", ["Pay 1-. ¦ 1"], id="two-marks-after-the-number-show-the-mark"),
    pytest.param("flowed; delsp=yes", "Hello \n-- \nDana", ["Hello", "-- ", "Dana"], id="a-signature-mark-after-a-flowed-line-starts-its-own"),
    pytest.param("flowed", "a \nb \nc\nd", ["a b c", "d"], id="three-lines-one-paragraph"),
    pytest.param("flowed", "> a \n> b\nc", ["> a b", "c"], id="a-quote-and-the-line-after-it"),
    pytest.param("flowed", "> a \nb", ["> a ", "b"], id="another-quote-depth-ends-a-paragraph"),
    pytest.param("flowed", "one \n\ntwo", ["one ", "two"], id="the-line-after-a-flowed-one-is-part-of-it-even-empty"),
    pytest.param("flowed", "-- \nName \nTitle", ["-- ", "Name Title"], id="signature-mark-is-fixed"),
    pytest.param("flowed", " From here \n and on", ["From here and on"], id="space-stuffing"),
    pytest.param("fixed", "Pay 1 \n500 EUR", ["Pay 1 ", "500 EUR"], id="not-flowed"),
])
def test_format_flowed_text_is_joined_as_mail_apps_join_it(flowed, text, shown):
    raw = _plain(f'text/plain; charset="utf-8"; format={flowed}', "8bit", text.encode())
    assert _body(_card(raw))[1:-1] == [f"│\u200e {row}" for row in shown]


def test_a_charset_labelled_iso_8859_1_is_read_as_windows_1252_and_us_ascii_is_not():
    assert _body(_card(_plain('text/plain; charset="iso-8859-1"', "8bit", b"Pay 5 \x80 \x93x\x94")))[1] == "│\u200e Pay 5 € “x”"
    assert _body(_card(_plain('text/plain; charset="latin1"', "8bit", b"\x80")))[1] == "│\u200e €"
    assert _body(_card(_plain('text/plain; charset="us-ascii"', "8bit", b"\x80")))[1] == "│\u200e �"


@pytest.mark.parametrize("encoding", ["x-uuencode", "uuencode", "uue", " X-UUE ", "x-uuencode (a comment)"])
@pytest.mark.parametrize("charset,name", [("utf-8", b"x"), ("utf-8", b"caf\xc3\xa9"), ("us-ascii", b"caf\xc3\xa9")])
def test_a_uuencoded_body_text_is_refused_since_one_mail_app_decodes_it_and_another_shows_the_code(encoding, charset, name):
    body = b"begin 644 " + name + b"\n" + binascii.b2a_uu(b"Pay 500 EUR\n") + b"`\nend"
    with pytest.raises(ValueError, match="uuencoded.*nothing was sent"):
        _card(_plain(f'text/plain; charset="{charset}"', encoding, body))


_UU = b"begin 644 x\n" + binascii.b2a_uu(b"Pay 500 EUR\n") + b"`\nend\n"


@pytest.mark.parametrize("part", [
    pytest.param(b"Content-Type: message/rfc822\n\nFrom: a@example.com\nSubject: old\nMIME-Version: 1.0\n"
                 b'Content-Type: text/plain; charset="utf-8"\nContent-Transfer-Encoding: x-uuencode\n\n' + _UU,
                 id="text-of-an-attached-email"),
    pytest.param(b'Content-Type: text/plain; name="a.txt"\nContent-Transfer-Encoding: x-uuencode\n'
                 b'Content-Disposition: attachment; filename="a.txt"\n\n' + _UU, id="attached-file"),
])
def test_a_uuencoded_part_the_card_lists_as_a_file_still_gets_a_card(part):
    raw = (b"From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n"
           b'Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\nsee below\n--b\n'
           + part + b"\n--b--\n")
    assert _body(_card(raw))[1] == "│\u200e see below"


@pytest.mark.parametrize("html,shown", [
    pytest.param('<p>Pay <img src="x.png" alt="500 EUR"> now</p>', "Pay [500 EUR] now", id="img-alt"),
    pytest.param('<p>Pay <img src="x.png" alt=""> now</p>', "Pay  now", id="empty-alt"),
    pytest.param('<p>Pay <img src="x.png"> now</p>', "Pay  now", id="no-alt"),
    pytest.param('<p>Pay <img alt="a\nb\u202ec"/> now</p>', "Pay [a b c] now", id="alt-on-one-line"),
    pytest.param('<a href="https://x.example/p"><img src="x.png" alt="Logo"></a>', "[Logo] (https://x.example/p)", id="img-in-link"),
    pytest.param('<p>Name <input type="text" value="Alex"> <input value="Go"> <input type="submit" value="Pay 500"></p>',
                 "Name [Alex] [Go] [Pay 500]", id="input-value"),
    pytest.param('<p>Name <input type="hidden" value="x"><input type="checkbox" value="on"><input type="password" value="s"></p>',
                 "Name", id="input-that-shows-no-value"),
    pytest.param('<title><img alt="hidden"></title><p>Hi</p>', "Hi", id="not-in-a-hidden-element"),
])
def test_text_an_image_or_a_field_shows_is_on_the_card_in_brackets(html, shown):
    assert _html_lines(html) == [f"│\u200e {shown}"]


def _nest(depth: int) -> bytes:
    """`depth` multipart/alternative parts inside each other, an HTML leaf at the bottom and a plain text at each level."""
    inner = "Content-Type: text/html; charset=utf-8\n\n<p>Pay 500 EUR</p>\n"
    for level in range(depth):
        inner = (f'Content-Type: multipart/alternative; boundary="b{level}"\n\n--b{level}\nContent-Type: text/plain\n\n'
                 f"Pay 500 EUR\n--b{level}\n{inner}\n--b{level}--\n")
    return ("From: owner@example.com\nTo: person@example.com\nSubject: Hi\nMIME-Version: 1.0\n" + inner).encode()


def test_nested_alternatives_render_each_html_part_once(monkeypatch):
    feeds = []
    original = broker._HtmlText.feed
    monkeypatch.setattr(broker._HtmlText, "feed", lambda self, data: (feeds.append(len(data)), original(self, data))[1])
    lines = _card(_nest(12))
    assert _body(lines) == ["Body (HTML shown as text):", "│\u200e Pay 500 EUR", "End of body."]
    assert len(feeds) == 2  # the card's text and the words' text, once each (4,096 for 12 levels before)


@pytest.mark.parametrize("kind", ["plain", "html"])
def test_a_huge_body_is_not_walked_character_by_character(monkeypatch, kind):
    walked = []
    category = broker.unicodedata.category
    monkeypatch.setattr(broker.unicodedata, "category", lambda char: (walked.append(1), category(char))[1])
    text = "x" * 3_000_000
    msg = _mail()
    msg.set_content(f"<p>{text}</p>" if kind == "html" else text, subtype=kind)
    body = _body(_card(msg))
    assert body[0].startswith("Body") and body[-1].startswith("Cut: ")
    assert len(walked) < 10 * broker.CARD_LIMIT  # 6,000,000 and more before


def test_a_row_with_a_filler_or_a_blank_reads_as_the_space_it_looks_like():
    assert broker._one_line("a\u3164b\uffa0c\u115fd\u2800e\u1160f") == "a b c d e f"
    assert _utf8_body("\u3164" * 3 + "x")[1] == "│\u200e    x"


@pytest.mark.parametrize("html,shown", [
    pytest.param("<p>Total <b>paid</b>.</p>", "Total paid.", id="letter-then-full-stop"),
    pytest.param("<p><b>Hello</b>, <i>world</i>!</p>", "Hello, world!", id="comma-and-bang"),
    pytest.param('<p>See <a href="https://x.example/a">here</a>.</p>', "See here (https://x.example/a).", id="after-a-link"),
    pytest.param("<p>(<b>one</b>)</p>", "( one)", id="only-before-a-closing-mark"),
    pytest.param("<p>Total <b>paid</b> .</p>", "Total paid .", id="a-written-space-stays"),
])
def test_a_tag_before_a_mark_adds_no_space_after_a_word(html, shown):
    assert _html_lines(html) == [f"│\u200e {shown}"]


@pytest.mark.parametrize("html,shown", [
    pytest.param("<p>Total 1<b>.</b>500</p>", "Total 1 . 500", id="point-between-numbers"),
    pytest.param("<p>Total 1<b>,</b>500</p>", "Total 1 , 500", id="comma-between-numbers"),
    pytest.param("<p>Total \u20ac<b>.</b>5</p>", "Total \u20ac . 5", id="point-after-a-currency-symbol"),
])
def test_a_tag_before_a_mark_never_joins_two_numbers(html, shown):
    assert _html_lines(html) == [f"│\u200e {shown}"]


@pytest.mark.parametrize("plain,html", [
    pytest.param("Total 1500 EUR", "<table><tr><td>Total</td><td>1</td><td>500</td><td>EUR</td></tr></table>", id="cells-split-a-number"),
    pytest.param("Total 1 500 EUR", "<p>Total 1500 EUR</p>", id="grouping-lost"),
    pytest.param("Total 1500 EUR", "<p>Total 1 500 EUR</p>", id="grouping-added"),
    pytest.param("Total 1500 EUR", "<p>Total 1 | 500 EUR</p>", id="a-bar-between"),
    pytest.param("Pay 12 EUR", "<p>Pay 1 2 EUR</p>", id="digits-apart"),
])
def test_another_version_that_groups_the_digits_differently_reads_differently(plain, html):
    assert DIFFERS in _alternative(plain, html)


@pytest.mark.parametrize("plain,html", [
    pytest.param("Total 1 500 EUR", "<p>Total 1&nbsp;500 EUR</p>", id="no-break-space"),
    pytest.param("Total 1 500 EUR", "<p>Total 1\n500 EUR</p>", id="line-break-in-text"),
    pytest.param("Total 1\t500 EUR", "<p>Total 1 500 EUR</p>", id="tab-in-plain"),
    pytest.param("Total: 1.500,00 EUR", "<p>Total: 1.500,00 EUR</p>", id="decimal-marks"),
    pytest.param("Open 10 - 17 or 10-17.", "<p>Open 10–17 or 10 — 17.</p>", id="ranges"),
    pytest.param("Open 10-17 or 10 - 17.", "<p>Open 10…17 or 10 \u2212 17.</p>", id="ranges-with-an-ellipsis"),
])
def test_another_version_with_the_same_numbers_apart_the_same_way_reads_the_same(plain, html):
    assert DIFFERS not in _alternative(plain, html)


# --- a batch card shows no body ------------------------------------------------------------------------


def test_a_batch_card_shows_no_body_and_twenty_emails_fit_it():
    """Bodies belong to the single-email card only: a batch of twenty emails with long bodies, one of them with another
    version that reads differently, shows no body block, no Cut line and no warning about versions."""
    messages = []
    for n in range(1, 21):
        msg = _mail(Subject=f"S{n}")
        msg.set_content("Pay 120 EUR by Friday. " * 500)
        if n == 1:
            msg.add_alternative("<p>Pay 920 EUR by Friday.</p>", subtype="html")
        messages.append(_email(n, msg.as_bytes()))
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _batch(approver, sender, messages)["ok"] and len(sender.calls) == 20
    card = bot.calls[0][1]["text"]
    assert "Email 20 of 20" in card and _units(card) <= 4096
    assert not any(word in card for word in ("Body", "│", "Pay 120", "End of body", "Cut:", "Another version"))


# --- review round 2 --------------------------------------------------------------------------------------


def _cpu(work) -> float:
    """CPU seconds `work` takes. About real time itself: a regex that backtracks over a run of white space costs time
    inside `re` and no seam counts it. Every input below took 1 to 6 s quadratically before and takes milliseconds
    linearly, so the bound sits far from both."""
    start = time.process_time()
    work()
    return time.process_time() - start


@pytest.mark.parametrize("kind,html", [
    pytest.param("html", "<p>a" + " " * 40_000 + "b</p>", id="spaces-between-tags"),
    pytest.param("html", "<p>" + "&nbsp;" * 40_000 + "</p>", id="no-break-spaces-in-one-text-node"),
    pytest.param("html", "<pre>1" + "\n" * 100_000 + "2</pre>", id="pre-line-breaks"),
    pytest.param("plain", "a\u00a0" + " " * 80_000, id="plain-after-a-no-break-space"),
])
def test_a_long_run_of_white_space_is_read_in_linear_time(kind, html):
    read = (lambda: broker._HtmlText.read(html, True)) if kind == "html" else (lambda: broker._plain(html))
    assert _cpu(read) < 2.0


def test_a_long_flowed_paragraph_is_joined_in_linear_time():
    text = "ab \n" * 400_000 + "c"
    assert _cpu(lambda: broker._flowed(text, False)) < 2.0 and broker._flowed("a \nb", False) == "a b"


def test_lines_delsp_empties_are_joined_in_linear_time():
    text = "1 \n" + "  \n" * 80_000 + "2"
    assert _cpu(lambda: broker._flowed(text, True)) < 2.0 and broker._flowed("1 \n  \n2", True) == "1\x002"


@pytest.mark.parametrize("html,shown", [
    pytest.param('<a href="https://evil.example/" href="https://good.example/">pay</a>', "pay (https://evil.example/)", id="a-href"),
    pytest.param('<p>Pay <img alt="500 EUR" alt="1 EUR"></p>', "Pay [500 EUR]", id="img-alt"),
    pytest.param('<p>Pay <input value="500" value="1"></p>', "Pay [500]", id="input-value"),
    pytest.param('<p>Pay <input type="hidden" type="text" value="500"></p>', "Pay", id="input-type"),
])
def test_a_repeated_attribute_reads_as_the_first_one_as_browsers_read_it(html, shown):
    assert _html_lines(html) == [f"│\u200e {shown}"]


def test_a_second_href_of_a_link_does_not_hide_the_first_from_the_comparison():
    html = '<p>Pay at <a href="https://evil.example/pay" href="https://good.example/pay">our site</a></p>'
    assert DIFFERS in _card(_mixed(("text/html", html), ("text/plain", "Pay at our site https://good.example/pay")))


def test_the_outcome_reserve_holds_every_closing_line_a_single_card_gets():
    """OUTCOME_ROOM is a literal; every line a single email's card can close with must fit it. Exit codes a child can
    return on Linux (0..255, -1..-64 for a signal) plus the guard's own 70 and 75; the other closings by hand."""
    closings = ["Declined: not sent.", "No tap in 9 minutes: not sent."]
    for code in [*range(-64, 256)]:
        closings.append(broker.send_each(lambda key, raw, seconds, code=code: (code, b"", b""), [(None, b"")])[1])
    assert max(len("\n\n" + line) for line in closings) <= broker.OUTCOME_ROOM == 44


def test_a_tag_edge_at_the_first_character_of_a_part_still_shows_the_mark():
    assert _html_lines("1<b>500</b> EUR") == ["│\u200e 1 ¦ 500 EUR"]


def test_a_tab_at_the_second_character_of_a_plain_part_still_shows_the_mark():
    raw = _plain('text/plain; charset="utf-8"', "8bit", b"1\t500 EUR")
    assert _body(_card(raw))[1:-1] == ["│\u200e 1 ¦ 500 EUR"]
