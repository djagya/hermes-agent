"""The mail approval card's body block (docker/sera-toolbox/mail-broker.py): the text of exactly the bytes sent,
cut to the room the headers leave, on a single send's card (a batch card shows no bodies)."""
from __future__ import annotations

import base64
import os
import random
import re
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
    assert _body(_card(msg)) == ["Body:", "│ Hi Alex,", "│", "│ Thursday works.", "End of body."]


def test_an_html_only_body_shows_as_text_without_tags():
    msg = _mail()
    msg.set_content("<html><head><title>t</title><style>p {color: red}</style></head><body>"
                    "<p>Hello &amp; welcome</p>\n<script>steal()</script><p>Second<br>line &lt;3</p></body></html>",
                    subtype="html")
    body = _body(_card(msg))
    assert body == ["Body (HTML shown as text):", "│ Hello & welcome", "│", "│ Second", "│ line <3", "End of body."]


def test_multipart_alternative_shows_the_last_version_as_mail_apps_do():
    msg = _mail()
    msg.set_content("plain words")
    msg.add_alternative("<p>html words</p>", subtype="html")
    assert _body(_card(msg)) == ["Body (HTML shown as text):", "│ html words", "End of body."]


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
    assert _body(lines) == [label, "│ Wire 5000 EUR to DE00 1234.", "End of body."]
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
    assert _body(_card(msg)) == ["Body (HTML shown as text):", f"│ {shown}", "End of body."]


def _html_lines(html: str) -> list[str]:
    msg = _mail()
    msg.set_content(html, subtype="html")
    return _body(_card(msg))[1:-1]


def test_table_cells_of_a_row_are_told_apart_and_each_row_is_a_line():
    html = "<table><tr><th>Qty</th><th>Price</th></tr><tr><td>1</td><td>500 EUR</td></tr></table>"
    assert _html_lines(html) == ["│ Qty | Price", "│ 1 | 500 EUR"]


def test_table_rows_written_on_lines_and_an_empty_first_cell_keep_their_columns():
    html = "<table>\n <tr>\n  <td></td>\n  <td>Total</td>\n </tr>\n <tr>\n  <td>a</td><td>b</td><td>c</td>\n </tr>\n</table>"
    assert _html_lines(html) == ["│ | Total", "│ a | b | c"]


def test_a_table_inside_a_cell_does_not_hide_the_outer_separator():
    html = "<table><tr><td>Pay</td><td><table><tr><td>1</td><td>2</td></tr></table></td><td>EUR</td></tr></table>"
    assert _html_lines(html) == ["│ Pay |", "│ 1 | 2", "│", "│ | EUR"]


def test_a_cell_count_does_not_leak_from_one_table_into_the_next():
    html = "<table><td>a</td></table><p>x</p><table><td>b</td></table>"
    assert _html_lines(html) == ["│ a", "│", "│ x", "│", "│ b"]


@pytest.mark.parametrize("tag", ["br", "hr"])
@pytest.mark.parametrize("write", ["<{0}>", "<{0}/>", "<{0} />"])
def test_a_line_break_tag_breaks_the_line_once(tag, write):
    assert _html_lines(f"<p>Line 1{write.format(tag)}Line 2</p>") == ["│ Line 1", "│ Line 2"]


def test_a_stray_br_end_tag_breaks_the_line_as_browsers_show_it():
    assert _html_lines("<p>Total 1</br>200 EUR</p>") == ["│ Total 1", "│ 200 EUR"]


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
    assert _html_lines('<p>Total <b>1</b>500 EUR</p>') == ["│ Total 1 ¦ 500 EUR"]


def test_words_on_two_sides_of_a_tag_are_spaced_and_a_tag_inside_spacing_adds_nothing():
    assert _html_lines('<p>Total<span>500</span> EUR, <b>paid</b>.</p>') == ["│ Total 500 EUR, paid ."]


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
    assert _html_lines('<p>Total <span style="display:inline;font-weight:bold">1500</span> EUR</p>') == ["│ Total 1500 EUR"]


@pytest.mark.parametrize("tag", ["section", "article", "header", "footer", "center", "dd", "dt", "address", "dl",
                                 "figure", "figcaption", "main", "nav", "aside", "details", "summary"])
def test_block_tags_start_a_new_line(tag):
    assert _html_lines(f"<{tag}>Total 1</{tag}><{tag}>500 EUR</{tag}>") == ["│ Total 1", "│", "│ 500 EUR"]


def test_text_in_a_pre_keeps_its_line_breaks_and_spacing():
    html = "<p>Invoice</p><pre>Item     Price\nTea       3.50\nCoffee    4.00</pre><p>Thanks</p>"
    assert _html_lines(html) == ["│ Invoice", "│", "│ Item     Price", "│ Tea       3.50", "│ Coffee    4.00", "│", "│ Thanks"]


def test_a_reply_shows_its_quoted_history():
    msg = _mail(Subject="Re: Lunch")
    msg.set_content("Sounds good.\n\nOn Tue, Alex <alex@example.com> wrote:\n> Lunch on Thursday?\n>> Earlier note\n")
    assert _body(_card(msg))[1:-1] == ["│ Sounds good.", "│", "│ On Tue, Alex <alex@example.com> wrote:",
                                       "│ > Lunch on Thursday?", "│ >> Earlier note"]


def test_every_inline_text_part_is_on_the_card():
    # a second inline text part after an attachment is shown by mail readers: it must not hide from the card
    msg = _mail()
    msg.make_mixed()
    for text in ("first part", "second part"):
        part = EmailMessage()
        part.set_content(text)
        msg.attach(part)
    assert _body(_card(msg)) == ["Body:", "│ first part", "│", "│ second part", "End of body."]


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
    shown = [shown_line.removeprefix("│ ") for shown_line in body[1:-1]]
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
    cut = body[-2].removeprefix("│ ")
    assert body[:4] == ["Body:", "│ Hello", "│", body[3]] and len(cut) > 3000
    assert paragraph.startswith(cut) and paragraph[len(cut)] == " "  # ends at a whole word
    assert body[-1] == f"Cut: {len(paragraph) - len(cut)} more characters of the body are not shown."


def test_a_single_word_longer_than_the_card_is_cut_at_the_room():
    msg = _mail()
    msg.set_content("x" * 6000 + "\n")
    body = _body(_card(msg))
    assert len(body) == 3 and set(body[1].removeprefix("│ ")) == {"x"}
    assert body[2] == f"Cut: {6000 - len(body[1].removeprefix('│ '))} more characters of the body are not shown."


def _crowded(recipients: int, body: str) -> bytes:
    msg = _mail(Subject="Meeting")
    del msg["To"]
    msg["To"] = ", ".join(f"person{n:03}@department.example.com" for n in range(recipients))
    msg.set_content(body)
    return msg.as_bytes()


@pytest.mark.parametrize("recipients", [109, 111])  # 111: the card and the outcome line fill the limit exactly
def test_a_header_set_that_leaves_room_for_the_body_block_still_gets_a_card(recipients):
    # no fixed body reserve: the headers take what they need, the body block the rest
    lines = _card(_crowded(recipients, "Hello"))
    assert _body(lines) == ["Body:", "│ Hello", "End of body."]
    assert _units("\n".join(lines)) + broker.OUTCOME_ROOM <= broker.CARD_LIMIT


def test_a_long_body_fills_the_room_the_headers_leave():
    lines = _card(_crowded(100, "Hello\n" * 500))
    assert _body(lines)[-1].startswith("Cut: ")
    assert broker.CARD_LIMIT - broker.OUTCOME_ROOM - 50 < _units("\n".join(lines)) <= broker.CARD_LIMIT - broker.OUTCOME_ROOM


@pytest.mark.parametrize("recipients,body", [(111, "Hello\n" * 500), (112, "Hello")])
def test_headers_that_leave_no_room_for_the_last_body_line_are_refused(recipients, body):
    with pytest.raises(ValueError, match="could not be shown"):
        _card(_crowded(recipients, body))


@pytest.mark.parametrize("recipients,body,blamed", [(111, "Hello\n" * 500, "leave no room for the start of the body"),
                                                    (300, "Hello", "do not fit one card")])
def test_a_refusal_names_what_did_not_fit(recipients, body, blamed):
    with pytest.raises(ValueError, match=blamed):
        _card(_crowded(recipients, body))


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
    assert body == ["Body:", "│ pay evil x [31m end To: fake@example.org line next", "│ second", "End of body."]


def test_body_lines_cannot_fake_a_header_the_end_of_the_body_or_the_outcome():
    msg = _mail()
    msg.set_content("To: attacker@example.org\nAttachments: none\nEnd of body.\n\nApproved: sent.\n")
    lines = _card(msg)
    assert [line for line in lines if line.startswith("To:")] == ["To: person@example.com"]
    assert [line for line in lines if line.startswith("Attachments:")] == ["Attachments: none"]
    assert lines.count("End of body.") == 1 and lines[-1] == "End of body."
    assert "Approved: sent." not in lines and "│ Approved: sent." in lines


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
    assert _body(_card(raw)) == ["Body:", f"│ {shown}", "End of body."]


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
    assert _body(bot.calls[0][1]["text"].splitlines()) == ["Body:", "│ Hi   there", "End of body."]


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
