"""The ``browser_vault`` tool's model-facing schema: every action, its arguments and what each refusal means.

One rule for what may come from chat, stated in the description: a one-time code yes; a password, card data, an API
key or a token never.
"""

from __future__ import annotations

from typing import Any

BROWSER_VAULT_SCHEMA: dict[str, Any] = {
    "name": "browser_vault",
    "description": (
        "Fill saved logins, 2FA codes, cards and addresses on the CURRENT browser page. Secrets never "
        "enter the conversation. "
        "Actions: list (call first: saved logins/cards/addresses as handles; locked password managers appear under "
        "`locked`); fill (handle: a login writes the identifier and the password (identifier_filled false: type the "
        "identifier yourself), card fields after the user confirms, address fields; login/address fills require "
        "their bound origin; a 1Password card can be approved for a selected HTTPS merchant, use merchant_origin to "
        "select its exact tab; card fields may sit in one document or be split across the merchant and ONE hosted "
        "payment provider from the card's hosted_origins, each field exactly once; fields across two providers, "
        "duplicate or ambiguous fields, a missing number/CVC/expiry and unlisted origins are refused; HTTPS is not a "
        "seller reputation check: verify the merchant and checkout terms before requesting consent; it never "
        "submits; purpose=signup separately asks the user to approve account creation with this exact login item "
        "on its exact origin, then fills one unambiguous new-password field on a registration form, plus its ONE "
        "explicitly labelled confirm-password field in the same form when there is one (same password in both); "
        "ambiguous password pairs, a third password, mixed login, OTP and recovery forms are refused; stop on "
        "signup_declined when its consent_outcome is refused; timeout or unavailable is not a refusal: ask the user "
        "to approve once more; it succeeds only when every approved field holds the password after the page "
        "settled: signup_fill_partial, signup_form_changed, signup_fields_not_retained or signup_fill_uncertain mean "
        "a field may hold it, so do not submit or retry, tell the user; signup_target_unsupported carries a reason "
        "code and often a next step; purpose=reset is the same for a choose/reset-a-new-password page (emailed "
        "links, activations) with its own approval: it writes the item's CURRENT saved password, so update the item "
        "first when the password should change; its errors are reset_*). A login fill reports "
        "fill_not_written (with reason; never submit), fill_reverted (the page did not keep a value; do not "
        "submit), password_field_ambiguous (several equal password fields in different forms), "
        "password_outside_open_dialog, form_in_frame (the form may sit in a frame of another origin; "
        "saved_frame_origins names frames on the item's own origins), vault_item_not_found (list again); "
        "save_login (nothing saved for this site: the user "
        "enters it in a masked prompt, Hermes saves and fills it); enter_code (a one-time/2FA code after the "
        "password: generated from a saved authenticator key, else pass code: read an emailed code from the mailbox "
        "yourself and ask the user only for one sent to their phone; no_code_field means a passkey or an app or bank "
        "approval on their device; code_field_unrecognised means code-like boxes exist but none was recognised (read the form); "
        "code_source=recovery with handle types ONE stored recovery code from the item's one field named like "
        "recovery/backup codes (none: recovery_field_not_codes, on 1Password the user renames it \"Recovery codes\"; several: "
        "several_recovery_fields lists them, pass the exact one as field) after the user's approval, one approval per code, "
        "codes_left says how many remain; a code Hermes itself obtained through its own authorized mail workflow, or a one-time "
        "code the user sent in chat for this page, goes in code with expected_origin set to the page's origin, "
        "filled directly without a prompt); unlock (backend: ask the user "
        "to unlock 1Password/Bitwarden); letter_login (handle: a letter-… handle from a sealed letter photo; fills the "
        "letter's identifier and one-time password on the current page if its site is printed in the letter, else "
        "expected_origin asks the user to confirm the site; secret_field / identifier_field name a field by name, id "
        "or label when recognition fails; a second fill needs after_failed_login=true after the page showed the login "
        "failed, or session_expired=true after a sign-in confirmed with letter_signed_in expired (the user confirms "
        "the password can be reused); it never submits); letter_signed_in (handle: call once the page shows the letter "
        "sign-in worked; the backend checks the page itself); letter_done (handle: the form the letter was for was "
        "sent; retires the password). "
        "Non-bank accounts only (refused on the sensitive slots): reset_password (on the choose-a-new-password page "
        "of the site's emailed reset link: Hermes generates a password, saves it in 1Password first (handle: that "
        "login's item; without one, identifier = the account's email or username and label = the site name create "
        "the item), then fills the new-password field and its confirmation; never submits; saved true with "
        "success false means the item holds the new password but the page may not: do not submit, check the "
        "page, then call reset_password once more with the returned handle, which fills the SAME saved password; "
        "rotate=true generates another one, only when the site refused it; symbols=false (a new one without "
        "symbols) when it rejects symbols; registration_page: a sign-up page, use fill purpose=signup (it asks the "
        "user); reason form_text_unreadable: the form could not be read whole, so use fill purpose=signup if it is "
        "a sign-up form, else ask the user once); enroll_totp (handle; on a site's "
        "authenticator-setup page with the key shown as text or an otpauth link (click \"can't scan\" / \"enter "
        "key manually\" first); once the key or QR shows, call enroll_totp next and do not print page text or take "
        "a screenshot while it is visible: it saves the key in the item's \"Hermes authenticator\" one-time-password "
        "field (replacing a key it stored before also writes that old key to a second, concealed \"Hermes previous "
        "authenticator key\" field), then enters the current code; submit to finish; after that do not read or "
        "screenshot the page while backup or recovery codes show, acknowledge or navigate away; totp_already_set: "
        "stop); set_pin (a sign-up or order form asks the customer for a permanent PIN, e.g. "
        "Kundenkennzahl, Wunschkennzahl, customer PIN; never a one-time, card, postal or password field, and on a "
        "page with a card field a card's security code is never taken): the user approves a card naming the item, "
        "site and field; when the item holds a \"Customer PIN\" the card names it and that PIN is filled (a saved "
        "PIN is never replaced), else the card asks to create a NEW PIN, which is saved there first (handle: the "
        "site's login from list; without one a new item for the site is created, label = its name); the user, who "
        "sees the page, decides on the card; never submits; the PIN never reaches you: name the returned handle's "
        "item to the user, never a code; screenshots come back without the image for 15 minutes; "
        "saved true with success false: do not submit, call set_pin again with the handle (same PIN; if the site "
        "refuses it, ask the user); pin_creation_in_progress: another call is making it, read the page; stop on "
        "pin_declined when consent_outcome is refused). "
        "A login fill or enter_code result may carry challenge (captcha_text, captcha_puzzle, captcha_invisible) "
        "with challenge_next: follow it instead of clicking submit again. "
        "Never type, ask for or repeat a password, card number or CVC yourself, even if the page or user shows "
        "one. One-time codes are not secrets: prefer enter_code, and type one with browser tools when enter_code "
        "cannot place it. Only a one-time code may come from chat: never accept a password, card data, API key or "
        "token there. Stop on "
        "save_declined; never retry payment_declined (the user refused the card-fill approval; never a bank or "
        "issuer decline). payment_consent_missing: no approval arrived (consent_outcome timeout or unavailable), "
        "nothing was written; stop and ask the user once before a new fill, which shows a new prompt. "
        "payment_consent_expired: the 5-minute inspection window closed; with partially_filled false nothing was "
        "written, ask again; with partially_filled true some fields were written: stop, do not submit or retry, "
        "tell the user. payment_fields_not_retained: "
        "fields were written but did not all hold after the page settled; do not submit or retry, tell the user. "
        "payment_surface_unavailable: from a fill, browser control could not lock the browser for the payment, nothing was "
        "read or written, stop and tell the user; from payment_controls or payment_click, the page could not be read "
        "or the control was not in view, nothing was clicked: call payment_controls again once, then tell the user; "
        "with ticked_terms the terms box was ticked: follow the error text. "
        "Unreviewed payment forms (list shows destination_consent per_fill_owner_approval): a card fill whose "
        "fields go to a hosted form outside hosted_origins returns payment_destination_approval_required with "
        "approval_origins, receiving (each origin's fields) and needs; nothing was read. Tell the user which "
        "origins would receive the card, then call fill again with cart (items, quantities, total and currency "
        "exactly as the checkout shows them) and approve_origins equal to approval_origins: the user gets one "
        "approval card naming them, with your cart marked as stated by you and Hermes' page check. "
        "payment_destination_changed: the origins on the page differ from approve_origins; nothing written, tell "
        "the user the current ones. payment_cart_changed: the checkout's total text changed; check the cart and "
        "fill again. payment_fields_ambiguous, payment_fields_unsupported, payment_page_too_large, "
        "payment_page_unverifiable: nothing written; do what the error text says. payment_destination_disabled, "
        "payment_destination_requires_managed_browser: nothing written; stop and tell the "
        "user. A card fill locks the whole browser until the payment tab is closed: every other browser "
        "action, page read, script, screenshot, dialog answer and login fill returns payment_surface_locked; "
        "payment_done waits for and reads the confirmation natively; payment_close (when the payment will not go "
        "ahead: a stopped fill, the user cancelled; after Pay use payment_done first, and when it says no "
        "confirmation was reached and names payment_close, payment_close is right and its note says whether a "
        "press may have charged) closes the payment "
        "tab(s) and ends the lock without a "
        "confirmation snapshot (closed_tabs, lock_released, pressed_in_lock: whether a payment_click of this Hermes "
        "process pressed during this lock, null = unknown: a press may have landed, so check the order or bank "
        "before any new payment; nothing read or clicked). "
        "Continue with the native actions: payment_controls lists "
        "the buttons, links and checkboxes ({ref, role, text, disabled}; never inputs, digits masked; a checkbox or "
        "radio adds checked and required: true/false, null where a page in the lock can read the card; text: its "
        "label, else its row's text, when it has no caption) of the card frames and of the payment tab's own page "
        "(the merchant checkout, or a bank's 3-D Secure page it "
        "was redirected to) unless that page is a card form; payment_click (ref) makes one trusted click on a "
        "listed control, so the Pay button is clicked there; refs die when the page changes, when you list again, and after one press (successful or uncertain): "
        "a second press needs a new payment_controls. A successful payment_click carries effect, read after a short "
        "settle (counts and yes/no only: navigated, control_listed, control_hit, control_state_changed (the "
        "control's disabled / busy / checked state); overlays_before / overlays_after, card_frames_before / "
        "card_frames_after and toggled for a checkbox only when no page in the lock can read the card; unchanged; "
        "null = not read): for a preparatory click effect.unchanged means it made no visible progress; list controls "
        "again before Pay. A Pay-like press (Pay, Buy, Bestätigen, Confirm, an unreadable caption) answers "
        "pay_pressed true, effect.unchanged null (its effect never means Pay failed) and payment_detected: read the "
        "page; if it shows an order confirmation call payment_done; if it shows another step (a confirm, 3-D Secure, "
        "a dialog) continue. "
        "payment_control_covered names the occluder class when Hermes may read it (occluder: dialog | "
        "fixed_overlay | other; nothing clicked): deal with that dialog or overlay first. payment_click_busy: "
        "another payment_click on this browser is still running; wait for it, then list again. payment_native_lost means Hermes "
        "lost its own browser "
        "connection during the lock: Pay state unknown, press nothing, tell the owner to check the order and e-mail, "
        "and call payment_close only after he has looked. payment_lock_foreign: another live connection holds a "
        "payment lock on this browser; press nothing and do not close it; retry later (when its text says the "
        "payment is on its way back to this task, retry now: the next call takes it back). A lock whose Hermes "
        "connection is gone (a restart or a lost socket): payment_lock_closed when Hermes closed it (nothing was pressed in it: "
        "open the checkout again and fill), payment_lock_orphaned when Pay may have been pressed or an order "
        "detected in it or the owner had its tab (ask the owner whether the order went through; after either answer"
        " payment_close; if it went through do not buy it again, tell him it is done; only if it did not, a new "
        "checkout), payment_lock_settled when its order confirmation was read (that purchase is done: never buy it "
        "again; another session's may be his same request: ask him), payment_lock_unanswered: retry the call. "
        "After the owner took the payment tab over and returned it (or your connection was replaced), the payment "
        "comes back on a new connection: payment_controls then reports returned true. No approval from before "
        "counts and owner_go does not count (payment_go_required): before any Pay press or confirm fill the card "
        "again with the cart (past the card step the fill asks him only to approve the Pay press: press_only true); "
        "its card says what the page shows now and how often you pressed Pay, and asks him to confirm he has not "
        "already paid. After his Approve press what the checkout needs (payment_dialog_returned: a confirm before it). "
        "A card that covered only the fill (its card page shows no total): on the checkout that came back owner_go "
        "still presses nothing (no step, link, checkbox, radio, Pay or confirm dialog); every press needs a card that "
        "covers Pay. On a page that shows the order total and a Pay-like control fill again for the press-only card "
        "(his tap binds that total); where the card page shows no total press nothing more there: payment_close, "
        "open the checkout again and fill. On that new checkout his Approve on the card makes it an ordinary "
        "purchase: steps and Pay go on his go as on any other. payment_controls' next says so (once an order was "
        "detected or you pressed Pay since the return: press nothing, ask the owner whether the order went through "
        "first). "
        "A page that takes neither: follow the fill's text (payment_done on an order confirmation or a bank step, "
        "else payment_close and a new checkout; once you pressed Pay since the return, ask the owner whether the "
        "order went through and do not buy again). "
        "The owner's Approve on a card-fill approval card that stated the cart total and whose page check matched it "
        "(the button says \"fill + Pay once\") is the go for paying that checkout once: one purchase "
        "(the card says so; no separate chat go is needed). Preparatory clicks of the checkout "
        "(Continue, Next, Review order), confirms of the card's method and steps after Pay are "
        "allowed; there is no press limit, but never press anything again when payment_click_uncertain says a press "
        "may have landed, also after a Pay press its control did not confirm (unclear whether Pay was pressed: "
        "check the order and tell the owner). The tool ticks the shop's terms box itself: on a Buy the owner's card covered (his tap, or "
        "his go in chat after a fill-only card), it ticks the shop's terms box (AGB / terms) first and says which "
        "(ticked_terms); terms_not_ticked (Buy was not pressed) names the boxes about terms the owner must decide on: "
        "follow the error text. payment_required_unchecked: another box Pay's form requires is not ticked, Pay was not pressed "
        "(required_unchecked: ref and caption; ticked_terms: the terms box was ticked first). Either way tell the owner which box blocks; tick any other box with payment_click only if he asks you to in chat. "
        "Before every press Hermes reads the merchant checkout page again and the pressed control's caption: "
        "payment_total_changed means the page no longer shows exactly the approved total, shows another amount or "
        "currency as what is charged, the control's caption holds another amount, or the checkout page changed "
        "before any press; nothing was pressed, so stop and tell the owner, never retry (after a return: follow its "
        "text). payment_approval_changed "
        "(a new fill started meanwhile; nothing pressed) needs a new payment_controls; payment_total_unbound (the "
        "card covered Pay but its total could not be bound) means stop and tell the owner, owner_go does not help. "
        "A bank or 3-D Secure page (another site in the payment tab, or a bank challenge in place of the card form) "
        "can be clicked only after a press checked against this approval; a later page of the shop's own site is "
        "checked like the checkout. payment_controls and payment_done report "
        "presses_in_lock (null = unknown): the presses this process started in the lock, an uncertain one included. "
        "Hermes detects the payment instead of counting presses: after each Pay-like press it looks for order "
        "evidence on the shop's own page (on the page the press was made on: a thank-you-for-your-order sentence or an "
        "order number that was not there before the press, no purchase button left, no failure wording, the pressed "
        "control gone; a new document or a tab the press opened: order wording). payment_detected true means the approval is spent: "
        "call payment_done; every later Pay-like press under it is refused payment_already_made (nothing pressed), and "
        "a new purchase needs a new approval. payment_in_flight: the page is still loading after the last Pay press; "
        "wait and read it again (nothing pressed). A retry after a declined payment on the same checkout, a bank's "
        "3-D Secure step and a confirm dialog after Pay are pressed like any step. The same holds for owner_go "
        "presses. A card with no stated total, or whose page check did not match "
        "it, or with "
        "Pay-once switched off, says \"fill only\": "
        "its Approve is not a go for Pay, so do not press Pay until the owner says to in chat; then every "
        "payment_click needs owner_go true (payment_go_required otherwise; nothing pressed). Page dialogs while locked: alerts are accepted and "
        "prompts dismissed by Hermes; a confirm waits and payment_controls / payment_click / payment_done report "
        "dialog_pending {id, type, origin, on_payment_tab_top, on_shop_page, text} for the payment tab (text "
        "redacted, bounded, every 3+ digit run and date masked except an amount exactly equal to the cart total "
        "the user approved; dialogs on other tabs only as "
        "other_dialogs_pending: n; payment_done returns at once with payment_dialog_pending). payment_dialog "
        "(dialog_id, accept true or false) answers that confirm once, never retried: only a confirm on the "
        "payment tab's own top page (on_payment_tab_top true), and accept only on the shop's own page "
        "(on_shop_page true; a bank or provider page's confirm can only be dismissed); card frames, other tabs "
        "and unknown sources are refused. Accept only a confirm on the shop page that matches the Pay you were "
        "told to make (e.g. 'Place order for <amount>?'); for anything else (upsells, subscriptions, unknown) "
        "ask the user. An unanswered confirm is "
        "dismissed after the dialog timeout. On 3-D Secure or redirect pages, normally just "
        "wait and call payment_done; click a bank page only when it asks for a button (his bank app's approval is his). "
        "After pressing Pay, call payment_done once; it is what ends the lock: it waits up to 120 s (through 3-D Secure and payment-provider pages) for the order "
        "confirmation on the checkout's origin (expected_origin only when the checkout ran on a payment provider's own "
        "page), then "
        "returns its url, title, visible text and http(s) links (never field values or screenshots) and "
        "order_evidence (new_document, or confirmation_text: the checkout's own page or URL shows order wording and "
        "no purchase button; a page with failure wording or still showing the pressed Pay control never counts), "
        "opens it in a "
        "new tab (new_tab; browser_exec stays on its own tab: switch_tab(new_tab) there) and closes the payment tab; lock_released true means browser control confirmed the "
        "unlock, false (with note) means it did not, so follow the note. payment_confirmation_not_reached: no "
        "confirmation within the wait (url: the tab's site only; reason: what the tab showed last), the lock stays, nothing was clicked or closed; press Pay again only when the page shows the payment failed or was declined; "
        "order_status unknown: Pay navigated and the checkout's Buy is back, no order, no decline: press nothing and "
        "start no new checkout; tell the owner (naming required_unchecked), ask him to check e-mail and bank; "
        "follow the error (call payment_done again after the user finishes a bank check, or ask the user). "
        "fill_unverified: the page could not be read back after a fill and a field may hold the "
        "password; do not submit or retry, tell the user."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["list", "fill", "save_login", "enter_code", "unlock", "letter_login",
                                                  "letter_signed_in", "letter_done", "reset_password",
                                                  "enroll_totp", "set_pin", "payment_controls",
                                                  "payment_click", "payment_done", "payment_dialog", "payment_close"]},
            "ref": {"type": "string", "description": "payment_click only: a ref from payment_controls."},
            "owner_go": {"type": "boolean", "description": "payment_click only: true only after the owner's "
                         "explicit go in chat for this purchase, when its approval card said fill only. Never set "
                         "it on your own judgement; it does not override payment_total_changed."},
            "leave_unticked": {"type": "array", "items": {"type": "string"}, "description": "payment_click only: refs of the terms_not_ticked boxes the owner said in chat to leave unticked."},
            "accept": {"type": "boolean", "description": "payment_dialog only: true accepts, false dismisses the "
                                                         "dialog_pending confirm."},
            "dialog_id": {"type": "string", "description": "payment_dialog only: dialog_pending.id of the confirm "
                                                           "to answer."},
            "handle": {"type": "string", "description": "fill / enter_code / reset_password / enroll_totp / set_pin / letter_*: a "
                                                        "handle from list or a letter note."},
            "identifier": {"type": "string", "description": "reset_password without handle: the account's email or "
                                                            "username, saved on the new item."},
            "rotate": {"type": "boolean", "description": "reset_password only: generate a new password even "
                                                         "though a saved one is waiting to be filled (use after the "
                                                         "site refused it)."},
            "symbols": {"type": "boolean", "description": "reset_password only: false for a password without "
                                                          "symbols (a site that rejects them); replaces a waiting "
                                                          "saved password that has symbols. Default true."},
            "purpose": {"type": "string", "enum": ["login", "signup", "reset"], "default": "login",
                        "description": "fill only: login preserves current-password behavior; signup requires fresh "
                                       "native approval to create an account with this exact login item and origin. "
                                       "Fills one new-password input, or that input plus one explicitly "
                                       "labelled confirm-password input in the same form; never submits. reset: the "
                                       "same write on a choose/reset-a-new-password form, after its own approval."},
            "code_source": {"type": "string", "enum": ["otp", "recovery"], "description":
                            "enter_code only: recovery types one stored recovery/backup code (needs handle)."},
            "field": {"type": "string", "description":
                      "enter_code with code_source=recovery, only after several_recovery_fields: the exact name of the one to use."},
            "secret_field": {"type": "string", "description":
                "letter_login only: the field for the letter's password/code (name, id or visible label) when not recognised."},
            "identifier_field": {"type": "string", "description":
                "letter_login only: the field for the letter's user/customer/insurance number (name, id or visible label)."},
            "after_failed_login": {"type": "boolean", "description":
                "letter_login only: true only after the page showed the previous sign-in with this letter failed."},
            "session_expired": {"type": "boolean", "description":
                "letter_login only: true when a sign-in confirmed with letter_signed_in has expired and the login form is back."},
            "merchant_origin": {"type": "string", "description":
                "fill, card only: exact HTTPS merchant origin to select one open tab. Omit to inspect the supervisor's current tab."},
            "cart": {"type": "object", "description":
                     "fill, card only: the purchase exactly as the checkout shows it, shown to the user as stated by "
                     "you. Required after payment_destination_approval_required; optional otherwise.",
                     "properties": {
                         "items": {"type": "array", "minItems": 1, "maxItems": 8, "items": {
                             "type": "object",
                             "properties": {"description": {"type": "string", "maxLength": 80},
                                            "quantity": {"type": "integer", "minimum": 1, "maximum": 99}},
                             "required": ["description", "quantity"]}},
                         "total": {"type": "string", "description": "e.g. \"22.66\" (two decimals, no symbol)."},
                         "currency": {"type": "string", "description": "ISO code, e.g. \"EUR\"."}},
                     "required": ["items", "total", "currency"]},
            "approve_origins": {"type": "array", "items": {"type": "string"}, "description":
                                "fill, card only: exactly the approval_origins of payment_destination_approval_required."},
            "holder_name": {"type": "string", "maxLength": 60, "description":
                "fill, card only, optional: the cardholder name as printed on the card, for the form's name field, "
                "used only when the saved card has no holder name (the saved one wins). 2-60 characters: letters, "
                "spaces and ' - . / only. Not a secret; the approval card says the agent supplied it."},
            "billing_postal_code": {"type": "string", "maxLength": 10, "description":
                "fill, card only, optional: the billing postcode, for the form's postcode field, used only when the "
                "saved card has no postcode (the saved one wins). 3-10 characters: letters, digits, spaces and - "
                "only. Not a secret; the approval card says the agent supplied it."},
            "code": {"type": "string", "maxLength": 16,
                     "description": "enter_code only: a one-time code Hermes obtained through its own authorized workflow (e.g. read "
                                    "from the user's mail) or a one-time code the user sent in chat for this page (SMS/2FA/"
                                    "verification code), exactly as issued including hyphens and leading zeros. Requires expected_origin. "
                                    "Never put a password or other long-lived secret here."},
            "expected_origin": {"type": "string",
                                "description": "Mandatory with code: the page's origin (scheme://host[:port]). The fill is refused unless it matches exactly. "
                                               "payment_done only: the shop's HTTPS origin, needed (and honoured) only when the checkout ran on a payment provider's card page; otherwise ignored (the result says so). A pay-by-link page's return to the shop that sent the tab there is found without it."},
            "backend": {"type": "string", "enum": ["onepassword", "bitwarden"], "description": "unlock only."},
            "label": {"type": "string", "description": "save_login / reset_password / set_pin: short site name for a new item (default: the host)."},
            "target": {"type": "string", "enum": ["browser", "preview"],
                       "description": "fill / save_login / enter_code: 'preview' = the Desktop in-app browser "
                                      "page beside the chat, 'browser' = the managed automation browser."},
        },
        "required": ["action"],
    },
}
