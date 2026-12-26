---
title: Hosted card-field providers
description: Which payment providers' hosted card fields the native card fill admits, with the evidence behind each row.
---

# Hosted card-field providers

The native card fill (`browser_vault action=fill` on a payment item) writes card values into the
merchant page and into iframes on **reviewed provider origins**. Any other hosted card form is filled only with
the owner's approval of that one fill ([below](#forms-that-are-not-reviewed)). Each reviewed product is a
`PaymentProvider` row in `agent/vault_payment_policy.py`: its exact production card-field origins,
the path prefix of its card-field documents when the origin also serves other pages, and the most
card documents one checkout may hold. Script, API, wallet, 3DS, fraud and analytics origins are never
listed. Sandbox origins are never listed either: a sandbox frame must not receive a real card.

Stripe, Datatrans and Shopify are on by default. Every other row is **off until the operator names
it** in `config.yaml`:

```yaml
vault:
  payment_providers: [worldpay-hpp, mollie-components]
```

Unknown names are ignored. Card metadata (a vault item's `payment_frame_origins`) may only narrow the
reviewed set; an item naming an unreviewed origin is refused.

## Forms that are not reviewed

With `vault.payment_destination_consent` on (managed browser only), a checkout the reviewed pass cannot fill is
inspected again, and every shown document gets one judgement, `frame_review`:

- **reviewed**: the merchant's own page (on a registry provider's origin: only a card-field page of an enabled row), or
  a card-field page of an enabled row in a reviewed place;
- **not reviewed**: any other HTTPS page, at most three levels below the top, under frames with an HTTPS origin
  (`about:blank` and `srcdoc` frames count; a sandboxed or `data:` one refuses). That is an unknown origin, a known
  provider that is off or not supported below, another path of an enabled provider's origin (two frames of one origin
  can differ), a reviewed card page inside a frame that is not its reviewed wrapper, and, as the checkout tab, the page
  of a provider that is off or another path of its origin.

One complete card form is then offered: the approval names each origin that receives a field, and each unknown
checkout page whose frame holds the form, and `approve_origins` must name exactly those. Number, expiry and CVC reach
at most the merchant plus one other origin. A checkout page around the form may also hold the holder name and the
billing postcode, and only those: the approval then names it as receiving them; otherwise it gets none. Such a wrapper cannot read the form's
frame. Covering, moving or replacing it is something the merchant page around it can do as well. Another document in the
wrapper or in the form's frame stops the fill as inspected before a value is written; with fill-auto on, Hermes then
inspects the page again and goes on only when the new reading matches the approval (same origins, wrappers included,
same fields and paths), so a wrapper that reloads on its own origin is accepted.

A frame off the merchant's origin that cannot be read or judged, or that describes too much, is left out unless it is
the form or one of the frames around it; when no complete card form is found, the refusal says what could not be read.
A frame whose renderer does not answer while the frame tree is read still ends the inspection.
A refusal never asks the owner to type the card: it names the agent's next step.

## Status vocabulary

- **discovered**: origins and layout from official docs or SDK source; nothing rendered.
- **fixture-tested**: a local page reproducing the documented structure passes the native path.
- **sandbox-native-tested**: the provider's real sandbox fields, rendered on a local HTTPS merchant
  page, admitted and filled by the real native path (`evals/psp_probe.py`), never submitted.
- **CI-verified / activated / production-observed**: CI receipt at the exact head; enabled in a live
  profile; seen working on a real merchant. No row below is production-observed.

Sandbox renders used only credentials the provider publishes for public testing (demo keys, demo
pages, official example repositories) and the provider's published test cards.

## Matrix (checked 2026-10-20)

| Row (`name`) | Product | Card-field origin: production (source) / sandbox (observed) | Topology | Status | Limitations |
|---|---|---|---|---|---|
| `stripe-elements` (default) | Stripe.js v3 Card Element, split elements, Payment Element | `js.stripe.com` (same SDK both) | Card/Payment Element: 1 document; split: 3 | sandbox-native-tested | Card and Payment Element failed before this change (see below). Payment Element document also holds Link fields, which are not filled. |
| `datatrans-secure-fields` (default) | Secure Fields 2.0 | `pay.datatrans.com` (docs) / `pay.sandbox.datatrans.com` | number and CVC frames, expiry on merchant | sandbox-native-tested (tokenize demo merchant) | Production host inferred from the script host. |
| `shopify-checkout` (default) | Shopify checkout | `checkout.pci.shopifyinc.com` | one frame per field, honeypots | fixture-tested | No public way to render it outside a store. |
| `worldpay-hpp` | Access Worldpay Hosted Payment Pages, iframe integration (same `/app/hpp` app as WPG HPP) | `payments.worldpay.com` (docs, incident) / `payments-test.worldpay.com`; path `/app/hpp/` | 1 document: number, holder, month, 2-digit year, CVC, billing | sandbox-native-tested (en, de) | No client-side validity signal; HPP validates on post. Docs warn traffic may move between domains; another host is refused, not guessed. WPG/Corporate Gateway HPP: discovered only. |
| `worldpay-access-checkout` | Access Checkout Web SDK v2.5 | `access.worldpay.com` (docs, SDK) / `try.access.worldpay.com`; path `/access-checkout/` | 3 frames | sandbox-native-tested | |
| `braintree-hosted-fields` | braintree-web 3.147 Hosted Fields | `assets.braintreegateway.com` (SDK `ASSETS_URLS`) / same; path `/web/` | 1 frame per field, up to 4 | sandbox-native-tested (official sample merchant token) | |
| `paypal-card-fields` | PayPal JS SDK `card-fields` 5.0, and the Buttons guest card form ("Debit or Credit Card") | `www.paypal.com` (SDK domain rule) / `www.sandbox.paypal.com`; paths `/smart/card-field` (SDK) and `/smart/card-fields` (guest form), ancestor path `/smart/buttons` | SDK: 4 frames, nested no-input children. Guest form: 1 same-origin document inside the `/smart/buttons` frame (number, expiry, CVV beside email and phone, which are never filled) | SDK: sandbox-native-tested (`client-id=test`). Guest form: production topology observed 2026-11-03 on a live merchant checkout, fixture-tested (live Chromium) | Same origin as PayPal wallet and login: only the card-field paths are targets, and a card document is admitted under `/smart/buttons` (or a same-origin about:blank) only; under login/identity pages it is refused. Holder field is matched by its English placeholder. |
| `checkoutcom-frames` | Frames (framesv2 2.69) single and multi | `js.checkout.com` (SDK) / same; path `/framesv2/` | single: 1 document; multi: 3 frames + merchant holder | sandbox-native-tested | Checkout.com docs state Frames is deprecated as of 2026-06-30; still served. |
| `mollie-components` | mollie.js v1 Components | `js.mollie.com` (observed in test and live mode); path `/v1/component/` | 4 frames (holder, number, expiry, CVC) | sandbox-native-tested (official example profile id) | Exactly at the 4-document bound. |
| `unzer-ui-v2` | Unzer UI Components v2 card | `static-cc.unzer.com` (docs CSP, bundle) / `static-cc.test.unzer.com`; path `/v2/card-ui/` | 1 frame, inputs in open shadow roots, masked CVC | sandbox-native-tested (demo.unzer.com key) | Split first/last name holder is not filled. Click to Pay is excluded. |
| `unzer-ui-v1` | Unzer UI Components v1 (legacy) | `payment.unzer.com` (docs CSP) / `sbx-payment.unzer.com`; path `/v1/cardframe/` | 3 frames | sandbox-native-tested | Legacy `payment.heidelpay.com` not admitted (not observed). |
| `saferpay-fields` | Worldline Saferpay Fields 1.9 | `www.saferpay.com` (docs, library URL builder) / `test.saferpay.com`; path `/Fields/` | 4 frames | sandbox-native-tested (Saferpay's own demo shop page) | Rendered inside Saferpay's demo page, so one extra ancestry level was allowed for the run. |
| — | Adyen Web v6 Card / Custom Card | `checkoutshopper-live[-us\|-au\|-apse\|-in\|-nea].adyen.com` (SDK) / `checkoutshopper-test.adyen.com` | 3–4 field frames + same-origin fingerprint frame | discovered | Blocked: needs a test clientKey with the merchant origin allowed (no public key). Custom Card with a merchant holder is 5 documents. |
| — | Checkout.com Flow | `checkout-web-components.checkout.com` (SDK source) | split frames incl. holder | discovered | Blocked: payment session needs an account secret key. |
| — | Mollie hosted checkout, Adyen HPP/pay-by-link, Worldline Direct Hosted Checkout | full-page redirect | — | out of scope | Not an embedded target. |
| — | Nexi XPay Global / NPG Build v3 | `xpay.nexigroup.com` (SDK) / `xpaysandbox.nexigroup.com` | 5 frames incl. holder email | sandbox-native-tested: refused | Over the document bound and a write race; email no longer reads as holder. Needs its own scoped change. |
| `payone-hosted-iframes` | PAYONE Client API hosted iFrames | `secure.pay1.de`; path `/client-api/js/v1/payone_iframe.html` | 5 documents: number, CVC, expiry month and year (`<select>`, `0` placeholder, unpadded months, 4-digit years) each in its own frame, holder input on the merchant page | production topology observed 2026-11-03 on a live merchant checkout; fixture-tested (live Chromium, real option shape) | The merchant page's card-type select (`V`/`M`) is never filled: the agent selects the brand before the fill. |
| — | Worldline Direct Hosted Tokenization Page | `payment.direct.worldline-solutions.com` (docs) / `payment.preprod…` | 1 document, expiry `<select>` | fixture-tested | Not reviewed: filled with the owner's approval. Missing for a row: no reviewed provider row from a real topology; a live session needs a merchant API key. |
| — | Computop Paygate PaySSL | `www.computop-paygate.com` | 1 document, expiry `<select>` | fixture-tested | Not reviewed: filled with the owner's approval once its fields are recognised. Missing for a row: unlabelled CVC/holder, no reviewed provider row from a real topology; merchant keys needed. |
| — | Nexi Checkout (Nets Easy) embedded, Nexi XPay Italy legacy Build, PAYONE Commerce Platform HTP, Worldline Direct Hosted Fields, Ingenico Connect, Worldline Sips | see docs | — | discovered | Blocked: merchant credentials; no public render. |

Wallets (Apple Pay, Google Pay, PayPal buttons), BNPL, bank transfers, Click to Pay, stored-card
provisioning and recurring enrolment are excluded: their frames are on unlisted origins or excluded
paths, and frames without card inputs are never targets. 3DS and device challenges stay with the human.

## Reviewed checkout wrappers

Some hosted checkouts render a reviewed provider's card frames inside their own frame. A card frame is
otherwise admitted only under the merchant page or its own provider's origin (anywhere else the reviewed pass skips
it, and refuses to choose when it holds a second complete card form), so a provider row may name **wrapper origins** (`PaymentProvider.wrappers`): exact production
origins whose frames may contain that provider's card documents. A wrapper frame is never a fill target, never
inspected for card fields on the reviewed pass, and is on exactly when its provider is. The card values still go only into the provider's own frames, with every check of the direct case
(owner chain, visibility, freshness, document bound). A wrapper under an unreviewed origin, an unreviewed wrapper,
and another provider's frames under a reviewed wrapper all need the owner's approval, which names the wrapper.

The wrapper frame that holds the card frames is the checkout's own page part: the fill's page check reads the
total there beside the merchant page (`the merchant page and the checkout frame`), and under the payment lock
`payment_controls` lists its controls, so the Pay button inside it can be pressed on the owner's approval. Before
every press the approved total is read again in the merchant page and that frame together: the union must be the
approved total, each passes the Pay check, and each is still the same document after the read. The frame is
recorded with the claim (its id), so it is still found, and still read, after the checkout script removes its card
frames; a reload of it is read again (the total is checked in its current document, and the press pins that
document). A frame on a wrapper origin that was not on the page at the claim (the script recreated the iframe) makes
every checked press refuse until the next fill records it.
An unknown wrapper the owner approved is read, recorded and pressed the same way. After a return to Sera the press-only card works the same way: a Pay control in that frame counts, and
the total is read in the merchant page and the frame together. A fill that finds no complete card form while a
wrapper frame of an enabled provider is on the page says so in its coverage hint (fixed text, the registry origin
only): the card form inside the checkout frame is not open yet, press its add-card button first.

| Wrapper origin | Wraps | Evidence | Status |
|---|---|---|---|
| `js.live.kustom.co` | `stripe-elements` | Kustom Checkout (formerly Klarna Checkout). Captured 2026-12-14 on a live merchant checkout: merchant page, then the checkout frame (title "Klarna Checkout", id `klarna-checkout-iframe`, with a sibling `klarna-fullscreen-iframe` on the same origin for its modal), then three `js.stripe.com` frames; the card form opens after the checkout frame's "add card details" button. The checkout frame holds the payment-method choice, the order total, the terms line and the Pay button. Kustom's docs name only `*.kustom.co` for `frame-src` (no exact host); the production origin is the observed one. | production topology observed; fixture-tested |

Not listed: the playground (sandbox) origin, which must never receive a real card, and the legacy Klarna
Checkout origins, not observed with reviewed card frames inside. No other production origin was seen in the card
section: the card fields themselves are on `js.stripe.com`, already reviewed.

## Engine changes that the sandbox runs required

- Inputs inside open shadow roots are inspected (Unzer v2).
- A transparent, click-through input (`opacity: 0` or `pointer-events: none`) is not visible
  (Mollie's focus trap duplicated every field).
- Fields are written one at a time with their own events, the card number last. Before, every value
  was written and the events fired afterwards: Stripe's Card and Payment Element re-render on each event
  and reset the fields written before it, and Braintree, Mollie and Worldpay Access Checkout re-shape
  the CVC once the number reveals the brand, which the next document's freshness check refused.
- Labels in German, French, Dutch, Spanish and Italian are recognised, and accented labels match at
  all (accents used to split words: `Prüfnummer` read as `pru fnummer`). `ccv`, a masked CVC input and
  holder-email exclusion were added.
- A two-character year field gets a two-digit year.
- Expiry month and year `<select>` controls are inspected with the same honeypot and visibility rules
  as inputs (PAYONE, Worldline HTP, Computop). A select is only ever `cc-exp-month` or `cc-exp-year`.
  The fill picks the ONE enabled option whose value or visible text is the month (`07` or `7`) or the
  year (`2035` or `35`); no match or several matches (a zero-based month list) refuses the fill with
  `payment_expiry_option_unmatched` before any document is written. The options are part of the
  document signature, so a list that changes after consent fails the freshness check.
- A holder-name field is filled when the card has a holder name and left to the user otherwise,
  instead of refusing the whole fill.

## Re-running the evidence

`evals/psp_probe.py --page <fixture>/index.html --origins <sandbox field origin> --fill --card <test PAN>`
renders the fixture on `https://localhost:<port>/` in an isolated Chromium, dumps frame and input
structure (never values), runs the native inspection and fill, and reports the provider's own
validity markers and whether anything submitted. Live receipts for each structure above are in
`tests/tools/test_browser_vault_payment_live.py::test_provider_shapes_fill_once_without_submit`
(`HERMES_E2E_BROWSER=1`).
