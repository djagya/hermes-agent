---
title: Passwords & Logins
description: The agent signs into sites, pays and fills addresses for you without ever seeing a password.
---

# Passwords & Logins

Say **"log into GitHub"** and the agent signs in for you. The first time it
reaches a sign-in page it has no login for, it asks you, right there, in a
masked prompt. After that it just works. Passwords are encrypted on this
machine and injected straight into the page; the model never sees them.

There is nothing to set up.

## What it looks like

**CLI / TUI**

```
🔐 Save login for github.com
   The agent reached a sign-in page with no saved login for this site.
   Type the email / username you sign in with (shown), then Enter.
   ...
   Now the password (hidden). It is encrypted on this machine, bound to
   https://github.com, and filled into the page without the model ever seeing it.
```

**Desktop** — a "Save your github.com login?" card with an identifier field and
a masked password field. *Save & sign in* stores it and continues; *Don't save*
tells the agent to stop asking for this turn.

From then on the agent lists your saved logins and fills the identifier and the
password through Hermes: the identifier is typed as trusted browser input so
framework-controlled forms keep it, and the password is written straight into
its field, never as keystrokes another frame on the page could catch. A fill counts only once the page has held every value for a
moment; a page that reverts it, moves focus while it is being typed, or leaves
the login's site before the fill is checked gets a refusal instead. The tool result it sees is
`{filled_fields: 2, identifier_filled: true, origin: "https://github.com"}`
(when the form has no single box for the identifier, the fill skips it and
tells the agent to type it before submitting); the password is also
registered with the redactor so a later page read cannot echo it back.

### Desktop preview or managed browser

The Desktop preview and the managed automation browser are separate pages.
For a login open in the preview, the agent calls `browser_vault` (`fill`,
`save_login`, `enter_code`) with `target: "preview"`; in a Desktop session
with the in-app browser available an omitted target means the preview. This
uses the preview already open beside the chat and does not require a separate
browser runtime. `target: "browser"` uses the managed browser.

Keep the chat and its preview page selected while filling. Hermes binds each
operation to that window and page, and refuses if the target changes or navigates.
Vault requests are live-only and are not replayed after a reconnect. A failed
preview fill never switches to a different browser. Filling does not submit
the login form.

## Two-factor codes

Sites that ask for a code after the password are handled the same way:

- **Authenticator key saved with the login** (the "setup key" or `otpauth://`
  link a site shows when you enable 2FA; 1Password and Bitwarden items that
  hold a TOTP seed count too): Hermes generates the current code and enters
  it. Nobody is asked. Add the key in **Settings → Passwords & Logins → Add**
  or `hermes vault add`; the item shows a *2FA auto* badge. Like the
  password, the code is only generated for a page on the login's saved site.
- **Code sent to your phone or email**: a small prompt appears in your
  surface ("Verification code for github.com"), you type the code, Hermes
  enters it into the page. You may also send the code in the chat, or the agent
  may read it from your mail: it then names the exact site the code is for, the
  fill is refused on any other site, and the code is masked in the stored
  conversation. Never send a password, card data or an API key that way.
- **Passkeys, hardware keys, app approvals** ("tap Approve in Duo"): nothing
  to type. The agent tells you to complete it on your device and waits for
  the page to move on.

## Letters with a temporary login

Insurers, tax offices and banks often post a one-off login: a customer or
insurance number plus a one-time password for one questionnaire. Turn on
letter intake for a messaging gateway:

```yaml
vault:
  letter_intake:
    enabled: true   # one extra vision call per photo you send
    ttl_hours: 24   # how long a sealed letter stays usable (memory only)
```

Then send a photo or screenshot of the letter and say what to do with it.

- Before the agent sees the photo, the auxiliary vision model reads the
  credentials twice. The password is kept in memory under a `letter-…` handle;
  the photo is deleted from the media cache; the agent gets the handle, the
  sender, the portal printed in the letter, the number and a summary of the
  letter, never the password.
- The agent opens the portal and calls `browser_vault action=letter_login`,
  which types the number and the password into the login form. It recognises
  fields like `Einmal-Kennwort` even when they are plain text inputs; when it
  cannot tell which field is which, the agent names the field
  (`secret_field` / `identifier_field`) instead of guessing.
- The page must be on a site printed in the letter (or a subdomain of it).
  Anything else needs your confirmation.
- If the two reads disagree or a character is unclear, nothing is kept for
  filling and the agent asks for a sharper photo.
- The handle allows one fill, plus one retry after the page itself showed the
  login failed, so a timed-out submit is never replayed and a one-time
  password is not used up by repeated tries.
- Once signed in, the agent calls `action=letter_signed_in`. Hermes checks the
  page itself (on the letter's site, no login form left) and keeps that as
  proof the letter works. If the portal's session later expires and the login
  form comes back, `letter_login` with `session_expired=true` signs in again:
  only in the same browser task, on the same login page, within 12 hours of
  the confirmed sign-in, at most 3 times, and only after you confirm that the
  letter's password can be reused (some portals say it stays valid until you
  send the form; others do not). Each renewed sign-in needs its own
  confirmation from the page before the next one.
- After the form the letter is for is sent, the agent calls
  `action=letter_done`, which retires the password.
- Signing in is not permission to submit the questionnaire, sign or accept
  terms: those still need your go-ahead.

Nothing is saved: no vault item, no password record for the site. After a
gateway restart or `ttl_hours`, send the photo again. While intake is on, a
photo the vision model cannot check is withheld and deleted, and the agent asks
you to resend it. PDFs are not screened: send the letter as a photo.

## Already using 1Password or Bitwarden?

Nothing to enable. If the `op` or `bw` command-line tool is installed and signed
in, Hermes picks it up automatically and its website logins become fillable
alongside the local ones. The first time the agent needs one of those logins it
asks you to unlock the manager in a masked prompt. An unlock from a chat ends
when that chat session ends. Hermes hands the master password to the manager’s
CLI through its non-interactive channel (`op signin` on stdin, `bw unlock
--passwordenv` in the child's environment) and keeps only the session token in
memory. The agent never sees the master password, the token, or any login.
A manager item that lists several websites (say `amazon.co.uk`,
`www.amazon.co.uk` and `eu.account.amazon.com`) fills on each of those exact
origins; nothing is inferred beyond the URLs saved on the item.

Prefer not to use a detected manager? `hermes vault sources --disable bitwarden`,
or the switch in **Settings → Passwords & Logins**.

## Logins saved in your real browser

If you turn on [real-profile browsing](browser.md#real-profile-browsing-use-your-own-logins)
(`browser.use_real_profile: true`), the passwords your everyday Chrome / Brave /
Edge has saved become a login source too, shown in the Browser bar's key-button
picker as **Browser profile — `your browser`** beside the Hermes vault and any
1Password / Bitwarden entries. Pick one and Hermes fills it into the in-app
browser just like a vault login.

It is **read-only** and needs no master password: Hermes reads only the site and
username from your profile's saved logins, and the password is filled by your own
browser (which decrypts its own store) and read back over the debugging protocol
at the moment of the fill — the agent never sees it, and it is scrubbed from every
tool result and log. Nothing is decrypted or copied out by Hermes, and there is no
separate switch: the source appears exactly while real-profile browsing is on, and
disappears (along with the profile snapshot) when you turn it off. This is the
saved-passwords companion to the real-profile **cookies** that the in-app browser
already carries.

## Paying and filling addresses

Local cards and addresses are saved once (**Settings → Passwords & Logins →
Add**, or `hermes vault add`) and remain bound to their saved checkout origin.
1Password Credit Card items are also listed as vault-qualified payment handles.
They can be used on a chosen HTTPS merchant after a fresh human confirmation;
there is no need to add merchant URLs or a global tag to the card.

**Every card fill asks you first.** The prompt names the merchant and the
document receiving the card, and expires after five minutes. Declining or a
changed document/field set refuses the fill. To select one exact open tab,
the agent uses `browser_vault(action="fill", handle=..., merchant_origin="https://shop.example")`.
The native path resolves values internally. Card fields may sit in one
document (the merchant itself or a hosted provider iframe, including an
out-of-process iframe) or be split across documents on the merchant and ONE
reviewed hosted provider, with every card field exactly once. Stripe
(`https://js.stripe.com`), Datatrans Secure Fields (`https://pay.datatrans.com`)
and Shopify checkout (`https://checkout.pci.shopifyinc.com`) are on by default.
Worldpay, Braintree, PayPal Card Fields, Checkout.com Frames, Mollie, Unzer,
Saferpay and PAYONE are reviewed but off until listed in `vault.payment_providers`; the
[provider matrix](../../developer-guide/payment-providers.md) has each one's
origins, evidence and limits. A holder-name field the card has no name for is
left for you.
Fields across two providers, duplicate or ambiguous controls, hosted origins
that are not reviewed (unless `vault.payment_destination_consent` is on and the
approval names them) and a missing number, CVC or expiry are refused; provider frames the
page keeps hidden are never fill targets.
A split checkout is written one document at a time; there is no transaction
across documents.

HTTPS, ancestry and field identity checks are **not a seller reputation check**.
Verify the seller and payment terms independently before approving. The selected
document and its scripts receive the card as they would with manual entry. The
fill is pinned to that document and its actual element references; it is not an
atomic transaction across the entire checkout or a guarantee against a malicious
merchant. A transport failure after ingress is uncertain: inspect and obtain
fresh consent rather than treating failure as proof of zero writes.

Filled controls are visually masked. Standard browser screenshot/PDF/recording
and desktop capture entry points are disabled for the current profile after card ingress; use redacted text
inspection. Arbitrary code/terminal execution is not a containment boundary
(see `SECURITY.md`). Headless sessions cannot confirm and are refused. The native
fill never clicks submit: pressing the pay button is a separate step, covered by the
same approval only for the amount and merchant it named.

Address fills need no confirmation. Card and address values are never sent as
keystrokes; only a login's identifier is ever typed as browser input.

## Managing what's saved

- **Desktop or Webapp → Settings → Passwords & Logins**: view saved items, add or
  remove them, and unlock or lock a password manager. Hermes keeps a Settings
  unlock in memory until you select **Lock** or the background gateway stops.
  Closing the window or tab doesn’t lock the manager. Scheduled jobs and chats
  in that profile can keep using it while the manager’s own session is valid.
  Settings checks the lock state every 30 seconds and when the window regains
  focus. Locking a manager hides only its logins, not local, browser or plugin logins.
- **CLI**: `hermes vault list`, `hermes vault add`, `hermes vault rm <handle>`,
  `hermes vault sources`, `hermes vault key`.

Items live encrypted under `~/.hermes/vault/`, scoped to the agent. Labels,
site origins and login identifiers are visible metadata; passwords and card
values never leave the vault except into the page.

## Where the vault key is kept

By default the encryption key sits in `~/.hermes/vault/vault.key` (`0600`),
next to the encrypted `vault.json.enc`. You can keep it in your operating
system's keychain instead (macOS Keychain, Windows Credential Manager, the
Secret Service / KWallet on Linux):

```bash
hermes vault key                          # where the key is now, and whether a keychain is reachable
hermes vault key migrate --to keychain    # move it (installs the small `keychain` feature if needed)
hermes vault key migrate --to file        # move it back
```

The move writes the key to the keychain, checks that the keychain copy decrypts
your vault, and only then deletes `vault.key`, so an interrupted move leaves a
working vault and running the command again finishes it. It also sets
`vault.key_storage`, which decides where a **new** vault's key goes:

```yaml
vault:
  key_storage: file        # default; or: keychain
```

With `keychain` and no reachable keychain (a headless Linux server, an SSH
session without a desktop keyring), a new vault's key goes to `vault.key` as
before, with a warning in the log. Each agent gets its own keychain entry,
named in `~/.hermes/vault/vault.keyref` (which holds no secret). An agent
made with `hermes profile create --clone-all` gets an entry of its own while it
is being created, so the original moving its key back to a file later cannot
leave the copy without a key; if the keychain cannot be reached at that moment,
the clone is refused with a message instead of sharing the original's entry. A
renamed agent switches to an entry of its own the first time it opens its
vault, and never deletes the entry it came from.

What changes in keychain mode:

- **Backups and copies hold the vault without its key.** `hermes backup`, a
  synced or copied `~/.hermes`, or a disk image no longer carries everything
  needed to open the vault. Before moving an agent to another machine, run
  `hermes vault key migrate --to file`.
- **The keychain may ask.** macOS can ask whether Hermes may use the entry
  (for example after an update replaces Hermes' Python), and a locked Linux
  keyring asks to be unlocked. Cron jobs that run while you are logged out
  cannot read the key, so their local logins fail with a clear error.
- **A lost entry means lost items.** If the keychain entry is deleted, the
  vault cannot be opened and Hermes says so instead of creating a new key over
  it. Restore the entry from a keychain backup, or delete `vault.json.enc` to
  start over.

That is why keychain storage is opt-in rather than the default.

## Headless sessions

Cron jobs, webhooks, the API server and `hermes chat -q` have nobody to answer a
prompt. Saved local logins keep working there; a locked password manager reports
`unavailable_in_this_session` and a missing login reports `prompt_unavailable`.
For jobs in the same gateway, unlock Bitwarden in Settings first. An unlock
is not shared with a separate process.

1Password expires interactive `op signin` sessions after 30 minutes of inactivity.
When `op` reports an expired session on the next read, Hermes clears the token
and Settings shows **Locked** on its next status refresh. For unattended
1Password access, use a service account token (`OP_SERVICE_ACCOUNT_TOKEN`).

```yaml
vault:
  onepassword:
    enabled: false          # opt OUT of a detected manager (default: on when installed)
    account: ""             # `op --account` shorthand; empty = default
    service_account_token_env: OP_SERVICE_ACCOUNT_TOKEN
  bitwarden:
    enabled: false
```

## What this does and does not guarantee

**Does:** the password never enters the model's context through Hermes: not in
tool results, logs, the session database, or the CLI arguments of any process.
Fills happen over the supervised browser session's direct CDP socket and are
refused unless the page origin exactly matches the saved origin, checked again
inside the page immediately before the write. With the Camofox browser plugin,
which has no CDP endpoint, the same checks run and the fill goes to the Camofox
tab through its REST evaluate endpoint, only when `CAMOFOX_URL` is loopback or
HTTPS. In the Hermes Desktop in-app Browser the fill goes to that exact tab
through the Desktop's authenticated preview request channel, with the same
origin checks; saved authenticator codes are bound to the login's origins too.
A browser with no CDP endpoint Hermes can attach to (a direct Browser Use Cloud
session started without one) and the Lightpanda engine cannot be filled: the
vault refuses with `supervisor_required` or `engine_unsupported` instead of
asking you to open a page that is already open. Use the local browser,
`/browser connect`, or `browser.engine: auto` for saved logins.

**Does not:** protect against the page itself. Once a password is typed into a
site, that site (and any script it runs) has it, exactly as when you type it
yourself. On a cloud browser backend the vendor's browser sees the page like any
other. The origin binding is the guard against filling on the wrong site, not
against a compromised right one.

### Who can get at the vault

| Who | `vault.key` file (default) | Keychain storage |
|---|---|---|
| Other users on this computer (not administrators) | Blocked: both files are `0600` | Blocked |
| Someone with a backup, sync copy or image of `~/.hermes` | Can decrypt: key and vault travel together | Gets ciphertext only |
| Someone with the powered-off disk and no full-disk encryption | Can decrypt | Needs whatever protects that keychain (on macOS and Windows, your login password; a Linux keyring left unencrypted protects nothing) |
| A program running as you, or a plugin running inside Hermes | Can decrypt | Can still ask the keychain, or call the vault code directly |
| An administrator / root, or malware with your privileges | Can decrypt | Can decrypt |

Password-manager session tokens (1Password, Bitwarden) stay in Hermes' memory
only, are dropped on Lock or process exit, and are handed only to the
single `op`/`bw` command that needs them, never to Hermes' own environment, the
terminal tool or any other child process. They are kept out of reach of a plain
import, which stops casual access by other code in the process, but not a
plugin determined to read Hermes' memory.

Plugins are the boundary that matters: a third-party plugin that runs inside
the Hermes process can do anything Hermes can, including filling a saved login.
If you save logins and install plugins you have not reviewed, run them out of
process with [`plugins.isolation: host`](plugins.md#running-plugins-out-of-process-pluginsisolation).
A plugin host still runs as your user and can read files you can read, unless
you start it in a sandbox with `plugins.host.launcher`. That sandbox confines the
plugin's own process, not what the plugin asks Hermes to do for it, such as
running a tool. Review a plugin before you install it either way.

