# Vault Dedupe: spec

One self-contained HTML file that finds duplicate logins in a plain Bitwarden `.json` export, lets the
user review them, and produces (a) a deletion script plus checklist, or (b) a cleaned `.json`.
Runs from `file://` or GitHub Pages, makes no network requests, stores nothing, never changes the input file.
Unofficial; no Bitwarden branding.

## Files
- `src/core.js`: pure logic, ES module, no DOM, no dependencies. All functions below are named exports.
- `src/app.js`, `src/style.css`, `src/page.html`: interface.
- `build.mjs`: writes `vault-dedupe.html` with everything inlined and a CSP that allows only those hashes.
- `.github/workflows/pages.yml`: tests every push, then publishes only `vault-dedupe.html`, as `index.html`.
- `test/core.test.mjs`: `node --test` tests of `src/core.js`.
- `test/script.test.mjs`: runs the generated script against a fake `bw`. The real one is never on its PATH.

## Core API

### `parseExport(text) -> vault`
`{ data, logins, folders }`. `data` is the parsed export, never mutated later. `logins` has one entry per
item with `type === 1` and no `deletedDate`. Everything else is ignored by matching but kept in the output.
Throws `VaultError` (exported class, readable `message`) for: not JSON, `encrypted: true`, no `items` array.
Error messages never contain input text.

Login: `{ uid, id, name, username, password, uris, hosts, totp, passkeys, notes, fields, history, folderId,
folder, organizationId, favorite, reprompt, archived, changed, created }`.
`uid` is the item's index in `data.items` (number). `folder` is the folder name or "". Missing values become
"" / [] / false. `username` is trimmed. `changed` is `revisionDate`, else `creationDate`, else "".

### `hostOf(uri) -> string`
Lower-case host without `www.`; non-default ports kept (`nas.local:8080`); scheme optional.
`android://HASH@com.app/` and `androidapp://com.app` both give `app:com.app`. Never returns a login embedded in
the address, not even for malformed addresses. Empty input gives "".

### `analyse(vault) -> groups`
Groups are disjoint: a login is in at most one group. Group: `{ id, kind, members }`; `members` is an array of
at least 2 logins, best keeper first; `id` is unique and stable for the same input.
Two logins are linked (links chain) when either:
1. they share a host and their usernames match ignoring case. Logins with no address use their
   trimmed name ignoring case instead of a host, and only match other logins with no address; or
2. they have the same non-empty password, the same main domain (`accounts.google.com` / `google.com`;
   `a.co.uk` and `b.co.uk` are different; IP addresses only match themselves), and the usernames match
   ignoring case or exactly one is empty.
Same password on unrelated sites is never a link. Passwords are compared exactly (case and spaces matter).

`kind`:
- `exact`: `suggest(group)` keeps exactly one login, and nothing would be lost (see `losses`).
- `passwords`: members have more than one distinct password.
- `possible`: everything else.

Best keeper order: not archived, has passkey, has authenticator, has custom fields, has notes, has password
history, more hosts, in a folder, a name that isn't just its web address, most recently changed.

### `losses(removed, kept) -> [{ key, label, canCarry }]`
What is lost if `removed` goes and only `kept` stays. Empty when nothing is lost. Keys:
- `password`: different and non-empty; `canCarry` only if kept has none.
- `username`: non-empty and different ignoring case; `canCarry` only if kept has none.
- `totp`: same rule. `passkeys`: any not in kept; `canCarry` only if kept has none.
- `notes` (different non-empty text), `fields` (any not deep-equal to one in kept), `history` (any entry not in
  kept), `addresses` (a host kept lacks, or an address with a non-null `match` setting that kept lacks):
  always `canCarry`.
- `favorite`, `reprompt`: set on removed, not on kept; always `canCarry`.
- `owner`: different `organizationId` or collections; never `canCarry`.
A different folder is not a loss, except `folder` when kept has none (`canCarry`).
Labels are for people and never contain secret values.

### `targetFor(removed, keptList) -> login`
The kept login a removed one is compared with and merged into: prefer same non-empty password, then same username, then a
shared host, then an equally empty password, then best keeper order.

### `suggest(group) -> { remove: number[], carry: { [uid]: string[] } }`
Removes a login only if another kept one has the same username (ignoring case) and password, shares a host (or both have
no address and the same name), at least one of username/password is non-empty, and `losses` is empty or every loss
can be carried. Copies are judged in keeper order against the kept login including what earlier copies already carry
into it, so two different authenticator secrets are never both suggested for one empty slot. Carried keys are listed in `carry`. Never suggests removing a login with a password that no kept login has.

### `outcomes(members, removeUids, isSkipped?) -> [{ removed, target, lost, carry }]`
What the interface shows for a manual choice. Same cumulative rule as `suggest`; `isSkipped(uid, key)` marks values the
user chose not to copy.

### `applyDecisions(vault, decisions) -> { data, removed, edited }`
`decisions`: array of `{ remove, carry }` from confirmed groups; missing `carry` means carry nothing. `data` is a new
export: every item in the original order, minus removed ones, with carried values merged into the target. The input vault is not mutated.
Unknown properties and untouched items (cards, notes, trash, folders) survive unchanged.
`removed` / `edited`: arrays of logins (as parsed). Merging: notes are appended after a blank line; fields, history,
and addresses are appended without repeats; `totp`, `passkeys`, `username`, `password`, `folder` fill an empty slot only;
`favorite` / `reprompt` are switched on. Two removed copies competing for one empty slot: the better keeper wins.
Throws `VaultError` if a removed uid is not a login, or if a decision removes a login while no other member
stays. For that check a decision carries `members: number[]` (all uids of the group).

### `buildPlan(vault, decisions) -> { automatic, copies, manual, scripted }`
For applying the decisions to the live vault instead of importing.
- `automatic`: `[{ id, changed }]`, removals where nothing is carried, `id` is a UUID, and there is no `organizationId`.
- `copies`: `[{ id, changed, from: [{ id, changed, uris: number[], total }] }]`, one entry per kept login (`id`, `changed`)
  that only needs website addresses added before the logins in `from` can go. `uris` are positions in the removed item's raw
  `login.uris`, `total` is the length of that raw list. A removal goes here when the only carried key is `addresses`, both
  logins have a UUID and a valid date, neither has an `organizationId`, and the kept one has no passkey (an edit
  by the command-line app rewrites passkeys) and isn't archived (editing it can ask a question); those stay manual. Two
  removals with the same new address list it once; the second then has an empty `uris` but still waits for the copy.
- `manual`: `[{ removed, target, carry, reason }]`, all other removals (`removed`, `target` are logins).
- `scripted`: same shape as `manual`, one per removal in `automatic` and `copies`, for people who use only the checklist.
Every removal is in exactly one of `automatic`, `copies[].from`, `manual`. `changed` values are full ISO dates.

### `makeScript(automatic, copies = []) -> string`
PowerShell for the Bitwarden CLI. Lists only UUIDs, dates and small numbers: no names, usernames, addresses or secrets. Throws
`VaultError` for anything else. Dry run unless called with `-Apply`. Moves items to the trash, never `--permanent`.
Skips an item that no longer exists, was changed after the export, or has file attachments (an export doesn't show those).

With copies it needs PowerShell 7 (`#Requires -Version 7.0`; Windows PowerShell can't edit the JSON without altering
date-like text). For each kept login:
1. Skip it and everything in its `from` when the kept login is missing or was changed after the export, or any `from`
   login is missing, changed, has attachments, or has a different number of addresses than `total`. Nothing is edited or deleted.
2. Dry run: say what would be copied (addresses from the live vault) and what would be deleted. No `edit` or `delete` call.
3. With `-Apply`: read the kept login with `bw get item`, append the missing addresses with their `match` setting, leave
   everything else as it is, and send base64 JSON to `bw edit item <id>` on standard input, never as an argument.
4. Read it again and compare name, username, password, authenticator, notes, custom fields, folder and all addresses with
   what was expected. Only then delete the `from` logins. Any failure or difference stops the whole script before that delete.
Non-ASCII text, date-like text, quotes and `$()` in any value must come through unchanged.

### `makeChecklist(plan) -> string`
Plain text with names, sites and usernames, saying what to copy by hand before deleting. Never contains passwords,
authenticator secrets, note text or custom field values.

## Interface
Drop or choose a file, or load a made-up sample. Review list by kind; side-by-side comparison with differing rows
marked; keep/remove per entry; what gets carried over or lost is always spelled out; passwords hidden until
revealed, and then shown for every entry until hidden again; decided `passwords` and `possible` groups stay in their list with a tick,
and the tab counts what is left; one-click approval for `exact` groups; undo; undecided groups are left untouched. Vault text is only
ever inserted as text, never as HTML.

## Later, not in this version
Password-protected exports.
