// Pure logic: no DOM, no network, no storage. See SPEC.md.

export class VaultError extends Error {}

const SECOND_LEVEL = new Set(["ac", "co", "com", "edu", "gov", "net", "org"]);
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const LABELS = {
  password: "password",
  username: "username",
  totp: "authenticator code",
  passkeys: "passkey",
  notes: "notes",
  fields: "custom fields",
  history: "password history",
  addresses: "website address",
  folder: "folder",
  favorite: "favourite mark",
  reprompt: "master password re-prompt",
  owner: "organization or collection",
};

const fold = (text) => text.toLowerCase();

/** Compares JSON values without caring about property order. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join()}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join()}}`;
  }
  return JSON.stringify(value) ?? "null";
}

// ---------- reading ----------

export function hostOf(uri) {
  const text = String(uri ?? "").trim();
  if (!text) return "";
  const [, scheme, rest] = /^(?:([a-z][a-z0-9+.-]*):\/\/)?(.*)$/is.exec(text);
  // Authority only, without any embedded login. Done by hand so malformed addresses are safe too.
  let host = rest.split(/[/?#\\]/)[0];
  host = host.slice(host.lastIndexOf("@") + 1).toLowerCase();
  const type = (scheme ?? "https").toLowerCase();
  if (type === "android" || type === "androidapp") return host ? `app:${host}` : "";
  if (/^[^[]*:(?!\d*$)/.test(host)) return ""; // not a port, so possibly part of a login: "user:pa/ss@site"
  host = host.replace(/:(80|443)?$/, "").replace(/\.(?=:|$)/, "").replace(/^www\.(?=.)/, "");
  return host;
}

function mainDomain(host) {
  if (/^(app|name):/.test(host) || /^[\d.]+(:\d+)?$/.test(host) || host.startsWith("[")) return host;
  const labels = host.replace(/:\d+$/, "").split(".");
  const country = labels.length > 2 && labels.at(-1).length === 2 && SECOND_LEVEL.has(labels.at(-2));
  return labels.slice(country ? -3 : -2).join(".");
}

export function parseExport(text) {
  let data;
  try {
    data = JSON.parse(String(text).replace(/^\uFEFF/, ""));
  } catch {
    throw new VaultError("This isn't a JSON file. In Bitwarden, choose the .json format when you export.");
  }
  if (data?.encrypted) {
    throw new VaultError("This export is encrypted. Export again and choose plain .json, not .json (Encrypted).");
  }
  if (!Array.isArray(data?.items)) {
    throw new VaultError("This doesn't look like a Bitwarden export: it has no list of items.");
  }
  const folders = new Map((Array.isArray(data.folders) ? data.folders : []).map((f) => [f?.id, String(f?.name ?? "")]));
  const logins = [];
  data.items.forEach((item, uid) => {
    if (item?.type === 1 && !item.deletedDate) logins.push(readLogin(item, uid, folders));
  });
  return { data, logins, folders };
}

function readLogin(item, uid, folders) {
  const login = item.login ?? {};
  const uris = (login.uris ?? []).filter((u) => u?.uri);
  return {
    uid,
    id: item.id ?? "",
    name: String(item.name ?? ""),
    username: String(login.username ?? "").trim(),
    password: String(login.password ?? ""),
    uris,
    hosts: [...new Set(uris.map((u) => hostOf(u.uri)).filter(Boolean))],
    totp: login.totp ?? "",
    passkeys: login.fido2Credentials ?? [],
    notes: String(item.notes ?? "").trim(),
    fields: item.fields ?? [],
    history: item.passwordHistory ?? [],
    folderId: item.folderId ?? "",
    folder: folders.get(item.folderId) ?? "",
    organizationId: item.organizationId ?? "",
    collections: [...(item.collectionIds ?? [])].sort(),
    favorite: Boolean(item.favorite),
    reprompt: Boolean(item.reprompt),
    archived: Boolean(item.archivedDate),
    changed: item.revisionDate ?? item.creationDate ?? "",
    created: item.creationDate ?? "",
  };
}

// ---------- matching ----------

/** Hosts, or the name for logins without any address. */
const placesOf = (x) => (x.hosts.length ? x.hosts : [`name:${fold(x.name.trim())}`]);
const sameUser = (a, b) => fold(a.username) === fold(b.username);
const sharesPlace = (a, b) => placesOf(a).some((p) => placesOf(b).includes(p));

const RANKING = [
  (x) => !x.archived,
  (x) => x.passkeys.length > 0,
  (x) => x.totp !== "",
  (x) => x.fields.length > 0,
  (x) => x.notes !== "",
  (x) => x.history.length > 0,
  (x) => x.hosts.length,
  (x) => x.folderId !== "",
  (x) => x.name.trim() !== "" && !x.hosts.includes(hostOf(x.name)), // "Home router" rather than "192.168.1.1"
  (x) => Date.parse(x.changed) || 0,
];

function byRank(a, b) {
  for (const score of RANKING) {
    const difference = Number(score(b)) - Number(score(a));
    if (difference) return difference;
  }
  return a.uid - b.uid;
}

export function analyse(vault) {
  const { logins } = vault;
  const parent = logins.map((_, i) => i);
  const find = (i) => {
    while (parent[i] !== i) i = parent[i] = parent[parent[i]];
    return i;
  };
  const link = (i, j) => { parent[find(i)] = find(j); };

  const accounts = new Map(); // place + username -> first index
  const passwords = new Map(); // main domain + password -> username -> first index
  logins.forEach((x, i) => {
    for (const place of placesOf(x)) {
      const key = JSON.stringify([place, fold(x.username)]);
      accounts.has(key) ? link(i, accounts.get(key)) : accounts.set(key, i);
    }
    if (!x.password) return;
    for (const domain of new Set(placesOf(x).map(mainDomain))) {
      const key = JSON.stringify([domain, x.password]);
      if (!passwords.has(key)) passwords.set(key, new Map());
      const users = passwords.get(key);
      const user = fold(x.username);
      users.has(user) ? link(i, users.get(user)) : users.set(user, i);
    }
  });
  // A login without a username goes with every login that has the same domain and password.
  for (const users of passwords.values()) {
    if (users.has("")) for (const i of users.values()) link(i, users.get(""));
  }

  const clusters = new Map();
  logins.forEach((x, i) => {
    const root = find(i);
    clusters.has(root) ? clusters.get(root).push(x) : clusters.set(root, [x]);
  });
  return [...clusters.values()]
    .filter((members) => members.length > 1)
    .map((members) => {
      const id = `g${Math.min(...members.map((x) => x.uid))}`;
      members.sort(byRank);
      return { id, kind: kindOf(members), members };
    });
}

function kindOf(members) {
  const { remove, carry } = suggest({ members });
  if (remove.length === members.length - 1 && !Object.keys(carry).length) return "exact";
  return new Set(members.map((x) => x.password)).size > 1 ? "passwords" : "possible";
}

// ---------- comparing ----------

const missing = (from, inside) => {
  const known = new Set(inside.map(canonical));
  return from.filter((value) => !known.has(canonical(value)));
};
const addressKey = (u) => canonical([u.uri, u.match ?? null]);

export function losses(removed, kept) {
  const found = [];
  const add = (key, canCarry) => found.push({ key, label: LABELS[key], canCarry });

  if (removed.password && removed.password !== kept.password) add("password", !kept.password);
  if (removed.username && !sameUser(removed, kept)) add("username", !kept.username);
  if (removed.totp && removed.totp !== kept.totp) add("totp", !kept.totp);
  if (missing(removed.passkeys, kept.passkeys).length) add("passkeys", !kept.passkeys.length);
  if (removed.notes && removed.notes !== kept.notes) add("notes", true);
  if (missing(removed.fields, kept.fields).length) add("fields", true);
  if (missing(removed.history, kept.history).length) add("history", true);
  if (missingAddresses(removed, kept).length) add("addresses", true);
  if (removed.folderId && !kept.folderId) add("folder", true);
  if (removed.favorite && !kept.favorite) add("favorite", true);
  if (removed.reprompt && !kept.reprompt) add("reprompt", true);
  if (removed.organizationId !== kept.organizationId || canonical(removed.collections) !== canonical(kept.collections)) {
    add("owner", false);
  }
  return found;
}

function missingAddresses(removed, kept) {
  const known = new Set(kept.uris.map(addressKey));
  return removed.uris.filter((u) => {
    const host = hostOf(u.uri);
    if (u.match != null) return !known.has(addressKey(u));
    return host ? !kept.hosts.includes(host) : !known.has(addressKey(u));
  });
}

export function targetFor(removed, keptList) {
  const closeness = (x) => [
    removed.password !== "" && x.password === removed.password,
    sameUser(x, removed),
    sharesPlace(x, removed),
    x.password === removed.password, // both empty: same twin that suggest() compared it with
  ].map(Number);
  return [...keptList].sort((a, b) => {
    const [p, q] = [closeness(a), closeness(b)];
    for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return q[i] - p[i];
    return byRank(a, b);
  })[0];
}

/** The kept login as it will be once the given values are copied into it. Keys must be carriable. */
function absorb(kept, removed, keys) {
  const after = { ...kept };
  for (const key of keys) {
    if (["password", "username", "totp", "passkeys", "favorite", "reprompt"].includes(key)) after[key] = removed[key];
    if (key === "notes") after.notes = kept.notes ? `${kept.notes}\n\n${removed.notes}` : removed.notes;
    if (key === "fields" || key === "history") after[key] = [...kept[key], ...missing(removed[key], kept[key])];
    if (key === "addresses") {
      after.uris = [...kept.uris, ...missingAddresses(removed, kept)];
      after.hosts = [...new Set(after.uris.map((u) => hostOf(u.uri)).filter(Boolean))];
    }
    if (key === "folder") Object.assign(after, { folderId: removed.folderId, folder: removed.folder });
  }
  return after;
}

/**
 * What each removal means, in the order they are applied. Losses are measured against the kept login
 * including what earlier copies already put there, so two copies can't both claim one empty slot.
 */
export function outcomes(members, remove, isSkipped = () => false) {
  const kept = members.filter((x) => !remove.includes(x.uid));
  const current = new Map(kept.map((x) => [x.uid, x]));
  return members.filter((x) => remove.includes(x.uid)).sort(byRank).map((removed) => {
    const target = targetFor(removed, kept);
    const lost = target ? losses(removed, current.get(target.uid)) : [];
    const carry = lost.filter((l) => l.canCarry && !isSkipped(removed.uid, l.key)).map((l) => l.key);
    if (target) current.set(target.uid, absorb(current.get(target.uid), removed, carry));
    return { removed, target, lost, carry };
  });
}

export function suggest(group) {
  const kept = [];
  const current = new Map(); // uid -> kept login including what is copied into it
  const remove = [];
  const carry = {};
  for (const x of [...group.members].sort(byRank)) {
    const twins = kept.filter((k) => sameUser(k, x) && k.password === x.password && sharesPlace(k, x));
    const twin = twins.length && (x.username || x.password) ? targetFor(x, twins) : null;
    const lost = twin ? losses(x, current.get(twin.uid)) : [];
    if (!twin || lost.some((l) => !l.canCarry)) {
      kept.push(x);
      current.set(x.uid, x);
      continue;
    }
    remove.push(x.uid);
    if (!lost.length) continue;
    carry[x.uid] = lost.map((l) => l.key);
    current.set(twin.uid, absorb(current.get(twin.uid), x, carry[x.uid]));
  }
  return { remove, carry };
}

// ---------- output ----------

/** Each removal with the login it merges into, checked so nothing is removed without a survivor. */
function removals(vault, decisions) {
  const byUid = new Map(vault.logins.map((x) => [x.uid, x]));
  const gone = new Set(decisions.flatMap((d) => d.remove));
  return decisions.flatMap(({ remove, carry = {}, members }) => {
    if (!remove.length) return [];
    if (remove.some((uid) => !byUid.has(uid))) throw new VaultError("An entry marked for removal isn't a login in this export.");
    const kept = (members ?? []).filter((uid) => !gone.has(uid) && byUid.has(uid)).map((uid) => byUid.get(uid));
    if (!kept.length) throw new VaultError("At least one entry in each group has to stay.");
    return remove
      .map((uid) => byUid.get(uid))
      .sort(byRank)
      .map((removed) => ({ removed, target: targetFor(removed, kept), carry: carry[removed.uid] ?? [] }));
  });
}

export function applyDecisions(vault, decisions) {
  const steps = removals(vault, decisions);
  const data = structuredClone(vault.data);
  const edited = new Set();
  for (const { removed, target, carry } of steps) {
    if (merge(data.items[removed.uid], data.items[target.uid], carry)) edited.add(target);
  }
  const gone = new Set(steps.map((s) => s.removed.uid));
  data.items = data.items.filter((_, uid) => !gone.has(uid));
  if (data.items.length !== vault.data.items.length - gone.size) throw new VaultError("Item count check failed. Nothing was exported.");
  return { data, removed: steps.map((s) => s.removed), edited: [...edited] };
}

/** Copies the chosen values from one raw item into another. Returns whether anything changed. */
function merge(from, to, keys) {
  const source = readLogin(from, 0, new Map());
  const current = readLogin(to, 0, new Map());
  const possible = new Set(losses(source, current).filter((l) => l.canCarry).map((l) => l.key));
  let changed = false;
  for (const key of keys) {
    if (!possible.has(key)) continue; // already there, or the slot was filled by a better copy
    changed = true;
    to.login ??= {};
    if (key === "password") to.login.password = from.login.password;
    if (key === "username") to.login.username = from.login.username;
    if (key === "totp") to.login.totp = from.login.totp;
    if (key === "passkeys") to.login.fido2Credentials = from.login.fido2Credentials;
    if (key === "notes") to.notes = current.notes ? `${to.notes}\n\n${from.notes}` : from.notes;
    if (key === "fields") to.fields = [...current.fields, ...missing(source.fields, current.fields)];
    if (key === "history") to.passwordHistory = [...current.history, ...missing(source.history, current.history)];
    if (key === "addresses") to.login.uris = [...(to.login.uris ?? []), ...missingAddresses(source, current)];
    if (key === "folder") to.folderId = from.folderId;
    if (key === "favorite") to.favorite = true;
    if (key === "reprompt") to.reprompt = from.reprompt;
  }
  return changed;
}

/** Whether the script may touch this entry: a personal one with a usable ID and date. */
const scriptable = (x) => UUID.test(x.id) && !Number.isNaN(Date.parse(x.changed)) && !x.organizationId;
const stamp = (x) => ({ id: x.id.toLowerCase(), changed: new Date(x.changed).toISOString() });

export function buildPlan(vault, decisions) {
  const automatic = [];
  const manual = [];
  const scripted = [];
  const sets = new Map(); // uid of the kept login -> its copies, and the login as it will be after them
  for (const { removed, target, carry } of removals(vault, decisions)) {
    const useful = losses(removed, target).filter((l) => l.canCarry && carry.includes(l.key)).map((l) => l.key);
    const waiting = sets.get(target.uid); // an earlier duplicate may already bring this one's addresses
    const covered = !useful.length && waiting && missingAddresses(removed, target).length && !missingAddresses(removed, waiting.after).length;
    const entry = { removed, target, carry: useful };
    if (!useful.length && !covered && scriptable(removed)) {
      automatic.push(stamp(removed));
      scripted.push({ ...entry, reason: "Nothing to copy" });
    } else if ((covered || useful.join() === "addresses") && scriptable(removed) && scriptable(target) && !target.passkeys.length && !target.archived) {
      if (!sets.has(target.uid)) sets.set(target.uid, { copy: { ...stamp(target), from: [] }, after: target });
      const set = sets.get(target.uid);
      const raw = vault.data.items[removed.uid].login.uris;
      set.copy.from.push({ ...stamp(removed), uris: missingAddresses(removed, set.after).map((u) => raw.indexOf(u)), total: raw.length });
      set.after = absorb(set.after, removed, ["addresses"]);
      scripted.push({ ...entry, reason: covered ? "Nothing to copy" : "Copy the website address first" });
    } else {
      let reason = "The export has no usable ID or date for it";
      if (useful.length) reason = "Copy details first";
      else if (removed.organizationId) reason = "Belongs to an organization";
      manual.push({ ...entry, reason });
    }
  }
  return { automatic, copies: [...sets.values()].map((s) => s.copy), manual, scripted };
}

export function makeScript(automatic, copies = []) {
  const refuse = () => { throw new VaultError("Unexpected ID, date or number in the deletion list."); };
  const id = (value) => (typeof value === "string" && UUID.test(value) ? `'${value}'` : refuse());
  const date = (value) => (Number.isNaN(Date.parse(value)) ? refuse() : `'${new Date(value).toISOString()}'`);
  const number = (value) => (Number.isSafeInteger(value) && value >= 0 ? String(value) : refuse());

  const list = (value) => (Array.isArray(value) ? value : refuse());

  const rows = list(automatic).map((x) => `  ${id(x.id)} = ${date(x.changed)}`);
  const sets = list(copies).map((x) => `  @{ Id = ${id(x.id)}; Changed = ${date(x.changed)}; From = @(
${list(x.from).map((f) => `    @{ Id = ${id(f.id)}; Changed = ${date(f.changed)}; Uris = @(${list(f.uris).map(number).join(", ")}); Total = ${number(f.total)} }`).join("\n")}
  ) }`);
  const total = rows.length + copies.reduce((n, x) => n + x.from.length, 0);
  return `${sets.length ? "#Requires -Version 7.0\n" : ""}# Moves ${total} duplicate logins to the Bitwarden trash, using the Bitwarden CLI (bw).
${sets.length ? `# Before that, copies website addresses into ${sets.length} of the logins that stay.\n` : ""}# Without -Apply it only shows what it would do. Items stay in the trash for 30 days.
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

# Item ID = when it was last changed, according to the export
$items = [ordered]@{
${rows.join("\n")}
}

if (-not (Get-Command bw -ErrorAction SilentlyContinue)) { throw 'The Bitwarden CLI (bw) is not installed.' }
$status = (bw status | ConvertFrom-Json).status
if ($status -ne 'unlocked') { throw "The vault is $status. Run bw login or bw unlock first, and set BW_SESSION." }
bw sync | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not sync the vault.' }

$live = @{}
$listed = (bw list items) -join "\`n"
if ($LASTEXITCODE -ne 0) { throw 'Could not read the vault.' }
foreach ($entry in ($listed | ConvertFrom-Json)) { $live[[string]$entry.id] = $entry }
if ($live.Count -eq 0) { throw 'Could not read the vault.' }

function Get-Label($id) { "$($live[$id].name) ($($live[$id].login.username))" }

# Says why an entry can't be touched, or nothing when it can
function Get-Problem($id, $expected, [switch]$Stays) {
  $entry = $live[$id]
  if (-not $entry) { return "$id is no longer in the vault" }
  $changed = ([datetimeoffset]$entry.revisionDate).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss', [cultureinfo]::InvariantCulture)
  if ($changed -ne $expected.Substring(0, 19)) { return "$(Get-Label $id) was changed after the export" }
  if (-not $Stays -and @($entry.attachments | Where-Object { $_ }).Count) { return "$(Get-Label $id) has file attachments" }
}

$done = 0; $skipped = 0; $updated = 0
function Remove-Entry($id) {
  $label = Get-Label $id
  if (-not $Apply) { Write-Host "WOULD MOVE TO TRASH  $label"; $script:done++; return }
  bw delete item $id | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Stopped: could not delete $label. $done moved so far." }
  Write-Host "TRASHED $label"; $script:done++
}
${sets.length ? copyPart(sets) : ""}
foreach ($id in $items.Keys) {
  $problem = Get-Problem $id $items[$id]
  if ($problem) { Write-Host "SKIP    $problem"; $skipped++; continue }
  Remove-Entry $id
}
if ($Apply) { Write-Host "Moved $done to the trash, ${sets.length ? "updated $updated, " : ""}skipped $skipped." }
else { Write-Host "Dry run: $done would be moved, ${sets.length ? "$updated updated, " : ""}$skipped skipped. Add -Apply to do it." }
`;
}

/** The part of the script that edits logins. JsonNode keeps every value as it is; ConvertFrom-Json would turn date-like text into dates. */
const copyPart = (sets) => `
# Logins that stay, and the duplicates whose addresses (by position) they get first
$copies = @(
${sets.join("\n")}
)
$OutputEncoding = [Text.Encoding]::ASCII # only base64 is ever sent to bw
$nodes = @{}
foreach ($node in [Text.Json.Nodes.JsonNode]::Parse($listed)) { $nodes[[string]$node['id']] = $node }

# Everything that has to be right after an edit, as one text
function Get-Print($node) {
  $values = foreach ($key in 'name', 'notes', 'folderId', 'favorite', 'reprompt', 'fields') { , $node[$key] }
  $values += foreach ($key in 'username', 'password', 'totp') { , $node['login'][$key] }
  $texts = foreach ($value in $values) { if ($null -eq $value) { '' } else { $value.ToJsonString() -replace '^(""|\\[\\])$', '' } }
  $uris = foreach ($uri in $node['login']['uris']) { "$($uri['uri']) $($uri['match'])" }
  (@($texts) + @($uris)) -join "\`n"
}

foreach ($set in $copies) {
  $problems = @(Get-Problem $set.Id $set.Changed -Stays) + @(foreach ($from in $set.From) {
    $problem = Get-Problem $from.Id $from.Changed
    if ($problem) { $problem }
    elseif (@($live[$from.Id].login.uris | Where-Object { $null -ne $_ }).Count -ne $from.Total) { "$(Get-Label $from.Id) has other addresses than in the export" }
  }) | Where-Object { $_ }
  if ($problems) {
    foreach ($from in $set.From) { Write-Host "SKIP    $(if ($live[$from.Id]) { Get-Label $from.Id } else { $from.Id }): $($problems -join '; ')"; $skipped++ }
    continue
  }
  $label = Get-Label $set.Id
  $new = [Collections.Generic.List[string]]::new()
  foreach ($from in $set.From) { foreach ($i in $from.Uris) { $new.Add($nodes[$from.Id]['login']['uris'][$i].ToJsonString()) } }
  foreach ($json in $new) {
    $address = "$([Text.Json.Nodes.JsonNode]::Parse($json)['uri'])" -replace '//[^/]*@', '//'
    Write-Host "$(if ($Apply) { 'COPYING' } else { 'WOULD COPY' })  $address  ->  $label"
  }
  if ($Apply) {
    $text = (bw get item $set.Id) -join "\`n"
    if ($LASTEXITCODE -ne 0) { throw "Stopped: could not read $label. Nothing was changed in it." }
    $kept = [Text.Json.Nodes.JsonNode]::Parse($text)
    if ($null -eq $kept['login']['uris']) { $kept['login']['uris'] = [Text.Json.Nodes.JsonArray]::new() }
    foreach ($json in $new) { $kept['login']['uris'].Add([Text.Json.Nodes.JsonNode]::Parse($json)) }
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($kept.ToJsonString())) | bw edit item $set.Id | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Stopped: could not update $label. Its duplicates were not deleted." }
    $text = (bw get item $set.Id) -join "\`n"
    if ($LASTEXITCODE -ne 0) { throw "Stopped: could not check $label after updating it. Its duplicates were not deleted." }
    if ((Get-Print ([Text.Json.Nodes.JsonNode]::Parse($text))) -cne (Get-Print $kept)) {
      throw "Stopped: $label isn't as expected after updating it. Check it in Bitwarden. Its duplicates were not deleted."
    }
  }
  $updated++
  foreach ($from in $set.From) { Remove-Entry $from.Id }
}
`;

const oneLine = (text) => String(text).replace(/[\p{C}\p{Z}]+/gu, " ").trim();
export const describe = (x) =>
  [oneLine(x.name) || "(no name)", oneLine(x.username) || "(no username)", oneLine(x.hosts.join(", ")) || "(no website)"].join(" | ");

export function makeChecklist({ manual, scripted = [] }) {
  const lines = ["VAULT DEDUPE CHECKLIST", "Entries are shown as: name | username | website", ""];
  let number = 0;
  const list = (heading, entries) => {
    lines.push(heading, "");
    for (const { removed, target, carry, reason } of entries) {
      const byHand = carry.filter((key) => key !== "history" && key !== "passkeys");
      lines.push(
        `[ ] ${++number}. ${reason}`,
        `    Keep:   ${describe(target)}${target.changed ? ` | changed ${target.changed.slice(0, 10)}` : ""}`,
        `    Delete: ${describe(removed)}${removed.changed ? ` | changed ${removed.changed.slice(0, 10)}` : ""}`,
      );
      if (byHand.length) lines.push(`    First copy to the kept entry: ${byHand.map((key) => LABELS[key]).join(", ")}`);
      if (carry.includes("passkeys")) lines.push("    WARNING: a passkey can't be copied by hand. Keep the entry that has it, or create a new passkey first.");
      if (carry.includes("history")) lines.push("    Note: password history can't be copied by hand and will be gone with the deleted entry.");
      lines.push("");
    }
  };
  if (manual.length) list(`TO DO BY HAND (${manual.length})`, manual);
  else lines.push("Nothing needs to be done by hand if you use the script.", "");
  if (scripted.length) list(`DONE BY THE SCRIPT (${scripted.length}): skip these if you run it`, scripted);
  return lines.join("\n");
}
