// Runs the generated PowerShell against a fake `bw`. See SPEC.md, "makeScript". All data is made up.
//
// SAFETY: the real Bitwarden CLI may be installed and signed in on this computer. A script is only ever run
// with PATH replaced by the fake's folder and System32, after checking in that same environment that `bw`
// resolves to the fake. Keep it that way: never prepend to the real PATH, never skip the check.
import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildPlan, makeScript, parseExport } from '../src/core.js';

const PWSH = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
const WINDOWS_POWERSHELL = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const SYSTEM32 = 'C:\\Windows\\System32';
const WINDOWS = process.platform === 'win32';

const ROOT = WINDOWS ? realpathSync.native(await mkdtemp(path.join(os.tmpdir(), 'vault-dedupe-test-'))) : '';
after(async () => {
  if (ROOT) await rm(ROOT, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

// ---------- the fake bw ----------

// state.json: { status, items, trash, edit }. `edit` says how `bw edit item` misbehaves.
const FAKE_BW = String.raw`
const fs = require('node:fs');
const path = require('node:path');
const stateFile = path.join(__dirname, '..', 'state.json');
const args = process.argv.slice(2);
let stdin = '';
try { stdin = fs.readFileSync(0, 'utf8'); } catch {}
fs.appendFileSync(path.join(__dirname, '..', 'log.jsonl'), JSON.stringify({ args, stdin }) + '\n');
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state));
const out = (value) => process.stdout.write(typeof value === 'string' ? value : JSON.stringify(value));
const fail = (message) => { process.stderr.write(message); process.exit(1); };
const [command, object, id] = args.filter((a) => !a.startsWith('--'));
const index = state.items.findIndex((item) => item.id === id);
const existing = () => (index < 0 ? fail('Not found.') : state.items[index]);

if (command === 'status') out({ status: state.status });
else if (command === 'sync') out('Syncing complete.');
else if (state.status !== 'unlocked') fail('Vault is locked.');
else if (command === 'list' && object === 'items') out(state.items);
else if (command === 'get' && object === 'item') out(existing());
else if (command === 'delete' && object === 'item') {
  existing();
  state.trash.push(...state.items.splice(index, 1));
  save();
} else if (command === 'edit' && object === 'item') {
  const stored = existing();
  const text = stdin.replace(/[\s\uFEFF]/g, '');
  if (!/^[A-Za-z0-9+\/]+={0,2}$/.test(text)) fail('Expected base64 JSON on standard input.');
  const item = JSON.parse(Buffer.from(text, 'base64').toString('utf8'));
  if (state.edit === 'fail') fail('Edit failed.');
  const swapCase = (s) => s.replace(/[a-z]/gi, (c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase()));
  const damage = {
    'drop-address': () => { item.login.uris = stored.login.uris; },
    name: () => { item.name += ' x'; },
    username: () => { item.login.username += 'x'; },
    'password-case': () => { item.login.password = swapCase(item.login.password); },
    totp: () => { item.login.totp = null; },
    notes: () => { item.notes += ' '; },
    fields: () => { item.fields = []; },
    folder: () => { item.folderId = null; },
    'old-address': () => { item.login.uris.shift(); },
    match: () => { item.login.uris.at(-1).match = 2; },
  };
  damage[state.edit]?.();
  item.revisionDate = new Date().toISOString();
  state.items[index] = item; // a full replacement, like the real command
  save();
  out(item);
} else fail('Unknown command.');
`;

/** A separate temp folder per case: the fake bw, its vault and its call log. */
async function sandbox({ items, status = 'unlocked', edit = 'ok' }) {
  const dir = await mkdtemp(path.join(ROOT, 'case-'));
  const bin = path.join(dir, 'fake');
  await mkdir(bin);
  // bw.cmd names node by its full path, so node's folder (which may hold a real bw) stays off PATH.
  await writeFile(path.join(bin, 'bw.cmd'), `@"${process.execPath}" "%~dp0bw.cjs" %*\r\n`);
  await writeFile(path.join(bin, 'bw.cjs'), FAKE_BW);
  await writeFile(path.join(dir, 'state.json'), JSON.stringify({ status, items, trash: [], edit }));
  await writeFile(path.join(dir, 'log.jsonl'), '');

  const env = {};
  for (const [name, value] of Object.entries(process.env)) {
    if (!/^(path|psmodulepath|node_options|node_test_context|bw_.*|bitwarden.*)$/i.test(name)) env[name] = value;
  }
  env.Path = [bin, SYSTEM32].join(';');
  env.BITWARDENCLI_APPDATA_DIR = path.join(dir, 'appdata'); // even a real bw would find no account here
  env.POWERSHELL_TELEMETRY_OPTOUT = '1';
  env.POWERSHELL_UPDATECHECK = 'Off';
  return { dir, bin, env };
}

function launch(shell, args, box) {
  return new Promise((resolve, reject) => {
    const child = spawn(shell, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', ...args], {
      cwd: box.dir, env: box.env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 45_000,
    });
    const stdout = [];
    const stderr = [];
    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => resolve({
      code, stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8'),
    }));
  });
}

async function run(box, script, { apply = false, shell = PWSH } = {}) {
  // The safety check. A failed assertion here means the script is never started.
  const probe = await launch(shell, ['-Command', '(Get-Command bw -ErrorAction Stop).Source'], box);
  const found = probe.stdout.trim();
  assert.equal(found.toLowerCase(), path.join(box.bin, 'bw.cmd').toLowerCase(),
    `ABORT, script not run: bw resolves to "${found}", not to the fake. ${probe.stderr}`);

  const file = path.join(box.dir, 'script.ps1');
  await writeFile(file, script.replace(/\r?\n/g, '\r\n')); // as the page saves it
  return launch(shell, ['-File', file, ...(apply ? ['-Apply'] : [])], box);
}

const state = async (box) => JSON.parse(await readFile(path.join(box.dir, 'state.json'), 'utf8'));
const calls = async (box) =>
  (await readFile(path.join(box.dir, 'log.jsonl'), 'utf8')).split('\n').filter(Boolean).map((line) => JSON.parse(line));
const callsTo = (log, command) => log.filter((c) => c.args[0] === command).map((c) => c.args[2]);
const ids = (items) => items.map((i) => i.id).sort();
const output = (result) => `exit ${result.code}\n${result.stdout}\n${result.stderr}`;

// ---------- made-up vault ----------

const REV = '2026-01-01T00:00:00.000Z';
const NEWER = '2026-06-01T00:00:00.000Z';
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const address = (uri, match = null) => ({ match, uri });

/** An item as `bw list items` returns it. `uris` are strings or raw address objects. */
function login(n, { uris = ['https://site.test'], username = 'bob', password = 'SECRET-pw', totp = null, ...rest } = {}) {
  return {
    object: 'item', id: uuid(n), organizationId: null, folderId: null, type: 1, reprompt: 0, name: `Login-${n}`,
    notes: null, favorite: false,
    login: {
      fido2Credentials: [], uris: uris.map((u) => (typeof u === 'string' ? address(u) : u)), username, password, totp,
    },
    collectionIds: [], revisionDate: REV, creationDate: '2024-01-01T00:00:00.000Z', deletedDate: null,
    ...rest,
  };
}
const ref = (item) => ({ id: item.id, changed: item.revisionDate });
const from = (item, ...uris) => ({ ...ref(item), uris, total: item.login.uris.length });
const copy = (kept, ...froms) => ({ ...ref(kept), from: froms });

const CYRILLIC = 'Пароль ёжик қўшиқ ўғри';
const EMOJI = '🔐 👩‍👩‍👧 𝔘';
const QUOTES = `"double" 'single' \`backtick\` “curly” «angle»`;
const SLASHES = 'C:\\new\\tab\\ \\\\server\\share \\u0041 \\"';
const DOLLAR = '$(whoami) ${env:USERNAME} $HOME ; & | < > %PATH% @(1)';
const BREAKS = 'one\r\ntwo\nthree\tfour';
const ISO = '2026-01-02T03:04:05Z';
const ISO_OFFSET = '2026-01-02T03:04:05.1000000+05:00';

/** A kept login full of values that PowerShell could alter on the way through. */
const trickyLogin = (n) => login(n, {
  name: `Kept ${CYRILLIC} ${EMOJI} ${DOLLAR}`,
  username: `user ${QUOTES} ${SLASHES}`,
  password: ISO,
  totp: `otpauth://totp/x?secret=AB&issuer=${CYRILLIC}`,
  notes: ISO_OFFSET,
  folderId: uuid(900),
  favorite: true,
  reprompt: 1,
  uris: [address('https://site.test/?q="a"&b=$(whoami)')], // a single-element list
  fields: [{ name: '2026-01-02', value: `${DOLLAR} ${BREAKS}`, type: 1, linkedId: null }],
  passwordHistory: [{ lastUsedDate: '2025-01-01T00:00:00.000Z', password: `${BREAKS} ${QUOTES}` }],
  unknownProperty: {
    emptyList: [], nothing: null, blank: '', one: ['x'], nested: [['y']], emptyNested: [[]], nulls: [null],
    deep: { a: { b: { c: [{ d: { e: [QUOTES, SLASHES] } }] } } },
    plain: [true, false, 0, -1, 1.5, 2147483648],
    strings: [QUOTES, SLASHES, DOLLAR, BREAKS, EMOJI, CYRILLIC, ISO, ISO_OFFSET, '  padded  ', 'null', 'true', '1', '[]'],
  },
});

const without = (item) => {
  const { revisionDate, login: { uris, ...rest }, ...other } = item;
  return { ...other, login: rest };
};
const plainAddresses = (uris) => uris.map(({ uri, match }) => ({ uri, match }));
const byUri = (a, b) => a.uri.localeCompare(b.uri);

// ---------- tests ----------

describe('generated script', { concurrency: 8, skip: !WINDOWS && 'needs Windows PowerShell' }, () => {
  test('copies addresses, then deletes, changing nothing else; the dry run changes nothing', async () => {
    const extra = 'https://extra.test/p?a=1&b="2"';
    const regex = '^https://(a|b)\\.test/\\$(x)$';
    const kept = trickyLogin(1);
    // Blank entries come before the address to copy, so only a raw position finds it.
    const first = login(2, {
      name: 'Doomed-first',
      uris: [address(''), address('https://site.test'), address(null), address(extra, 0)],
    });
    const second = login(3, { name: 'Doomed-second', uris: [address(regex, 4), address('https://site.test')] });
    const third = login(4, { name: 'Doomed-third', uris: [address(extra, 0)] }); // waits for first's copy
    const bystander = login(5, { uris: ['https://elsewhere.test'], username: 'carol' });
    const items = [kept, first, second, third, bystander];

    const plan = buildPlan(parseExport(JSON.stringify({ items })), [{
      remove: [1, 2, 3], carry: { 1: ['addresses'], 2: ['addresses'], 3: ['addresses'] }, members: [0, 1, 2, 3],
    }]);
    const script = makeScript(plan.automatic, plan.copies);
    const box = await sandbox({ items });

    const dry = await run(box, script);
    assert.equal(dry.code, 0, output(dry));
    assert.deepEqual(callsTo(await calls(box), 'edit'), [], 'dry run edited');
    assert.deepEqual(callsTo(await calls(box), 'delete'), [], 'dry run deleted');
    assert.deepEqual((await state(box)).items, items);
    for (const expected of ['extra.test', 'Doomed-first', 'Doomed-second', 'Doomed-third']) {
      assert.ok(dry.stdout.includes(expected), `the dry run should mention ${expected}\n${output(dry)}`);
    }

    const before = (await calls(box)).length;
    const applied = await run(box, script, { apply: true });
    assert.equal(applied.code, 0, output(applied));
    const log = (await calls(box)).slice(before);
    const vault = await state(box);

    // One edit of the kept login, read before and after it, and only then the deletions.
    const steps = log.map((c) => c.args.filter((a) => !a.startsWith('--')).join(' '));
    const edit = steps.indexOf(`edit item ${kept.id}`);
    const firstDelete = steps.findIndex((s) => s.startsWith('delete '));
    assert.deepEqual(callsTo(log, 'edit'), [kept.id]);
    assert.ok(steps.slice(0, edit).includes(`get item ${kept.id}`), `not read before the edit: ${steps}`);
    assert.ok(firstDelete > edit, `deleted before the edit: ${steps}`);
    assert.ok(steps.slice(edit + 1, firstDelete).includes(`get item ${kept.id}`), `not checked: ${steps}`);
    assert.deepEqual(callsTo(log, 'delete').sort(), ids([first, second, third]));
    assert.deepEqual(ids(vault.items), ids([kept, bystander]));
    assert.deepEqual(ids(vault.trash), ids([first, second, third]), 'moved to the trash, not destroyed');

    // Nothing but the addresses changed.
    const after = vault.items.find((i) => i.id === kept.id);
    assert.deepStrictEqual(without(after), without(kept));
    assert.deepStrictEqual(after.login.uris[0], kept.login.uris[0]);
    assert.deepEqual(plainAddresses(after.login.uris.slice(1)).sort(byUri),
      [{ uri: extra, match: 0 }, { uri: regex, match: 4 }].sort(byUri), 'each new address once, with its match');
    assert.deepEqual(vault.items.find((i) => i.id === bystander.id), bystander);

    // Only fixed words and IDs ever appear on a command line: no values, plain or encoded.
    const allowed = /^(status|sync|list|items|get|item|edit|delete|--raw|--nointeraction|--quiet|[0-9a-f-]{36})$/;
    for (const { args } of await calls(box)) {
      for (const arg of args) assert.match(arg, allowed, `unexpected argument in: bw ${args.join(' ')}`);
    }
  });

  test('copies into a login with no addresses and many empty values without adding or losing any', async () => {
    const kept = login(11, { uris: [], username: '', password: '', totp: null, notes: null });
    delete kept.collectionIds;
    const doomed = login(12, { uris: ['https://only.test'] });
    const box = await sandbox({ items: [kept, doomed] });
    const result = await run(box, makeScript([], [copy(kept, from(doomed, 0))]), { apply: true });
    assert.equal(result.code, 0, output(result));
    const [after, ...others] = (await state(box)).items;
    assert.deepEqual(others, []);
    assert.deepStrictEqual(without(after), without(kept));
    assert.deepEqual(plainAddresses(after.login.uris), [{ uri: 'https://only.test', match: null }]);
  });

  test('skips a whole set when any login in it is not as exported, and carries on with the rest', async () => {
    const items = [];
    const exported = []; // [label, kept, froms]
    let n = 100;
    // Every set has two `from` logins and only the second (or the kept one) has the problem.
    const set = (label, spoil) => {
      const kept = login(n++);
      const fine = login(n++, { uris: ['https://site.test', 'https://one.test'] });
      const odd = login(n++, { uris: ['https://site.test', 'https://two.test'] });
      exported.push([label, kept, copy(kept, from(fine, 1), from(odd, 1)), [fine, odd]]);
      const live = structuredClone({ kept, fine, odd });
      spoil(live);
      items.push(...[live.kept, live.fine, live.odd].filter(Boolean));
    };
    set('kept is missing', (live) => { live.kept = null; });
    set('kept was changed', (live) => { live.kept.revisionDate = NEWER; });
    set('from is missing', (live) => { live.odd = null; });
    set('from was changed', (live) => { live.odd.revisionDate = NEWER; });
    set('from has attachments', (live) => { live.odd.attachments = [{ id: 'a1', fileName: 'x.txt' }]; });
    set('from has an extra address', (live) => { live.odd.login.uris.push(address('https://three.test')); });
    set('from has an address less', (live) => { live.odd.login.uris.pop(); });
    set('healthy', () => {});

    const gone = login(n++);
    const changed = login(n++);
    const attached = login(n++);
    const plain = login(n++);
    items.push({ ...changed, revisionDate: NEWER }, { ...attached, attachments: [{ id: 'a2' }] }, plain);

    const box = await sandbox({ items });
    const script = makeScript([gone, changed, attached, plain].map(ref), exported.map((e) => e[2]));
    const result = await run(box, script, { apply: true });
    assert.equal(result.code, 0, output(result));
    const log = await calls(box);
    const after = await state(box);

    const [, healthy, , healthyFroms] = exported.at(-1);
    for (const [label, kept, , froms] of exported.slice(0, -1)) {
      assert.ok(!callsTo(log, 'edit').includes(kept.id), `${label}: edited`);
      for (const f of froms) assert.ok(!callsTo(log, 'delete').includes(f.id), `${label}: deleted ${f.id}`);
      assert.deepEqual(after.items.find((i) => i.id === kept.id), items.find((i) => i.id === kept.id), label);
    }
    assert.deepEqual(callsTo(log, 'edit'), [healthy.id]);
    assert.deepEqual(callsTo(log, 'delete').sort(), ids([...healthyFroms, plain]));
  });

  // Each way an edit can go wrong must stop the script before that set's deletions. 'ok' is the control.
  const edits = {
    ok: 'control: a good edit',
    fail: 'the edit command fails',
    'drop-address': 'the edit silently drops the new address',
    name: 'the edit changes the name',
    username: 'the edit changes the username',
    'password-case': 'the edit changes only the letter case of the password',
    totp: 'the edit loses the authenticator',
    notes: 'the edit changes the notes',
    fields: 'the edit loses the custom fields',
    folder: 'the edit moves it out of its folder',
    'old-address': 'the edit loses an old address',
    match: 'the edit changes the match setting of an address',
  };
  for (const [edit, label] of Object.entries(edits)) {
    test(label, async () => {
      const kept = login(201, {
        totp: 'SECRET-totp', notes: 'SECRET-note', folderId: uuid(900),
        fields: [{ name: 'pin', value: 'SECRET-field', type: 1, linkedId: null }],
      });
      const doomed = [1, 2].map((i) => login(201 + i, { uris: ['https://site.test', `https://${i}.test`] }));
      const nextKept = login(210);
      const nextDoomed = login(211, { uris: ['https://next.test'] });
      const items = [kept, ...doomed, nextKept, nextDoomed];
      const box = await sandbox({ items, edit });
      const script = makeScript([], [
        copy(kept, ...doomed.map((d) => from(d, 1))),
        copy(nextKept, from(nextDoomed, 0)),
      ]);
      const result = await run(box, script, { apply: true });
      const log = await calls(box);

      if (edit === 'ok') {
        assert.equal(result.code, 0, output(result));
        assert.deepEqual(callsTo(log, 'edit'), [kept.id, nextKept.id], output(result));
        assert.deepEqual(callsTo(log, 'delete').sort(), ids([...doomed, nextDoomed]));
        return;
      }
      assert.deepEqual(callsTo(log, 'edit'), [kept.id], `the first edit, and none after it\n${output(result)}`);
      assert.deepEqual(callsTo(log, 'delete'), [], output(result));
      assert.notEqual(result.code, 0, output(result));
      assert.deepEqual(ids((await state(box)).items), ids(items));
    });
  }

  test('a locked vault stops a script with copies before anything is read or changed', async () => {
    const [kept, doomed] = [login(301), login(302, { uris: ['https://two.test'] })];
    const box = await sandbox({ items: [kept, doomed], status: 'locked' });
    const result = await run(box, makeScript([], [copy(kept, from(doomed, 0))]), { apply: true });
    assert.notEqual(result.code, 0, output(result));
    const used = (await calls(box)).map((c) => c.args[0]);
    assert.ok(used.includes('status'), output(result));
    assert.deepEqual(used.filter((c) => !['status', 'sync'].includes(c)), []);
  });

  for (const [name, shell] of [['PowerShell 7', PWSH], ['Windows PowerShell 5.1', WINDOWS_POWERSHELL]]) {
    const missing = !existsSync(shell) && `${name} is not installed`;

    test(`delete-only script in ${name}: dry run, then -Apply`, { skip: missing }, async () => {
      const doomed = login(401, { name: `${CYRILLIC} ${EMOJI}` });
      const other = login(402);
      const items = [doomed, other];
      const box = await sandbox({ items });
      const script = makeScript([ref(doomed)]);

      const dry = await run(box, script, { shell });
      assert.equal(dry.code, 0, output(dry));
      assert.ok((await calls(box)).some((c) => c.args[0] === 'list'), output(dry));
      assert.deepEqual(callsTo(await calls(box), 'delete'), []);
      assert.deepEqual((await state(box)).items, items);

      const applied = await run(box, script, { shell, apply: true });
      assert.equal(applied.code, 0, output(applied));
      assert.deepEqual(callsTo(await calls(box), 'delete'), [doomed.id]);
      assert.deepEqual(callsTo(await calls(box), 'edit'), []);
      assert.deepEqual((await state(box)).items, [other]);
      assert.ok(!(await calls(box)).some((c) => c.args.includes('--permanent')));
    });

    test(`delete-only script in ${name} skips attachments, changed and missing items`, { skip: missing }, async () => {
      const attached = login(411);
      const changed = login(412);
      const gone = login(413);
      const fine = login(414);
      const box = await sandbox({
        items: [{ ...attached, attachments: [{ id: 'a1' }] }, { ...changed, revisionDate: NEWER }, fine],
      });
      const result = await run(box, makeScript([attached, changed, gone, fine].map(ref)), { shell, apply: true });
      assert.equal(result.code, 0, output(result));
      assert.deepEqual(callsTo(await calls(box), 'delete'), [fine.id], output(result));
    });
  }

  test('a script with copies refuses to run in Windows PowerShell 5.1, without calling bw', {
    skip: !existsSync(WINDOWS_POWERSHELL) && 'Windows PowerShell is not installed',
  }, async () => {
    const [kept, doomed, plain] = [login(501), login(502, { uris: ['https://two.test'] }), login(503)];
    const items = [kept, doomed, plain];
    const box = await sandbox({ items });
    const script = makeScript([ref(plain)], [copy(kept, from(doomed, 0))]);
    const result = await run(box, script, { shell: WINDOWS_POWERSHELL, apply: true });
    assert.notEqual(result.code, 0, output(result));
    assert.match(result.stderr, /requires/i);
    assert.deepEqual(await calls(box), []);
  });
});
