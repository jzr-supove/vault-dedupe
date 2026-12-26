// Acceptance tests for src/core.js, written from SPEC.md ("Core API"). All data is made up.
// Every secret value contains "SECRET" so that leaks are easy to spot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { outcomes,
  VaultError, parseExport, hostOf, analyse, losses, targetFor, suggest,
  applyDecisions, buildPlan, makeScript, makeChecklist,
} from '../src/core.js';

const REV = '2026-01-01T00:00:00.000Z';
const NEWER = '2026-06-01T00:00:00.000Z';
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

const passkey = (n) => ({ credentialId: `SECRET-pk-${n}`, keyValue: `SECRET-pkkey-${n}`, rpId: 'site.test' });
const field = (name, n) => ({ name, value: `SECRET-field-${n}`, type: 1, linkedId: null });
const old = (n) => ({ lastUsedDate: '2025-01-01T00:00:00.000Z', password: `SECRET-old-${n}` });
const uri = (u) => (typeof u === 'string' ? { match: null, uri: u } : u);

let serial = 1000;

/** A raw Bitwarden-style login item. Unlisted options are set on the item itself. */
function item({
  id = uuid(++serial), name = 'Site', username = 'bob', password = 'SECRET-pw',
  uris = ['https://site.test'], totp = null, passkeys = [], notes = null, fields, history,
  revised = REV, ...rest
} = {}) {
  return {
    id, organizationId: null, folderId: null, type: 1, reprompt: 0, name, notes, favorite: false,
    login: { uris: uris.map(uri), username, password, totp, fido2Credentials: passkeys },
    ...(fields && { fields }),
    ...(history && { passwordHistory: history }),
    collectionIds: null, revisionDate: revised, creationDate: '2024-01-01T00:00:00.000Z', deletedDate: null,
    ...rest,
  };
}

const card = (extra) => ({ id: uuid(++serial), type: 3, name: 'Card', card: { number: 'SECRET-card' }, ...extra });
const FOLDERS = [{ id: 'f1', name: 'Work' }, { id: 'f2', name: 'Home' }];
const vaultOf = (items, extra = {}) =>
  parseExport(JSON.stringify({ encrypted: false, folders: FOLDERS, items, ...extra }));
/** Parses one vault from several option objects. */
const vault = (...options) => vaultOf(options.map((o) => item(o)));

const uidsOf = (logins) => logins.map((l) => l.uid).sort((a, b) => a - b);
const groupsOf = (v) => analyse(v).map((g) => uidsOf(g.members)).sort((a, b) => a[0] - b[0]);
const decide = (v) => analyse(v).map((g) => ({ ...suggest(g), members: g.members.map((m) => m.uid) }));
const suggested = (v) => decide(v).flatMap((d) => d.remove).sort((a, b) => a - b);
const onlyGroup = (v) => {
  const groups = analyse(v);
  assert.equal(groups.length, 1, 'fixture must form exactly one group');
  return groups[0];
};

// ---------- parseExport ----------

test('parseExport rejects bad input with VaultError and never echoes it', () => {
  const bad = [
    'SECRET-token this is not JSON',
    '{"items": [], "x": "SECRET-truncated',
    JSON.stringify({ encrypted: true, items: [], data: 'SECRET-cipher' }),
    JSON.stringify({ encrypted: false, note: 'SECRET-no-items' }),
    JSON.stringify({ items: { 0: 'SECRET-object' } }),
    'null',
  ];
  for (const text of bad) {
    assert.throws(() => parseExport(text), (e) => {
      assert.ok(e instanceof VaultError, `expected VaultError, got ${e.name}`);
      assert.ok(e.message.length > 0);
      assert.doesNotMatch(e.message, /SECRET/);
      return true;
    }, text);
  }
});

test('only live type-1 items are logins, uid is the item index, data keeps everything', () => {
  const raw = {
    encrypted: false, folders: FOLDERS, unknownTop: { a: 1 },
    items: [card(), item(), item({ deletedDate: NEWER }), { type: 2, name: 'Note', notes: 'SECRET-n' }, item()],
  };
  const v = parseExport(JSON.stringify(raw));
  assert.deepEqual(v.logins.map((l) => l.uid), [1, 4]);
  assert.deepEqual(v.data, raw);
});

test('parsed logins have defaults, a trimmed username, a folder name and a change date', () => {
  const v = vaultOf([
    { type: 1, name: 'Bare', login: {} },
    item({ username: '  Bob  ', password: ' SECRET pw ', folderId: 'f2', revised: NEWER }),
    item({ revisionDate: null }),
  ]);
  const [bare, full, noRevision] = v.logins;
  for (const key of ['username', 'password', 'totp', 'notes', 'folder', 'changed']) {
    assert.equal(bare[key], '', key);
  }
  for (const key of ['uris', 'hosts', 'passkeys', 'fields', 'history']) assert.deepEqual(bare[key], [], key);
  for (const key of ['favorite', 'archived']) assert.equal(bare[key], false, key);
  assert.ok(!bare.reprompt);
  assert.equal(full.username, 'Bob');
  assert.equal(full.password, ' SECRET pw ', 'passwords are never trimmed');
  assert.equal(full.folder, 'Home');
  assert.equal(full.changed, NEWER);
  assert.equal(noRevision.changed, '2024-01-01T00:00:00.000Z');
});

// ---------- hostOf ----------

test('hostOf normalises case, www, scheme and default ports, and keeps other ports', () => {
  const cases = {
    'https://WWW.Example.COM/login?next=1': 'example.com',
    'example.com/path': 'example.com',
    'www.example.com': 'example.com',
    'https://example.com:443/': 'example.com',
    'http://example.com:80': 'example.com',
    'http://NAS.local:8080/x': 'nas.local:8080',
    'nas.local:8080': 'nas.local:8080',
    'https://192.168.1.10:8443': '192.168.1.10:8443',
    'android://aGFzaA-_x==@com.example.app/': 'app:com.example.app',
    'androidapp://com.example.app': 'app:com.example.app',
    '': '',
  };
  for (const [input, host] of Object.entries(cases)) assert.equal(hostOf(input), host, input);
});

test('hostOf never returns a login embedded in an address, even a malformed one', () => {
  assert.equal(hostOf('https://SECRETuser:SECRETpw@example.com/x'), 'example.com');
  for (const address of [
    'SECRETuser:SECRETpw@example.com',
    'https://SECRETuser:SECRETpw@exa mple.com',
    'http://SECRETuser:SECRETp@ss@example.com:99999999',
    'https://SECRETuser:SECRETpw/more@example.com',
    'https://SECRETuser:SECRET#pw@[bad',
    'SECRETuser@',
  ]) {
    assert.doesNotMatch(hostOf(address), /secret|@/i, address);
  }
});

// ---------- analyse ----------

test('same host and username (ignoring case) link even when passwords differ', () => {
  const v = vault(
    { uris: ['https://www.Site.test/a'], username: 'Bob', password: 'SECRET-1' },
    { uris: ['site.test'], username: 'bob ', password: 'SECRET-2' },
    { uris: ['site.test'], username: 'alice', password: 'SECRET-3' },
  );
  assert.deepEqual(groupsOf(v), [[0, 1]]);
});

test('items without an address link by name, and never to items that have one', () => {
  const v = vault(
    { name: 'Router ', uris: [] },
    { name: 'router', uris: [] },
    { name: 'router', uris: ['https://router.test'] },
    { name: 'Other', uris: [] },
  );
  assert.deepEqual(groupsOf(v), [[0, 1]]);
});

test('same password links subdomains of one main domain, also when one username is empty', () => {
  const v = vault(
    { uris: ['accounts.google.com'], password: 'SECRET-g' },
    { uris: ['google.com'], username: 'BOB', password: 'SECRET-g' },
    { uris: ['login.shop.co.uk'], password: 'SECRET-s' },
    { uris: ['shop.co.uk'], username: '', password: 'SECRET-s' },
  );
  assert.deepEqual(groupsOf(v), [[0, 1], [2, 3]]);
});

test('the same password does not link unrelated sites, other co.uk sites, IPs or users', () => {
  const nonLinks = {
    'unrelated sites': [{ uris: ['one.com'] }, { uris: ['two.com'] }],
    'different co.uk sites': [{ uris: ['a.co.uk'] }, { uris: ['b.co.uk'] }],
    'different IP addresses': [{ uris: ['192.168.1.10'] }, { uris: ['10.0.1.10'] }],
    'different usernames': [{ uris: ['a.site.test'] }, { uris: ['b.site.test'], username: 'alice' }],
    'password differs by case': [{ uris: ['a.site.test'] }, { uris: ['b.site.test'], password: 'secret-PW' }],
    'password differs by space': [{ uris: ['a.site.test'] }, { uris: ['b.site.test'], password: 'SECRET-pw ' }],
    'blank passwords': [{ uris: ['a.site.test'], password: '' }, { uris: ['b.site.test'], password: '' }],
  };
  for (const [label, options] of Object.entries(nonLinks)) {
    assert.deepEqual(groupsOf(vault(...options)), [], label);
  }
});

test('different ports are different hosts and neither copy is ever suggested for removal', () => {
  const differentPasswords = vault(
    { uris: ['http://nas.local:8080'], password: 'SECRET-1' },
    { uris: ['http://nas.local:9090'], password: 'SECRET-2' },
  );
  assert.deepEqual(groupsOf(differentPasswords), []);
  const samePassword = vault({ uris: ['http://nas.local:8080'] }, { uris: ['http://nas.local:9090'] });
  assert.deepEqual(suggested(samePassword), []);
});

test('links chain into disjoint groups with unique, stable ids', () => {
  const text = JSON.stringify({
    items: [
      item({ uris: ['accounts.google.com'], password: 'SECRET-p' }),
      item({ uris: ['other.test'], password: 'SECRET-p' }),
      item({ uris: ['google.com'], password: 'SECRET-p' }),
      item({ uris: ['google.com'], username: 'BOB', password: 'SECRET-q' }),
      item({ uris: ['other.test'], password: 'SECRET-r' }),
    ],
  });
  const v = parseExport(text);
  assert.deepEqual(groupsOf(v), [[0, 2, 3], [1, 4]]);
  const ids = analyse(v).map((g) => g.id);
  assert.equal(new Set(ids).size, 2);
  const shape = (groups) => groups.map((g) => [g.id, g.members.map((m) => m.uid)]);
  assert.deepEqual(shape(analyse(parseExport(text))), shape(analyse(v)));
});

test('kind is exact, possible or passwords', () => {
  const kind = (a, b) => onlyGroup(vault(a, b)).kind;
  assert.equal(kind({}, {}), 'exact');
  assert.equal(kind({ totp: 'SECRET-totp' }, { notes: 'SECRET-note' }), 'possible');
  assert.equal(kind({ uris: ['accounts.google.com'] }, { uris: ['google.com'] }), 'possible');
  assert.equal(kind({}, { password: 'SECRET-other' }), 'passwords');
});

test('members are ordered best keeper first', () => {
  const ladder = [
    ['passkey', { passkeys: [passkey(1)] }],
    ['authenticator', { totp: 'SECRET-totp' }],
    ['custom fields', { fields: [field('pin', 1)] }],
    ['notes', { notes: 'SECRET-note' }],
    ['history', { history: [old(1)] }],
    ['more hosts', { uris: ['https://site.test', 'https://two.test'] }],
    ['folder', { folderId: 'f1' }],
    ['recently changed', { revised: NEWER }],
  ];
  const everything = Object.assign({}, ...ladder.map(([, options]) => options));
  // The better item is always second, so index order cannot pass the test.
  const archived = vault({ ...everything, archivedDate: REV }, {});
  assert.equal(onlyGroup(archived).members[0].uid, 1, 'not archived beats everything');
  ladder.slice(0, -1).forEach(([label, better], i) => {
    const allWeaker = Object.assign({}, ...ladder.slice(i + 1).map(([, options]) => options));
    assert.equal(onlyGroup(vault(allWeaker, better)).members[0].uid, 1, label);
  });
  assert.equal(onlyGroup(vault({}, { revised: NEWER })).members[0].uid, 1, 'most recently changed');
});

// ---------- losses / targetFor ----------

function lossMap(removed, kept) {
  const [a, b] = vault(removed, kept).logins;
  return Object.fromEntries(losses(a, b).map((l) => [l.key, l.canCarry]));
}

test('losses: password, username, authenticator and passkeys carry only into an empty slot', () => {
  assert.deepEqual(lossMap({}, {}), {});

  assert.deepEqual(lossMap({ password: 'SECRET-a' }, { password: 'SECRET-b' }), { password: false });
  assert.deepEqual(lossMap({ password: 'SECRET-a' }, { password: '' }), { password: true });
  assert.deepEqual(lossMap({ password: '' }, { password: 'SECRET-b' }), {});

  assert.deepEqual(lossMap({ username: 'BOB' }, { username: 'bob' }), {});
  assert.deepEqual(lossMap({ username: 'alice' }, { username: 'bob' }), { username: false });
  assert.deepEqual(lossMap({ username: 'alice' }, { username: '' }), { username: true });
  assert.deepEqual(lossMap({ username: '' }, { username: 'bob' }), {});

  assert.deepEqual(lossMap({ totp: 'SECRET-a' }, { totp: 'SECRET-a' }), {});
  assert.deepEqual(lossMap({ totp: 'SECRET-a' }, { totp: 'SECRET-b' }), { totp: false });
  assert.deepEqual(lossMap({ totp: 'SECRET-a' }, {}), { totp: true });

  assert.deepEqual(lossMap({ passkeys: [passkey(1)] }, { passkeys: [passkey(1)] }), {});
  assert.deepEqual(lossMap({ passkeys: [passkey(1)] }, { passkeys: [passkey(2)] }), { passkeys: false });
  assert.deepEqual(lossMap({ passkeys: [passkey(1)] }, {}), { passkeys: true });
});

test('losses: notes, fields, history and addresses can always be carried', () => {
  assert.deepEqual(lossMap({ notes: 'SECRET-a' }, { notes: 'SECRET-b' }), { notes: true });
  assert.deepEqual(lossMap({ notes: 'SECRET-a' }, { notes: 'SECRET-a' }), {});

  const fields = [field('pin', 1)];
  assert.deepEqual(lossMap({ fields }, { fields: [field('pin', 1)] }), {});
  assert.deepEqual(lossMap({ fields }, { fields: [field('pin', 2)] }), { fields: true });

  assert.deepEqual(lossMap({ history: [old(1)] }, { history: [old(2)] }), { history: true });
  assert.deepEqual(lossMap({ history: [old(1)] }, { history: [old(2), old(1)] }), {});

  assert.deepEqual(lossMap({ uris: ['site.test', 'extra.test'] }, { uris: ['site.test'] }), { addresses: true });
  assert.deepEqual(lossMap({ uris: ['https://site.test/a'] }, { uris: ['http://www.site.test/b'] }), {});
  // match 0 is a real setting (not null), so it must not be treated as absent
  const matched = [{ uri: 'https://site.test', match: 0 }];
  assert.deepEqual(lossMap({ uris: matched }, {}), { addresses: true });
  assert.deepEqual(lossMap({ uris: matched }, { uris: matched }), {});
});

test('losses: favorite, reprompt, owner and folder', () => {
  assert.deepEqual(lossMap({ favorite: true }, {}), { favorite: true });
  assert.deepEqual(lossMap({}, { favorite: true }), {});
  assert.deepEqual(lossMap({ reprompt: 1 }, {}), { reprompt: true });
  assert.deepEqual(lossMap({}, { reprompt: 1 }), {});

  assert.deepEqual(lossMap({ organizationId: 'org-1' }, {}), { owner: false });
  assert.deepEqual(lossMap({}, { organizationId: 'org-1' }), { owner: false });
  assert.deepEqual(
    lossMap({ organizationId: 'o', collectionIds: ['c1'] }, { organizationId: 'o', collectionIds: ['c2'] }),
    { owner: false },
  );

  assert.deepEqual(lossMap({ folderId: 'f1' }, {}), { folder: true });
  assert.deepEqual(lossMap({ folderId: 'f1' }, { folderId: 'f2' }), {});
  assert.deepEqual(lossMap({}, { folderId: 'f1' }), {});
});

test('loss labels never contain secret values', () => {
  const everything = (n) => ({
    password: `SECRET-pw-${n}`, totp: `SECRET-totp-${n}`, passkeys: [passkey(n)], notes: `SECRET-note-${n}`,
    fields: [field('pin', n)], history: [old(n)], uris: [`https://bob:SECRET-inuri-${n}@h${n}.test/`],
  });
  const [a, b] = vault(everything(1), everything(2)).logins;
  const found = losses(a, b);
  const keys = found.map((l) => l.key);
  for (const key of ['password', 'totp', 'passkeys', 'notes', 'fields', 'history', 'addresses']) {
    assert.ok(keys.includes(key), key);
  }
  for (const { label } of found) {
    assert.equal(typeof label, 'string');
    assert.ok(label.length > 0);
    assert.doesNotMatch(label, /SECRET/i);
  }
});

test('targetFor prefers same password, then username, then host, then best keeper', () => {
  const [removed, samePw, sameUser, sameHost, best, plain] = vault(
    { username: 'alice', password: 'SECRET-mine' },
    { username: 'u1', password: 'SECRET-mine', uris: ['one.test'] },
    { username: 'alice', password: 'SECRET-2', uris: ['two.test'] },
    { username: 'u3', password: 'SECRET-3' },
    { username: 'u4', password: 'SECRET-4', uris: ['four.test'], passkeys: [passkey(1)] },
    { username: 'u5', password: 'SECRET-5', uris: ['five.test'] },
  ).logins;
  assert.equal(targetFor(removed, [best, sameHost, sameUser, samePw]).uid, samePw.uid);
  assert.equal(targetFor(removed, [best, sameHost, sameUser]).uid, sameUser.uid);
  assert.equal(targetFor(removed, [best, sameHost]).uid, sameHost.uid);
  assert.equal(targetFor(removed, [plain, best]).uid, best.uid);

  const [blank, otherBlank, named] = vault(
    { password: '' }, { password: '', username: 'zed', passkeys: [passkey(1)] }, { password: 'SECRET-x' },
  ).logins;
  assert.equal(targetFor(blank, [otherBlank, named]).uid, named.uid, 'an empty password is not a match');
});

// ---------- suggest ----------

test('of identical copies suggest keeps exactly the best keeper', () => {
  const v = vault({}, { username: 'BOB', revised: NEWER }, {});
  assert.deepEqual(suggested(v), [0, 2]);
  const nameOnly = vault({ uris: [] }, { uris: [] });
  assert.equal(suggested(nameOnly).length, 1);
});

test('suggest never removes the only copy of a password', () => {
  const v = vault({ password: 'SECRET-1' }, { password: 'SECRET-1' }, { password: 'SECRET-2' });
  onlyGroup(v);
  const remove = suggested(v);
  assert.equal(remove.length, 1);
  assert.ok([0, 1].includes(remove[0]), 'the only SECRET-2 copy must stay');
});

test('suggest removes nothing when something could not be kept', () => {
  const cases = {
    'different passwords': [{ password: 'SECRET-1' }, { password: 'SECRET-2' }],
    'different authenticators': [{ totp: 'SECRET-1' }, { totp: 'SECRET-2' }],
    'different passkeys': [{ passkeys: [passkey(1)] }, { passkeys: [passkey(2)] }],
    'different owners': [{ organizationId: 'org-1' }, {}],
    'no shared host': [{ uris: ['accounts.google.com'] }, { uris: ['google.com'] }],
    'one username empty': [{ username: '' }, {}],
    'no username and no password': [{ username: '', password: '' }, { username: '', password: '' }],
  };
  for (const [label, options] of Object.entries(cases)) {
    const v = vault(...options);
    onlyGroup(v);
    assert.deepEqual(suggested(v), [], label);
  }
});

test('suggest lists every carriable loss of a removed copy in carry', () => {
  const v = vault(
    { totp: 'SECRET-totp' },
    { notes: 'SECRET-note', uris: ['site.test', 'extra.test'], favorite: true },
  );
  const result = suggest(onlyGroup(v));
  assert.deepEqual(result.remove, [1]);
  assert.deepEqual([...result.carry[1]].sort(), ['addresses', 'favorite', 'notes']);
});

test('outcomes warns when two removed copies compete for one empty slot, and frees it when one is skipped', () => {
  const { logins } = vault({ passkeys: [passkey(1)] }, { totp: 'SECRET-totp-a' }, { totp: 'SECRET-totp-b' });
  const totp = (list) => list.map((o) => o.lost.find((l) => l.key === 'totp').canCarry);
  assert.deepEqual(totp(outcomes(logins, [1, 2])), [true, false]);
  assert.deepEqual(totp(outcomes(logins, [1, 2], (uid) => uid === 1)), [true, true]);
});

test('suggest does not lose a secret when two copies compete for one empty slot', () => {
  const totps = vault({ passkeys: [passkey(1)] }, { totp: 'SECRET-totp-a' }, { totp: 'SECRET-totp-b' });
  const afterTotp = JSON.stringify(applyDecisions(totps, decide(totps)).data);
  assert.match(afterTotp, /SECRET-totp-a/);
  assert.match(afterTotp, /SECRET-totp-b/);

  const keys = vault(
    {},
    { passkeys: [passkey('a')], archivedDate: REV },
    { passkeys: [passkey('b')], archivedDate: REV },
  );
  const afterKeys = JSON.stringify(applyDecisions(keys, decide(keys)).data);
  assert.match(afterKeys, /SECRET-pk-a/);
  assert.match(afterKeys, /SECRET-pk-b/);
});

// ---------- applyDecisions ----------

test('applyDecisions keeps order and everything untouched, and does not mutate the input', () => {
  const items = [
    card({ unknownItem: { x: [1] } }),
    item({ notes: 'SECRET-keep' }),
    item({ deletedDate: NEWER }),
    item({ notes: 'SECRET-gone', unknownItem: 1 }),
    item({ uris: ['solo.test'], unknownItem: 'stay', futureDate: REV }),
    { type: 2, name: 'Note', notes: 'SECRET-n', secureNote: { type: 0 } },
  ];
  items[4].login.unknownLogin = true;
  const v = vaultOf(items, { unknownTop: { v: 2 } });
  const before = structuredClone(v);
  const out = applyDecisions(v, [{ remove: [3], carry: { 3: ['notes'] }, members: [1, 3] }]);

  assert.deepEqual(v, before, 'input vault was mutated');
  assert.deepEqual(out.data.items.map((i) => i.id ?? i.name), [0, 1, 2, 4, 5].map((i) => items[i].id ?? items[i].name));
  for (const [outIndex, inIndex] of [[0, 0], [2, 2], [3, 4], [4, 5]]) {
    assert.deepEqual(out.data.items[outIndex], items[inIndex]);
  }
  assert.deepEqual(out.data.folders, FOLDERS);
  assert.deepEqual(out.data.unknownTop, { v: 2 });
  assert.deepEqual(uidsOf(out.removed), [3]);
  assert.deepEqual(uidsOf(out.edited), [1]);
});

test('carried notes, fields, history and addresses are appended without repeats', () => {
  const matched = { uri: 'https://site.test', match: 0 };
  const v = vault(
    { notes: 'SECRET-first', fields: [field('a', 1), field('b', 2)], history: [old(1)] },
    {
      notes: 'SECRET-second', fields: [field('b', 2), field('c', 3)], history: [old(1), old(2)],
      uris: ['https://site.test', 'https://extra.test', matched],
    },
  );
  const carry = { 1: ['notes', 'fields', 'history', 'addresses'] };
  const [target] = applyDecisions(v, [{ remove: [1], carry, members: [0, 1] }]).data.items;
  assert.equal(target.notes, 'SECRET-first\n\nSECRET-second');
  assert.deepEqual(target.fields, [field('a', 1), field('b', 2), field('c', 3)]);
  assert.deepEqual(target.passwordHistory, [old(1), old(2)]);
  assert.deepEqual(target.login.uris, ['https://site.test', 'https://extra.test', matched].map(uri));
});

test('carried values fill empty slots only, and only the listed keys are merged', () => {
  const donor = {
    username: 'donor', password: 'SECRET-donor', totp: 'SECRET-donor-totp', passkeys: [passkey('donor')],
    folderId: 'f1', favorite: true, reprompt: 1, notes: 'SECRET-donor-note',
    fields: [field('d', 1)], history: [old(1)],
  };
  const carry = {
    1: ['username', 'password', 'totp', 'passkeys', 'folder', 'favorite', 'reprompt', 'fields', 'history'],
  };
  const decision = { remove: [1], carry, members: [0, 1] };

  const empty = vault({ username: null, password: null }, donor);
  const [filled] = applyDecisions(empty, [decision]).data.items;
  assert.equal(filled.login.username, 'donor');
  assert.equal(filled.login.password, 'SECRET-donor');
  assert.equal(filled.login.totp, 'SECRET-donor-totp');
  assert.deepEqual(filled.login.fido2Credentials, [passkey('donor')]);
  assert.equal(filled.folderId, 'f1');
  assert.equal(filled.favorite, true);
  assert.equal(filled.reprompt, 1);
  assert.deepEqual(filled.fields, [field('d', 1)]);
  assert.deepEqual(filled.passwordHistory, [old(1)]);
  assert.ok(!filled.notes, 'notes were not in carry');

  const full = vault(
    { username: 'own', password: 'SECRET-own', totp: 'SECRET-own-totp', passkeys: [passkey('own')], folderId: 'f2' },
    donor,
  );
  const [kept] = applyDecisions(full, [decision]).data.items;
  assert.equal(kept.login.username, 'own');
  assert.equal(kept.login.password, 'SECRET-own');
  assert.equal(kept.login.totp, 'SECRET-own-totp');
  assert.deepEqual(kept.login.fido2Credentials, [passkey('own')]);
  assert.equal(kept.folderId, 'f2');

  const noCarry = vault({ password: null }, donor);
  const untouched = structuredClone(noCarry.data.items[0]);
  const out = applyDecisions(noCarry, [{ remove: [1], members: [0, 1] }]);
  assert.deepEqual(out.data.items, [untouched]);
});

test('when two removed copies compete for one empty slot the better keeper wins', () => {
  const v = vault(
    { passkeys: [passkey(1)] },
    { totp: 'SECRET-weaker' },
    { totp: 'SECRET-better', fields: [field('a', 1)] },
  );
  const carry = { 1: ['totp'], 2: ['totp'] };
  for (const remove of [[1, 2], [2, 1]]) {
    const out = applyDecisions(v, [{ remove, carry, members: [0, 1, 2] }]);
    assert.equal(out.data.items[0].login.totp, 'SECRET-better', `remove order ${remove}`);
  }
});

test('carried values go into the target chosen by targetFor', () => {
  const v = vault(
    { password: 'SECRET-other', passkeys: [passkey(1)] },
    { password: 'SECRET-mine' },
    { password: 'SECRET-mine', notes: 'SECRET-moved' },
  );
  const out = applyDecisions(v, [{ remove: [2], carry: { 2: ['notes'] }, members: [0, 1, 2] }]);
  assert.ok(!out.data.items[0].notes);
  assert.equal(out.data.items[1].notes, 'SECRET-moved');
});

test('applyDecisions rejects non-logins and decisions that leave no member', () => {
  const v = vaultOf([item(), card(), item({ deletedDate: NEWER }), item()]);
  for (const [label, decision] of Object.entries({
    card: { remove: [1], members: [0, 1] },
    trashed: { remove: [2], members: [0, 2] },
    'out of range': { remove: [99], members: [0, 99] },
    'all members': { remove: [0, 3], members: [0, 3] },
  })) {
    assert.throws(() => applyDecisions(v, [decision]), VaultError, label);
  }
});

// ---------- buildPlan / makeScript / makeChecklist ----------

test('buildPlan automates only plain removals of personal items with a UUID', () => {
  const v = vault(
    {},
    { id: uuid(1) },
    { id: 'not-a-uuid"; SECRET-inject' },
    { id: uuid(3), organizationId: 'org-1' },
    { id: uuid(4), notes: 'SECRET-note' },
    { id: null },
  );
  const plan = buildPlan(v, [{ remove: [1, 2, 3, 4, 5], carry: { 4: ['notes'] }, members: [0, 1, 2, 3, 4, 5] }]);
  assert.deepEqual(plan.automatic, [{ id: uuid(1), changed: REV }]);
  assert.deepEqual(plan.manual.map((m) => m.removed.uid).sort(), [2, 3, 4, 5]);
  for (const entry of plan.manual) {
    assert.equal(entry.target.uid, 0);
    assert.ok(entry.reason, 'a manual removal says why');
  }
  assert.ok(plan.manual.find((m) => m.removed.uid === 4).carry.includes('notes'));
});

test('the script lists only UUIDs and dates, trashes rather than deletes, and needs -Apply', () => {
  const marked = {
    name: 'SECRET-name', username: 'SECRET-user', totp: 'SECRET-totp', notes: 'SECRET-note',
    uris: ['https://zz-private-host.test'],
  };
  const v = vault(
    { ...marked, id: uuid(10) },
    { ...marked, id: uuid(11), revised: NEWER },
    { ...marked, id: uuid(12) },
    { ...marked, id: uuid(13), revised: "2026-01-01'; SECRET-inject #" },
  );
  const plan = buildPlan(v, [{ remove: [1, 2, 3], members: [0, 1, 2, 3] }]);
  const script = makeScript(plan.automatic);
  for (const expected of [uuid(11), NEWER, uuid(12), REV]) assert.ok(script.includes(expected), expected);
  assert.ok(!script.includes(uuid(10)), 'the kept item is not listed');
  assert.doesNotMatch(script, /SECRET|zz-private-host/);
  assert.match(script, /delete['",\s]+item/i);
  assert.doesNotMatch(script, /--permanent/);
  assert.doesNotMatch(script, /delete[^\n]*\s-p\b/i);
  assert.match(script, /\[switch\]\s*\$Apply\b/i);
  assert.doesNotMatch(script, /\$Apply\s*=\s*\$true/i);
});

test('the checklist names what to handle but contains no secret values', () => {
  const v = vault(
    { name: 'Kept Entry', username: '', password: '' },
    {
      name: 'Doomed Entry', username: 'doomed-user', password: 'SECRET-pw', totp: 'SECRET-totp',
      passkeys: [passkey(1)], notes: 'SECRET-note', fields: [field('pin', 1)], history: [old(1)],
      uris: ['https://bob:SECRET-inuri@doomed.test/path'],
    },
    { name: 'Shared Entry', organizationId: 'org-1', password: 'SECRET-org', notes: 'SECRET-orgnote' },
  );
  const carry = { 1: ['username', 'password', 'totp', 'passkeys', 'notes', 'fields', 'history', 'addresses'] };
  const plan = buildPlan(v, [{ remove: [1, 2], carry, members: [0, 1, 2] }]);
  assert.equal(plan.manual.length, 2);
  const text = makeChecklist(plan);
  for (const expected of ['Doomed Entry', 'doomed-user', 'doomed.test', 'Shared Entry']) {
    assert.ok(text.includes(expected), expected);
  }
  assert.doesNotMatch(text, /SECRET/);
});

// ---------- property: suggestions never lose data ----------

// --- generator start ---
function random(seed) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// The expected host of every generated address, so the oracle does not rely on hostOf.
const HOSTS = new Map([
  ['https://example.com/login', 'example.com'],
  ['http://www.Example.com', 'example.com'],
  ['accounts.example.com', 'accounts.example.com'],
  ['https://nas.local:8080', 'nas.local:8080'],
  ['https://other.test', 'other.test'],
  ['androidapp://com.example.app', 'app:com.example.app'],
]);

function randomItems(seed) {
  const r = random(seed);
  const pick = (list) => list[Math.floor(r() * list.length)];
  const mostly = (usual, p, others) => (r() < p ? usual : pick(others));
  const addresses = [...HOSTS.keys()];
  const count = 2 + Math.floor(r() * 9);
  return Array.from({ length: count }, (_, i) => {
    if (r() < 0.05) return { id: uuid(i), type: 3, name: 'Card', card: { number: 'SECRET-card' } };
    const size = mostly(1, 0.7, [0, 2, 3]);
    return item({
      id: uuid(i),
      name: mostly('Site', 0.8, ['site ', 'Other']),
      username: mostly('bob', 0.7, ['Bob', ' bob ', 'alice', '']),
      password: mostly('SECRET-pw1', 0.7, ['SECRET-pw2', 'SECRET-PW1', 'SECRET-pw1 ', '']),
      uris: Array.from({ length: size }, () => ({
        uri: mostly(addresses[0], 0.6, addresses), match: mostly(null, 0.9, [0, 3]),
      })),
      totp: mostly(null, 0.8, ['SECRET-totp-a', 'SECRET-totp-b', 'SECRET-totp-c']),
      passkeys: mostly([], 0.88, [[passkey('a')], [passkey('b')]]),
      notes: mostly(null, 0.8, ['SECRET-note-a;', 'SECRET-note-b;', 'SECRET-note-c;']),
      fields: mostly(undefined, 0.85, [[field('pin', 1)], [field('pin', 2)]]),
      history: mostly(undefined, 0.85, [[old(1)], [old(2)]]),
      favorite: r() < 0.1,
      reprompt: mostly(0, 0.9, [1]),
      folderId: mostly(null, 0.8, ['f1', 'f2']),
      organizationId: mostly(null, 0.92, ['org-1']),
      archivedDate: mostly(null, 0.9, [REV]),
      deletedDate: mostly(null, 0.93, [REV]),
      revised: pick([REV, NEWER]),
    });
  });
}
// --- generator end ---

const isLive = (i) => i.type === 1 && !i.deletedDate;

/** Everything a person could not get back if it vanished (notes are checked separately). */
function facts(items) {
  const found = new Set();
  for (const i of items.filter(isLive)) {
    const login = i.login;
    const user = (login.username ?? '').trim().toLowerCase();
    const sites = login.uris?.length
      ? login.uris.map((u) => HOSTS.get(u.uri))
      : [`name:${i.name.trim().toLowerCase()}`];
    for (const site of sites) found.add(JSON.stringify(['login', site, user, login.password ?? '']));
    for (const u of login.uris ?? []) {
      if (u.match != null) found.add(JSON.stringify(['match', HOSTS.get(u.uri), u.match]));
    }
    if (login.totp) found.add(`totp ${login.totp}`);
    for (const key of login.fido2Credentials ?? []) found.add(`passkey ${key.credentialId}`);
    for (const f of i.fields ?? []) found.add(`field ${JSON.stringify(f)}`);
    for (const h of i.passwordHistory ?? []) found.add(`history ${JSON.stringify(h)}`);
  }
  return found;
}

test('applying every suggestion on random vaults loses no data', () => {
  let removedTotal = 0;
  const carried = new Set();
  for (let seed = 1; seed <= 500; seed++) {
    const items = randomItems(seed);
    const v = vaultOf(items);
    const decisions = decide(v);
    const members = decisions.flatMap((d) => d.members);
    assert.equal(new Set(members).size, members.length, `seed ${seed}: groups overlap`);

    const out = applyDecisions(v, decisions);
    const after = facts(out.data.items);
    assert.deepEqual([...facts(items)].filter((f) => !after.has(f)), [], `seed ${seed}: data lost`);
    const notes = out.data.items.filter(isLive).map((i) => i.notes ?? '');
    for (const i of items.filter((x) => isLive(x) && x.notes)) {
      assert.ok(notes.some((n) => n.includes(i.notes)), `seed ${seed}: note lost ${i.notes}`);
    }
    assert.equal(out.data.items.length + out.removed.length, items.length, `seed ${seed}: count`);
    assert.deepEqual(uidsOf(out.removed), decisions.flatMap((d) => d.remove).sort((a, b) => a - b));
    assert.deepEqual(
      out.data.items.filter((i) => !isLive(i)), items.filter((i) => !isLive(i)), `seed ${seed}: non-logins`,
    );

    removedTotal += out.removed.length;
    for (const d of decisions) Object.values(d.carry).flat().forEach((key) => carried.add(key));
  }
  // Guards against passing because nothing was ever removed or carried.
  assert.ok(removedTotal > 100, `only ${removedTotal} removals`);
  for (const key of ['addresses', 'notes', 'totp']) assert.ok(carried.has(key), `never carried ${key}`);
});

// ---------- buildPlan: copying website addresses with the script ----------

const KEPT_REV = '2026-02-03T04:05:06Z'; // no milliseconds, so the full ISO form is visible
const KEPT_ISO = '2026-02-03T04:05:06.000Z';
const GONE_REV = '2026-03-04T05:06:07.5Z';
const GONE_ISO = '2026-03-04T05:06:07.500Z';
const SITE = 'https://site.test';
const EXTRA = 'https://extra.test/SECRET-path';

/** Login 1 is removed, login 0 stays. The removed one has one address that the kept one lacks. */
function copyCase({ kept = {}, removed = {}, carry = ['addresses'] } = {}) {
  const v = vault(
    { id: uuid(201), revised: KEPT_REV, ...kept },
    { id: uuid(202), revised: GONE_REV, uris: [SITE, EXTRA], ...removed },
  );
  return buildPlan(v, [{ remove: [1], carry: { 1: carry }, members: [0, 1] }]);
}
const oneCopy = (uris = [1], total = 2) => [
  { id: uuid(201), changed: KEPT_ISO, from: [{ id: uuid(202), changed: GONE_ISO, uris, total }] },
];
const removedUids = (entries) => entries.map((e) => e.removed.uid).sort((a, b) => a - b);

test('buildPlan lets the script copy when only website addresses are carried', () => {
  const plan = copyCase();
  assert.deepEqual(plan.copies, oneCopy());
  assert.deepEqual(plan.automatic, []);
  assert.deepEqual(plan.manual, []);
  assert.equal(plan.scripted.length, 1);
  const [entry] = plan.scripted;
  assert.equal(entry.removed.uid, 1);
  assert.equal(entry.target.uid, 0);
  assert.ok(entry.carry.includes('addresses'), 'a checklist-only user must be told to copy the address');
});

test('buildPlan treats an address whose match setting the kept login lacks as one to copy', () => {
  const plan = copyCase({ removed: { uris: [{ uri: SITE, match: 0 }] } });
  assert.deepEqual(plan.copies, oneCopy([0], 1));
});

test('copy positions point into the raw address list, blank entries included', () => {
  const plan = copyCase({
    removed: {
      uris: [
        { uri: '', match: null }, { uri: SITE, match: null }, { uri: null, match: null },
        { uri: EXTRA, match: null }, { match: null }, { uri: 'https://more.test', match: null },
      ],
    },
  });
  assert.equal(plan.copies.length, 1);
  const [from] = plan.copies[0].from;
  assert.deepEqual([...from.uris].sort((a, b) => a - b), [3, 5]);
  assert.equal(from.total, 6);
});

test('an archived login can be removed after its address is copied', () => {
  // Only the kept login must not be archived: it is the one that gets edited.
  assert.deepEqual(copyCase({ removed: { archivedDate: REV } }).copies, oneCopy());
});

test('buildPlan leaves every other carried removal to be done by hand', () => {
  assert.deepEqual(copyCase().copies, oneCopy(), 'control: the unchanged case is scripted');
  const plus = (key, removed) => ({ removed, carry: ['addresses', key] });
  const cases = {
    'notes are carried too': plus('notes', { notes: 'SECRET-note' }),
    'custom fields are carried too': plus('fields', { fields: [field('pin', 1)] }),
    'the authenticator is carried too': plus('totp', { totp: 'SECRET-totp' }),
    'the folder is carried too': plus('folder', { folderId: 'f1' }),
    'the favourite mark is carried too': plus('favorite', { favorite: true }),
    'removed login has no ID': { removed: { id: null } },
    'removed login has no UUID': { removed: { id: 'not-a-uuid"; SECRET' } },
    'kept login has no ID': { kept: { id: null } },
    'kept login has no UUID': { kept: { id: 'not-a-uuid"; SECRET' } },
    'removed login has no valid date': { removed: { revised: 'SECRET-never' } },
    'kept login has no valid date': { kept: { revised: 'SECRET-never' } },
    'removed login is in an organization': { removed: { organizationId: 'org-1' } },
    'kept login is in an organization': { kept: { organizationId: 'org-1' } },
    'both are in the same organization': {
      kept: { organizationId: 'org-1', collectionIds: ['c1'] },
      removed: { organizationId: 'org-1', collectionIds: ['c1'] },
    },
    'kept login has a passkey': { kept: { passkeys: [passkey(1)] } },
    'kept login is archived': { kept: { archivedDate: REV } },
  };
  for (const [label, options] of Object.entries(cases)) {
    const plan = copyCase(options);
    assert.deepEqual(plan.copies, [], label);
    assert.deepEqual(plan.automatic, [], label);
    assert.deepEqual(plan.scripted, [], label);
    assert.deepEqual(removedUids(plan.manual), [1], label);
    assert.ok(plan.manual[0].carry.includes('addresses'), label);
    assert.ok(plan.manual[0].reason, `${label}: a manual removal says why`);
  }
});

test('an address the user chose not to copy does not turn into a copy', () => {
  const plan = copyCase({ carry: [] });
  assert.deepEqual(plan.copies, []);
  assert.deepEqual(plan.automatic, [{ id: uuid(202), changed: GONE_ISO }]);
  assert.deepEqual(removedUids(plan.scripted), [1]);
});

test('each kept login has one copy entry, holding all its removals', () => {
  const v = vault(
    { id: uuid(211) },
    { id: uuid(212), uris: [SITE, 'https://a.test'] },
    { id: uuid(213), uris: ['https://b.test', SITE] },
    { id: uuid(214), uris: ['https://other.test'], username: 'alice' },
    { id: uuid(215), uris: ['https://other.test', 'https://c.test'], username: 'alice' },
  );
  const plan = buildPlan(v, [
    { remove: [1, 2], carry: { 1: ['addresses'], 2: ['addresses'] }, members: [0, 1, 2] },
    { remove: [4], carry: { 4: ['addresses'] }, members: [3, 4] },
  ]);
  const shape = plan.copies
    .map((c) => [c.id, c.from.map((f) => [f.id, f.uris, f.total]).sort()])
    .sort();
  assert.deepEqual(shape, [
    [uuid(211), [[uuid(212), [1], 2], [uuid(213), [0], 2]]],
    [uuid(214), [[uuid(215), [1], 2]]],
  ]);
  assert.deepEqual(plan.automatic, []);
  assert.deepEqual(plan.manual, []);
  assert.deepEqual(removedUids(plan.scripted), [1, 2, 4]);
});

test('two removals with the same new address list it once, and both wait for the copy', () => {
  // The note makes login 0 the best keeper although the others have more addresses.
  const v = vault(
    { id: uuid(221), notes: 'SECRET-note' },
    { id: uuid(222), uris: [SITE, EXTRA] },
    { id: uuid(223), uris: [EXTRA, SITE] },
  );
  const fromSuggest = suggest(onlyGroup(v));
  assert.deepEqual([...fromSuggest.remove].sort(), [1, 2], 'fixture: both copies are suggested');
  assert.deepEqual(Object.values(fromSuggest.carry), [['addresses']], 'fixture: only the first carries it');
  const decisions = {
    'as suggested': { ...fromSuggest, members: [0, 1, 2] },
    'carried by both': { remove: [1, 2], carry: { 1: ['addresses'], 2: ['addresses'] }, members: [0, 1, 2] },
  };
  for (const [label, decision] of Object.entries(decisions)) {
    const plan = buildPlan(v, [decision]);
    assert.equal(plan.copies.length, 1, label);
    const { from } = plan.copies[0];
    assert.deepEqual(from.map((f) => f.id).sort(), [uuid(222), uuid(223)], label);
    assert.equal(from.flatMap((f) => f.uris).length, 1, `${label}: listed once`);
    const [lister] = from.filter((f) => f.uris.length);
    assert.deepEqual(lister.uris, lister.id === uuid(222) ? [1] : [0], label);
    assert.deepEqual(from.map((f) => f.total), [2, 2], label);
    assert.deepEqual(plan.automatic, [], label);
    assert.deepEqual(plan.manual, [], label);
  }
});

test('a scripted removal does not count on an address that only a manual removal would copy', () => {
  const v = vault(
    { id: uuid(231) },
    { id: uuid(232), uris: [SITE, EXTRA], notes: 'SECRET-note' },
    { id: uuid(233), uris: [SITE, EXTRA] },
  );
  const carry = { 1: ['addresses', 'notes'], 2: ['addresses'] };
  const plan = buildPlan(v, [{ remove: [1, 2], carry, members: [0, 1, 2] }]);
  assert.deepEqual(removedUids(plan.manual), [1]);
  assert.deepEqual(plan.copies.map((c) => c.from), [[{ id: uuid(233), changed: REV, uris: [1], total: 2 }]]);
});

test('every removal is in exactly one place, and the listed addresses cover every scripted copy', () => {
  const seen = { automatic: 0, copied: 0, manual: 0 };
  for (let seed = 1; seed <= 500; seed++) {
    const items = randomItems(seed);
    const v = vaultOf(items);
    const decisions = decide(v);
    const plan = buildPlan(v, decisions);
    const removed = decisions.flatMap((d) => d.remove).sort((a, b) => a - b);
    const carried = Object.assign({}, ...decisions.map((d) => d.carry));
    const uidOf = new Map(items.map((i, uid) => [i.id, uid]));

    const automatic = plan.automatic.map((a) => uidOf.get(a.id));
    const froms = plan.copies.flatMap((c) => c.from);
    const copied = froms.map((f) => uidOf.get(f.id));
    const manual = plan.manual.map((m) => m.removed.uid);
    assert.deepEqual([...automatic, ...copied, ...manual].sort((a, b) => a - b), removed, `seed ${seed}`);
    assert.deepEqual(removedUids(plan.scripted), [...automatic, ...copied].sort((a, b) => a - b), `seed ${seed}`);
    assert.equal(new Set(plan.copies.map((c) => c.id)).size, plan.copies.length, `seed ${seed}: kept once`);
    for (const uid of automatic) assert.ok(!carried[uid]?.length, `seed ${seed}: ${uid} carries something`);

    for (const copy of plan.copies) {
      const kept = items[uidOf.get(copy.id)];
      assert.ok(!removed.includes(uidOf.get(copy.id)), `seed ${seed}: edits a removed login`);
      assert.equal(kept.organizationId, null, `seed ${seed}`);
      assert.equal(kept.archivedDate, null, `seed ${seed}`);
      assert.deepEqual(kept.login.fido2Credentials, [], `seed ${seed}`);
      const added = copy.from.flatMap((f) => f.uris.map((i) => items[uidOf.get(f.id)].login.uris[i]));
      const after = [...kept.login.uris, ...added];
      for (const from of copy.from) {
        const item = items[uidOf.get(from.id)];
        assert.equal(item.organizationId, null, `seed ${seed}`);
        assert.ok((carried[uidOf.get(from.id)] ?? []).every((key) => key === 'addresses'), `seed ${seed}`);
        assert.equal(from.total, item.login.uris.length, `seed ${seed}: total`);
        for (const u of item.login.uris) {
          const covered = u.match == null
            ? after.some((a) => HOSTS.get(a.uri) === HOSTS.get(u.uri))
            : after.some((a) => a.uri === u.uri && a.match === u.match);
          assert.ok(covered, `seed ${seed}: ${u.uri} (match ${u.match}) would be lost`);
        }
      }
    }
    seen.automatic += automatic.length;
    seen.copied += copied.length;
    seen.manual += manual.length;
  }
  for (const [place, n] of Object.entries(seen)) assert.ok(n > 20, `only ${n} ${place} removals`);
});

// ---------- makeScript with copies ----------

const scriptInput = () => ({
  automatic: [{ id: uuid(301), changed: REV }],
  copies: [{ id: uuid(302), changed: NEWER, from: [{ id: uuid(303), changed: REV, uris: [0, 2], total: 3 }] }],
});

test('makeScript rejects anything that is not a UUID, date or small non-negative integer', () => {
  const good = scriptInput();
  const script = makeScript(good.automatic, good.copies);
  for (const id of [uuid(301), uuid(302), uuid(303)]) assert.ok(script.includes(id), `control: ${id}`);

  const evil = '0\'; Remove-Item SECRET #';
  const spoil = {
    'automatic id': (p) => { p.automatic[0].id = evil; },
    'automatic date': (p) => { p.automatic[0].changed = `${REV}${evil}`; },
    'kept id': (p) => { p.copies[0].id = evil; },
    'kept id with a second line': (p) => { p.copies[0].id = `${uuid(302)}\n${evil}`; },
    'kept date': (p) => { p.copies[0].changed = evil; },
    'from id': (p) => { p.copies[0].from[0].id = evil; },
    'from date': (p) => { p.copies[0].from[0].changed = `${REV}${evil}`; },
    'position as code': (p) => { p.copies[0].from[0].uris = [evil]; },
    'negative position': (p) => { p.copies[0].from[0].uris = [-1]; },
    'fractional position': (p) => { p.copies[0].from[0].uris = [1.5]; },
    'NaN position': (p) => { p.copies[0].from[0].uris = [NaN]; },
    'huge position': (p) => { p.copies[0].from[0].uris = [1e21]; },
    'null position': (p) => { p.copies[0].from[0].uris = [null]; },
    'positions not a list': (p) => { p.copies[0].from[0].uris = evil; },
    'total as code': (p) => { p.copies[0].from[0].total = evil; },
    'negative total': (p) => { p.copies[0].from[0].total = -1; },
    'fractional total': (p) => { p.copies[0].from[0].total = 2.5; },
    'huge total': (p) => { p.copies[0].from[0].total = 1e21; },
    'no total': (p) => { delete p.copies[0].from[0].total; },
  };
  const accepted = Object.entries(spoil).flatMap(([label, change]) => {
    const input = scriptInput();
    change(input);
    try {
      makeScript(input.automatic, input.copies);
      return [`${label}: accepted`];
    } catch (e) {
      return e instanceof VaultError ? [] : [`${label}: ${e.name} instead of VaultError`];
    }
  });
  assert.deepEqual(accepted, []);
});

test('a script with copies needs PowerShell 7 and holds no names, addresses or secrets', () => {
  const marked = {
    name: 'SECRET-name', username: 'SECRET-user', password: 'SECRET-pw', totp: 'SECRET-totp', notes: 'SECRET-note',
    fields: [field('SECRET-fieldname', 1)],
  };
  const v = vault(
    { ...marked, id: uuid(311), uris: ['https://zz-private-host.test'] },
    { ...marked, id: uuid(312), uris: ['https://zz-private-host.test', 'https://zz-other-host.test/SECRET'] },
  );
  const plan = buildPlan(v, [{ remove: [1], carry: { 1: ['addresses'] }, members: [0, 1] }]);
  assert.equal(plan.copies.length, 1, 'fixture must need a copy');
  const script = makeScript(plan.automatic, plan.copies);
  for (const id of [uuid(311), uuid(312)]) assert.ok(script.includes(id), id);
  assert.doesNotMatch(script, /SECRET|zz-private|zz-other/);
  assert.match(script, /^#Requires -Version 7\.0\s*$/m);
  assert.match(script, /\[switch\]\s*\$Apply\b/i);
  assert.doesNotMatch(script, /--permanent/);
  // Delete-only scripts must stay usable in Windows PowerShell 5.1.
  assert.doesNotMatch(makeScript([{ id: uuid(312), changed: REV }]), /#Requires -Version 7/i);
});

test('the checklist can be made for people who do the copies by hand, without secrets', () => {
  const v = vault(
    { id: uuid(321), name: 'Kept Entry' },
    { id: uuid(322), name: 'Doomed Entry', uris: [SITE, EXTRA] },
  );
  const plan = buildPlan(v, [{ remove: [1], carry: { 1: ['addresses'] }, members: [0, 1] }]);
  assert.doesNotMatch(makeChecklist(plan), /SECRET/);
  const byHand = makeChecklist({ automatic: [], copies: [], manual: [...plan.manual, ...plan.scripted] });
  for (const expected of ['Kept Entry', 'Doomed Entry']) assert.ok(byHand.includes(expected), expected);
  assert.match(byHand, /copy[^\n]*address/i);
  assert.doesNotMatch(byHand, /SECRET/);
});
