import {
  VaultError, analyse, applyDecisions, buildPlan, makeChecklist, makeScript, outcomes, parseExport, suggest,
} from "./core.js";

const KINDS = {
  exact: { tab: "Exact copies", empty: "No exact copies left to review." },
  passwords: { tab: "Different passwords", empty: "No entries with different passwords left to review.", keepsDecided: true },
  possible: { tab: "Possible duplicates", empty: "No possible duplicates left to review.", keepsDecided: true },
  done: { tab: "Decided", empty: "Nothing decided yet." },
};

const main = document.querySelector("main");
const live = document.querySelector("#live");
let state = null; // null means no file is open
let view = "review";
let narrowDetail = false;

// ---------- small helpers ----------

/** Builds an element. Text always goes in as text nodes, never as HTML. */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === false || value == null) continue;
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (name in el && typeof value === "boolean") el[name] = value;
    else el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...children.flat(3).filter((c) => c != null && c !== false));
  return el;
}

const count = (n, one, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const say = (text) => { live.textContent = text; };
const title = (x) => x.name.trim() || x.hosts[0] || "(no name)";
const day = (iso) => (Number.isNaN(Date.parse(iso)) ? "" : new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }));
const hostText = (x) => x.hosts.map((host) => host.replace(/^app:/, "app ")).join(", ");

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  state.saved = true;
  say(`${name} downloaded.`);
}

// ---------- state ----------

function open(text, fileName) {
  try {
    const vault = parseExport(text);
    const groups = analyse(vault);
    const drafts = new Map(groups.map((g) => [g.id, { remove: new Set(suggest(g).remove), skip: new Set() }]));
    state = { vault, fileName, groups, drafts, done: new Map(), undo: [], tab: "exact", query: "", current: null, revealed: false, saved: true };
    state.tab = ["exact", "passwords", "possible"].find((k) => pending(k).length) ?? "exact";
    state.current = visible()[0]?.id ?? null;
    view = "review";
    narrowDetail = false;
    render();
    main.querySelector("h1")?.focus();
  } catch (error) {
    if (!(error instanceof VaultError)) throw error;
    renderStart(error.message);
  }
}

const pending = (kind) => state.groups.filter((g) => g.kind === kind && !state.done.has(g.id));
const inTab = (tab) => {
  if (tab === "done") return state.groups.filter((g) => state.done.has(g.id));
  return KINDS[tab].keepsDecided ? state.groups.filter((g) => g.kind === tab) : pending(tab);
};
const undecided = (groups) => groups.filter((g) => !state.done.has(g.id));
/** The group to open first: the next one to decide, or simply the first in the Decided tab. */
const firstOf = (groups) => (state.tab === "done" ? groups : undecided(groups))[0]?.id ?? null;

function visible() {
  const words = state.query.toLowerCase().split(/\s+/).filter(Boolean);
  return inTab(state.tab).filter((g) => {
    const text = g.members.map((x) => `${x.name} ${x.username} ${x.hosts.join(" ")}`).join(" ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

/** Everything that follows from a draft: who stays, what merges where, what is lost. */
function outcome(group, draft = state.drafts.get(group.id)) {
  const kept = group.members.filter((x) => !draft.remove.has(x.uid));
  const removed = outcomes(group.members, [...draft.remove], (uid, key) => draft.skip.has(`${uid}:${key}`));
  return { kept, removed: removed.map(({ removed: login, ...rest }) => ({ login, ...rest })) };
}

function decisionOf(group) {
  const { removed } = outcome(group);
  return {
    members: group.members.map((x) => x.uid),
    remove: removed.map((r) => r.login.uid),
    carry: Object.fromEntries(removed.filter((r) => r.carry.length).map((r) => [r.login.uid, r.carry])),
  };
}

const decisions = () => [...state.done.values()];

function remember(ids) {
  state.undo.push(ids.map((id) => {
    const draft = state.drafts.get(id);
    return { id, done: state.done.get(id), draft: { remove: new Set(draft.remove), skip: new Set(draft.skip) } };
  }));
  state.saved = false;
}

function decide(groups, message) {
  const before = visible();
  const index = before.findIndex((g) => g.id === state.current);
  remember(groups.map((g) => g.id));
  for (const g of groups) state.done.set(g.id, decisionOf(g));
  const after = undecided(visible());
  const next = before.slice(index + 1).find((g) => after.includes(g)) ?? after[0];
  state.current = next?.id ?? null;
  say(message);
  render();
  focusReview();
}

function undo() {
  const step = state?.undo.pop();
  if (!step) return;
  for (const { id, done, draft } of step) {
    done ? state.done.set(id, done) : state.done.delete(id);
    state.drafts.set(id, draft);
  }
  const group = state.groups.find((g) => g.id === step[0].id);
  view = "review";
  state.query = "";
  state.tab = state.done.has(group.id) && !KINDS[group.kind].keepsDecided ? "done" : group.kind;
  state.current = group.id;
  state.saved = false;
  say("Undone.");
  render();
  showCurrentRow();
}

function reopen(group) {
  remember([group.id]);
  state.done.delete(group.id);
  state.tab = group.kind;
  say("Moved back to review.");
  render();
  focusReview();
}

const showCurrentRow = () => main.querySelector(".row[aria-current]")?.scrollIntoView({ block: "nearest" });

function focusReview() {
  showCurrentRow();
  const heading = main.querySelector("#detail h2");
  (heading?.checkVisibility() ? heading : main.querySelector("h1")).focus({ preventScroll: true });
}

// ---------- rendering ----------

function render() {
  if (!state) return renderStart();
  const focused = document.activeElement?.getAttribute("data-key");
  // Redrawing replaces every element, so note how far each part was scrolled. A different group starts at the top.
  const scrolled = [".list", "#detail[data-group]", "#detail[data-group] .table-wrap"].map((selector) => {
    const el = main.querySelector(selector);
    return el && { selector, group: el.closest("#detail")?.dataset.group, top: el.scrollTop, left: el.scrollLeft };
  });
  const caret = document.activeElement?.selectionStart;
  main.className = view === "finish" ? "finish" : `review${narrowDetail ? " show-detail" : ""}`;
  main.replaceChildren(...(view === "finish" ? [topBar(), finishView()] : [topBar(), h("div", { class: "columns" }, listPane(), detailPane())]));
  for (const { selector, group, top, left } of scrolled.filter(Boolean)) {
    const el = main.querySelector(selector);
    if (el && el.closest("#detail")?.dataset.group === group) Object.assign(el, { scrollTop: top, scrollLeft: left });
  }
  if (focused) {
    const el = main.querySelector(`[data-key="${CSS.escape(focused)}"]`);
    el?.focus({ preventScroll: true });
    if (el?.type === "search") el.setSelectionRange(caret, caret);
  }
}

function renderStart(error) {
  state = null;
  main.className = "start";
  const input = h("input", { type: "file", id: "file", accept: ".json,application/json", class: "visually-hidden", onchange: () => read(input.files[0]) });
  main.replaceChildren(
    h("div", { class: "intro" },
      h("h1", { tabindex: "-1" }, "Clean up duplicate logins"),
      h("p", { class: "lead" }, "Open a Bitwarden export, review the duplicates, and take away a list of what to delete. Your vault isn't touched until you apply that yourself."),
      h("label", { class: "drop", for: "file" },
        input,
        h("strong", {}, "Drop your export here"),
        h("span", {}, "or choose a plain .json file")),
      error && h("p", { class: "error", role: "alert" }, error),
      h("button", { type: "button", class: "quiet", onclick: () => open(JSON.stringify(sampleVault()), "Made-up vault") }, "Try it with a made-up vault"),
    ),
    h("div", { class: "facts" },
      h("section", {}, h("h2", {}, "Where your passwords go"),
        h("p", {}, "Nowhere. This page is one file with no outside code. Its security policy blocks network requests, and it saves nothing. You can disconnect from the internet before opening your export.")),
      h("section", {}, h("h2", {}, "Getting the export"),
        h("p", {}, "In the Bitwarden web vault, open Tools, then Export. Make an encrypted export first as a backup, then a second one as plain .json for this page.")),
      h("section", {}, h("h2", {}, "Afterwards"),
        h("p", {}, "The plain export holds every password in readable form. Delete it with Shift+Delete as soon as you're done."))),
  );
  if (error) say(error);
}

function topBar() {
  const total = state.groups.length;
  const done = state.done.size;
  return h("header", { class: "bar" },
    h("div", { class: "file" },
      h("h1", { tabindex: "-1" }, view === "finish" ? "Save your changes" : "Review duplicates"),
      h("p", {}, `${state.fileName}, ${count(state.vault.logins.length, "login")}`)),
    total > 0 && h("div", { class: "progress" },
      h("progress", { max: total, value: done, "aria-label": "Groups decided" }),
      h("span", {}, `${done} of ${total} decided`)),
    h("div", { class: "actions" },
      h("button", { type: "button", "data-key": "close", class: "quiet", onclick: closeFile }, "Close file"),
      h("button", { type: "button", "data-key": "undo", class: "quiet", disabled: !state.undo.length, title: "Ctrl+Z", onclick: undo }, "Undo"),
      view === "finish"
        ? h("button", { type: "button", "data-key": "view", onclick: () => { view = "review"; render(); } }, "Back to review")
        : h("button", { type: "button", "data-key": "view", class: done ? "primary" : "", disabled: !done, onclick: () => { view = "finish"; render(); main.querySelector("h1").focus(); } }, "Save changes")),
  );
}

function closeFile() {
  if (!state.saved && !confirm("Close this file? Your decisions haven't been downloaded.")) return;
  renderStart();
  main.querySelector("h1").focus();
}

function listPane() {
  const groups = visible();
  const choose = (tab) => { state.tab = tab; state.current = firstOf(visible()); render(); };
  return h("nav", { class: "list-pane", "aria-label": "Duplicate groups" },
    h("div", { class: "tabs" }, Object.entries(KINDS).map(([key, kind]) =>
      h("button", { type: "button", "data-key": `tab-${key}`, "aria-pressed": String(state.tab === key), onclick: () => choose(key) },
        h("span", {}, kind.tab), h("span", { class: "count" }, String((key === "done" ? inTab(key) : pending(key)).length))))),
    h("input", { type: "search", "data-key": "search", placeholder: "Filter by name, site or username", "aria-label": "Filter groups", value: state.query, oninput: (e) => {
      state.query = e.target.value;
      if (!visible().some((g) => g.id === state.current)) state.current = firstOf(visible()) ?? visible()[0]?.id ?? null;
      render();
    } }),
    state.tab === "exact" && groups.length > 0 && h("div", { class: "bulk" },
      h("p", {}, "Nothing is lost here: each kept entry already has every detail of its copies."),
      h("button", { type: "button", class: "primary", "data-key": "bulk", onclick: () => approveAll(groups) },
        `Remove ${count(groups.reduce((n, g) => n + state.drafts.get(g.id).remove.size, 0), "exact copy", "exact copies")}`)),
    h("ul", { class: "list", onkeydown: moveInList }, groups.length ? groups.map(listRow) : h("li", { class: "empty" }, state.query ? "No matches." : KINDS[state.tab].empty)),
  );
}

function approveAll(groups) {
  const removing = groups.reduce((n, g) => n + state.drafts.get(g.id).remove.size, 0);
  decide(groups, `${count(removing, "exact copy", "exact copies")} marked for removal.`);
}

function listRow(group) {
  const best = group.members[0];
  const user = group.members.find((x) => x.username)?.username;
  const decided = state.done.get(group.id);
  const status = decided ? (decided.remove.length ? `Removing ${decided.remove.length}` : "Keeping all") : count(group.members.length, "entry", "entries");
  return h("li", {}, h("button", {
    type: "button", class: "row", "data-key": group.id, "aria-current": group.id === state.current ? "true" : null,
    onclick: () => { state.current = group.id; narrowDetail = true; render(); if (matchMedia("(max-width: 860px)").matches) focusReview(); },
  }, h("span", { class: "name" }, title(best)), h("span", { class: "status" }, decided && state.tab !== "done" && [h("span", { class: "tick", "aria-hidden": "true" }, "✓"), h("span", { class: "visually-hidden" }, "Decided: ")], status), h("span", { class: "user" }, user ?? "(no username)")));
}

function moveInList(event) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  const groups = visible();
  const next = groups[groups.findIndex((g) => g.id === state.current) + step];
  if (!next) return;
  event.preventDefault();
  state.current = next.id;
  render();
  const row = main.querySelector(`[data-key="${CSS.escape(next.id)}"]`);
  row.focus();
  row.scrollIntoView({ block: "nearest" });
}

function detailPane() {
  const group = state.groups.find((g) => g.id === state.current);
  if (!group) return h("section", { id: "detail", class: "nothing" }, nothingLeft());
  const decided = state.done.has(group.id);
  const { kept, removed } = outcome(group);
  const why = {
    exact: "Same site, username and password.",
    passwords: "The passwords differ. Try them on the site before you remove one. The newest date isn't proof: imported entries show the import date.",
    possible: "These look related, but the site, username or details aren't quite the same.",
  }[group.kind];
  return h("section", { id: "detail", "data-group": group.id, "aria-label": "Compare entries" },
    h("button", { type: "button", class: "quiet back", onclick: () => { narrowDetail = false; render(); } }, "Back to list"),
    h("div", { class: "heading" },
      h("div", {}, h("h2", { tabindex: "-1" }, title(group.members[0])), h("p", {}, why)),
      h("button", { type: "button", "data-key": "reveal", "aria-pressed": String(state.revealed), onclick: () => { state.revealed = !state.revealed; render(); } },
        state.revealed ? "Hide private details" : "Show private details")),
    compareTable(group, decided),
    outcomePanel(group, kept, removed, decided),
    h("div", { class: "decide" }, decided
      ? h("button", { type: "button", "data-key": "reopen", onclick: () => reopen(group) }, "Change this decision")
      : [
        removed.length > 0 && h("button", { type: "button", "data-key": "confirm", class: "primary", onclick: () => decide([group], `${count(removed.length, "entry", "entries")} marked for removal.`) },
          `Remove ${count(removed.length, "entry", "entries")}`),
        h("button", { type: "button", "data-key": "keep-all", class: removed.length ? "" : "primary", onclick: () => {
          remember([group.id]);
          const step = state.undo.pop();
          state.drafts.get(group.id).remove.clear();
          decide([group], "Keeping all entries.");
          state.undo[state.undo.length - 1] = step;
        } }, "Keep all"),
        h("button", { type: "button", "data-key": "skip", class: "quiet", disabled: undecided(visible()).length < 2, onclick: () => {
          const groups = undecided(visible());
          state.current = groups[(groups.indexOf(group) + 1) % groups.length].id;
          render();
          focusReview();
        } }, "Decide later"),
      ]),
  );
}

function nothingLeft() {
  if (!state.groups.length) return [h("h2", { tabindex: "-1" }, "No duplicates found"), h("p", {}, "Every login in this export looks different from the others.")];
  const next = ["exact", "passwords", "possible"].find((k) => pending(k).length);
  if (state.query) return [h("h2", { tabindex: "-1" }, visible().length ? "All matches are decided" : "No matches"), h("p", {}, "Clear the filter to see all groups.")];
  if (!next) return [h("h2", { tabindex: "-1" }, "Everything is decided"), h("p", {}, "Save your changes to get the deletion list or a cleaned file.")];
  return [
    h("h2", { tabindex: "-1" }, state.tab === "done" ? "Nothing decided yet" : `${KINDS[state.tab].tab}: done`),
    h("button", { type: "button", class: "primary", onclick: () => { state.tab = next; state.current = firstOf(visible()); render(); focusReview(); } },
      `Review ${KINDS[next].tab.toLowerCase()} (${pending(next).length})`),
  ];
}

/** Letters show which hidden values are the same without revealing them. */
function lettersFor(values) {
  const distinct = [...new Set(values.filter(Boolean))];
  return values.map((v) => (v ? String.fromCharCode(65 + (distinct.indexOf(v) % 26)) + (distinct.indexOf(v) >= 26 ? Math.floor(distinct.indexOf(v) / 26) : "") : ""));
}

function compareTable(group, decided) {
  const draft = state.drafts.get(group.id);
  const members = group.members;
  const none = () => h("span", { class: "none" }, "None");
  const secret = (noun, values, show, copy) => {
    const letters = lettersFor(values);
    const several = new Set(letters.filter(Boolean)).size > 1;
    return values.map((value, i) => (!value ? none() : [
      several && h("span", { class: "letter" }, `${noun} ${letters[i]}`),
      h("span", { class: state.revealed ? "secret" : "secret hidden" }, state.revealed ? show(members[i]) : "••••••••"),
      copy && h("button", { type: "button", class: "quiet small", "data-key": `copy-${members[i].uid}`, "aria-label": `Copy password ${several ? letters[i] : ""} of entry ${i + 1}`, onclick: () => copyText(value) }, "Copy"),
    ]));
  };
  const plain = (read) => members.map((x) => read(x) || none());
  const json = (list) => (list.length ? JSON.stringify(list) : "");
  const rows = [
    ["Username", members.map((x) => x.username.toLowerCase()), plain((x) => x.username)],
    ["Password", members.map((x) => x.password), secret("Password", members.map((x) => x.password), (x) => x.password, true)],
    ["Website", members.map((x) => [...x.hosts].sort().join()), members.map((x) => (x.uris.length ? h("span", { title: state.revealed ? x.uris.map((u) => u.uri).join("\n") : null }, hostText(x) || "(unreadable address)") : none()))],
    ["Authenticator", members.map((x) => x.totp), secret("Code", members.map((x) => x.totp), (x) => x.totp)],
    ["Passkey", members.map((x) => json(x.passkeys)), plain((x) => (x.passkeys.length ? "Yes" : ""))],
    ["Notes", members.map((x) => x.notes), secret("Notes", members.map((x) => x.notes), (x) => x.notes)],
    ["Custom fields", members.map((x) => json(x.fields)), secret("Fields", members.map((x) => json(x.fields)), (x) => x.fields.map((f) => `${f.name ?? ""}: ${f.value ?? ""}`).join("\n"))],
    ["Old passwords", members.map((x) => json(x.history)), plain((x) => (x.history.length ? `${x.history.length} saved` : ""))],
    ["Folder", members.map((x) => x.folderId), plain((x) => (x.folderId ? x.folder || "(unnamed)" : ""))],
    ["Organization", members.map((x) => x.organizationId), plain((x) => (x.organizationId ? "Yes" : ""))],
    ["Marks", members.map((x) => `${x.favorite}${x.reprompt}${x.archived}`), plain((x) => [x.favorite && "Favourite", x.reprompt && "Asks for master password", x.archived && "Archived"].filter(Boolean).join(", "))],
    ["Last changed", members.map((x) => x.changed.slice(0, 10)), plain((x) => day(x.changed))],
  ].filter(([label, keys]) => (label === "Marks" ? keys.some((k) => k.includes("true")) : keys.some(Boolean)));

  return h("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "Side-by-side comparison" },
    h("table", {},
      h("thead", {}, h("tr", {}, h("td", {}), members.map((x, i) => {
        const removing = draft.remove.has(x.uid);
        return h("th", { scope: "col", class: removing ? "removing" : "" },
          h("span", { class: "entry-name" }, title(x)),
          h("fieldset", { class: "choice", disabled: decided },
            h("legend", { class: "visually-hidden" }, `Entry ${i + 1}, ${title(x)}`),
            [["Keep", false], ["Remove", true]].map(([label, value]) => {
              const last = value && !removing && members.length - draft.remove.size === 1;
              return h("label", { title: last ? "At least one entry has to stay" : null },
                h("input", { type: "radio", name: `choice-${x.uid}`, "data-key": `choice-${x.uid}-${value}`, checked: removing === value, disabled: last, onchange: () => {
                  value ? draft.remove.add(x.uid) : draft.remove.delete(x.uid);
                  render();
                } }), h("span", {}, label));
            })));
      }))),
      h("tbody", {}, rows.map(([label, keys, cells]) => {
        const differs = new Set(keys).size > 1;
        return h("tr", { class: differs ? "differs" : "" },
          h("th", { scope: "row" }, label, differs && h("span", { class: "visually-hidden" }, " (differs)")),
          cells.map((cell, i) => h("td", { class: draft.remove.has(members[i].uid) ? "removing" : "" }, cell)));
      }))));
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    say("Password copied.");
  } catch {
    say("Copying is blocked by the browser. Show the private details and copy it by hand.");
  }
}

function outcomePanel(group, kept, removed, decided) {
  const draft = state.drafts.get(group.id);
  const position = (x) => `entry ${group.members.indexOf(x) + 1}`;
  if (!removed.length) return h("div", { class: "outcome" }, h("p", {}, `Nothing will be removed. All ${group.members.length} entries stay.`));
  return h("div", { class: "outcome" }, removed.map(({ login, target, lost }) => {
    const carriable = lost.filter((l) => l.canCarry);
    const gone = lost.filter((l) => !l.canCarry || draft.skip.has(`${login.uid}:${l.key}`));
    return h("div", { class: "effect" },
      h("p", {}, h("strong", {}, `Removing ${position(login)}. `), lost.length ? `Compared with ${position(target)}, which stays:` : `Nothing is lost: ${position(target)} has the same details.`),
      carriable.length > 0 && h("fieldset", { disabled: decided },
        h("legend", {}, `Copy to ${position(target)}`),
        carriable.map((l) => h("label", {},
          h("input", { type: "checkbox", "data-key": `carry-${login.uid}-${l.key}`, checked: !draft.skip.has(`${login.uid}:${l.key}`), onchange: (e) => {
            const key = `${login.uid}:${l.key}`;
            e.target.checked ? draft.skip.delete(key) : draft.skip.add(key);
            render();
          } }), l.label))),
      gone.length > 0 && h("p", { class: "lost" }, `Will be lost: ${gone.map((l) => (l.canCarry ? l.label : `${l.label} (${position(target)} keeps a different one)`)).join(", ")}.`));
  }));
}

function finishView() {
  const list = decisions();
  const result = applyDecisions(state.vault, list);
  const plan = buildPlan(state.vault, list);
  const left = state.groups.length - state.done.size;
  const crlf = (text) => text.replace(/\r?\n/g, "\r\n");
  const removing = result.removed.length;
  if (!removing) {
    return h("div", { class: "result" }, h("h2", {}, "Nothing to remove"), h("p", {}, "You chose to keep every entry you've decided on so far, so there are no changes to save."));
  }
  return h("div", { class: "result" },
    h("p", { class: "lead" }, `${count(removing, "entry", "entries")} to remove`, result.edited.length ? `, ${result.edited.length} to update.` : "."),
    left > 0 && h("p", { class: "note" }, `${count(left, "group")} still undecided. Those entries stay exactly as they are.`),
    h("div", { class: "options" },
      h("section", {},
        h("h2", {}, "Delete from your vault"),
        h("p", {}, h("strong", {}, "Recommended. "), "You only touch the entries you chose, and Bitwarden keeps deleted items in its trash for 30 days."),
        plan.scripted.length > 0 && [
          h("p", {}, `${count(plan.scripted.length, "entry", "entries")} can go with a PowerShell script for the Bitwarden command-line app. It shows what it would do first, and only changes your vault when you add -Apply.`),
          plan.copies.length > 0 && h("p", {}, `The script first copies the website addresses you ticked into ${count(plan.copies.length, "entry", "entries")}, and needs PowerShell 7.`),
          h("button", { type: "button", class: "primary", "data-key": "script", onclick: () => download("bitwarden-delete-duplicates.ps1", crlf(makeScript(plan.automatic, plan.copies)), "text/plain") }, "Download script"),
          h("p", { class: "small" }, "Windows blocks downloaded scripts. Before the first run, enter: Unblock-File .\\bitwarden-delete-duplicates.ps1"),
        ],
        plan.manual.length > 0 && h("p", {}, `${count(plan.manual.length, "entry needs", "entries need")} to be done by hand, because the script can't copy their details. The checklist says which.`),
        h("button", { type: "button", "data-key": "checklist", onclick: () => download("bitwarden-checklist.txt", crlf(makeChecklist(plan)), "text/plain;charset=utf-8") }, "Download checklist"),
        h("p", { class: "small" }, "Neither file contains passwords. The checklist does list sites and usernames.")),
      h("section", {},
        h("h2", {}, "Start over with a cleaned file"),
        h("p", {}, "A new export with your removals and copied details already applied."),
        h("ul", {},
          h("li", {}, "You must empty your vault before importing it. Otherwise you'll get even more duplicates."),
          h("li", {}, "File attachments, trash and shared items may not be in an export. Emptying the vault loses them for good."),
          h("li", {}, "Keep an encrypted backup until you've checked the result.")),
        h("button", { type: "button", "data-key": "cleaned", onclick: () => download("bitwarden-cleaned.json", JSON.stringify(result.data, null, 2), "application/json") }, "Download cleaned .json"),
        h("p", { class: "small" }, "This file contains every password in readable form."))),
    h("p", { class: "note" }, "When you're finished, delete the original export and any cleaned file with Shift+Delete, so they skip the Recycle Bin."),
  );
}

// ---------- files and keys ----------

async function read(file) {
  if (!file) return;
  if (state && !state.saved && !confirm("Open another file? Your decisions haven't been downloaded.")) return;
  try {
    open(await file.text(), file.name);
  } catch (error) {
    if (error instanceof DOMException) renderStart("The browser couldn't read that file. Try choosing it again.");
    else throw error;
  }
}

addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("dragging"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("dragging"); });
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("dragging"); read(e.dataTransfer.files[0]); });
addEventListener("beforeunload", (e) => { if (state && !state.saved) e.preventDefault(); });
addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "z" && !e.target.matches("input[type=search]")) {
    e.preventDefault();
    undo();
  }
});

// ---------- made-up data ----------

function sampleVault() {
  let n = 0;
  const make = (name, uri, username, password, changed, extra = {}) => {
    const { totp = null, fido2Credentials = [], ...rest } = extra;
    n += 1;
    return {
      id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, type: 1, name, notes: null, favorite: false, fields: [], folderId: null,
      organizationId: null, collectionIds: null, reprompt: 0, passwordHistory: null, creationDate: `${changed}T09:00:00.000Z`, revisionDate: `${changed}T09:00:00.000Z`,
      login: { uris: uri ? [].concat(uri).map((u) => ({ match: null, uri: u })) : [], username, password, totp, fido2Credentials }, ...rest,
    };
  };
  const me = "sam.rivers@example.com";
  return {
    encrypted: false,
    folders: [{ id: "f0000000-0000-4000-8000-000000000001", name: "Imported" }],
    items: [
      make("GitHub", "https://github.com/login", me, "maple-Orbit-22", "2025-03-02", { totp: "JBSWY3DPEHPK3PXP" }),
      make("github.com", "https://github.com/", me, "maple-Orbit-22", "2026-12-26"),
      make("Spotify", "https://accounts.spotify.com/en/login", me, "tango!river9", "2024-07-11"),
      make("accounts.spotify.com", "https://accounts.spotify.com/", me, "tango!river9", "2026-12-26"),
      make("accounts.spotify.com", "https://accounts.spotify.com/", me, "tango!river9", "2026-12-26"),
      make("Notion", "https://www.notion.so", me, "Quiet_lamp_41", "2024-01-20"),
      make("notion.so", "https://notion.so/login", me, "Quiet_lamp_41", "2026-12-26"),
      make("Library card", "https://citylibrary.example", "S-20419", "bookworm77", "2023-05-05", { notes: "PIN at the desk is the last four digits." }),
      make("citylibrary.example", "https://citylibrary.example/account", "S-20419", "bookworm77", "2026-12-26", { totp: "KRSXG5CTMVRXEZLU" }),
      make("Bookshop", "https://bookshop.example", me, "old-Password-1", "2021-02-14"),
      make("bookshop.example", "https://bookshop.example/", me, "Newer-Password-8", "2024-10-03"),
      make("bookshop.example", "https://bookshop.example/", me, "old-Password-1", "2026-12-26"),
      make("Home router", "http://192.168.1.1", "admin", "router-key-5", "2022-08-19"),
      make("192.168.1.1", "http://192.168.1.1/", "admin", "admin", "2026-12-26"),
      make("Google", "https://accounts.google.com", me, "Lantern#Sky3", "2025-06-30", { fido2Credentials: [{ credentialId: "sample", rpId: "google.com" }] }),
      make("Gmail", "https://mail.google.com", me, "Lantern#Sky3", "2023-11-12", { fields: [{ name: "Recovery word", value: "heron", type: 0 }] }),
      make("Forum", "https://forum.example", "", "pebble-19", "2020-09-01"),
      make("forum.example", "https://forum.example/", "samr", "pebble-19", "2026-12-26"),
      make("Train tickets", "https://rail.example", me, "Window-Seat-6", "2025-01-09"),
      make("Wi-Fi at home", "", "", "only-one-of-these", "2024-04-04"),
      { id: "00000000-0000-4000-8000-0000000000ff", type: 2, name: "Alarm instructions", notes: "Made-up note", secureNote: { type: 0 } },
    ],
  };
}

render();
