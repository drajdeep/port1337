import { $, h, api, toast, ports, rich } from './lib.js';

const root = $('#app');
let site = { name: 'Port 1337', streams: [] };
let OV = null;       // overview: {name, all_rooms, classes}
let CID = null;      // selected class id
let D = null;        // board for CID
let es = null, skew = 0, TAB = 'monitor', openId = null;
const F = { text: '', stream: '', sort: 'roll', stuck: false };

const now = () => Date.now() / 1000 + skew;
const online = s => now() - s.seen < 75;
const stuck = s => (s.stuck && now() - s.stuck.at < 900) ? s.stuck : null;
const room = id => (D ? D.rooms : []).find(r => r.id === id);
const clock = t => new Date((t - skew) * 1000).toLocaleString([], { hour: 'numeric', minute: '2-digit', ...(now() - t > 64800 ? { day: 'numeric', month: 'short' } : {}) });
function ago(t) { const s = Math.max(0, now() - t); return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : clock(t); }
const TOTALQ = () => (D ? D.rooms : []).reduce((a, r) => a + r.tasks_q.flat().length, 0);

/* ---------------------------------------------------------------- login */
function login(msg) {
  es?.close(); es = null; D = null; OV = null;
  const err = h('p.msg.bad', { role: 'alert', hidden: !msg }, msg || '');
  const pw = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  root.replaceChildren(h('main.login', h('form', {
    onsubmit: async e => { e.preventDefault(); try { await api('/faculty/login', { password: pw.value }); start(); } catch (x) { err.textContent = x.message; err.hidden = false; } },
  }, h('h1', 'Faculty dashboard'), h('label.field', 'Password', pw), h('button.btn', 'Log in'), err)));
  pw.focus();
}

async function loadBoard() {
  if (!CID) { D = null; return; }
  D = await api('/faculty/board?klass=' + CID);
  skew = D.now - Date.now() / 1000;
}

async function start() {
  try { OV = await api('/faculty/overview'); } catch (e) { return login(e.status === 401 ? '' : e.message); }
  if (!CID || !OV.classes.find(c => c.id === CID)) CID = OV.classes[0]?.id ?? null;
  try { await loadBoard(); } catch (e) { if (e.status === 401) return login('Your login ended. Log in again.'); }
  frame(); connect();
}

function connect() {
  es?.close();
  es = new EventSource('/api/faculty/stream');
  let first = true;
  es.onopen = async () => { live(true); if (!first) { try { await refreshAll(); } catch (e) { if (e.status === 401) login('Your login ended. Log in again.'); } } first = false; };
  es.onerror = () => { live(false); if (es.readyState === EventSource.CLOSED) setTimeout(() => OV && start(), 4000); };
  es.addEventListener('student', e => {
    const { class: cid, row, event } = JSON.parse(e.data);
    if (cid !== CID || !D) return;
    const i = D.students.findIndex(s => s.id === row.id), old = D.students[i];
    const fresh = {};
    if (old) for (const r of Object.keys(row.rooms)) fresh[r] = row.rooms[r].solved.filter(q => !old.rooms[r]?.solved.includes(q));
    if (old) D.students[i] = row; else D.students.push(row);
    if (event) { D.events.unshift({ ...event, student: row.id, name: row.name }); D.events.length = Math.min(D.events.length, 60); if (TAB === 'monitor') feed(); }
    if (TAB === 'monitor') later(row.id, fresh);
    if (openId === row.id) detail(row.id, true);
  });
  es.addEventListener('removed', e => { const { id } = JSON.parse(e.data); if (D) { D.students = D.students.filter(s => s.id !== id); D.events = D.events.filter(x => x.student !== id); } if (TAB === 'monitor') draw(); });
}

const changed = new Map(); let timer = null;
function later(id, fresh) {
  const f = changed.get(id) || {};
  for (const [r, qs] of Object.entries(fresh)) f[r] = [...(f[r] || []), ...qs];
  changed.set(id, f);
  timer ??= setTimeout(() => { timer = null; if (TAB === 'monitor') { table(changed); counts(); rooms(); } changed.clear(); }, 250);
}

function live(ok) { const el = $('.livedot'); if (el) { el.className = 'livedot' + (ok ? '' : ' down'); el.textContent = ok ? 'Live' : 'Reconnecting'; } }

async function refreshAll() { OV = await api('/faculty/overview'); if (!OV.classes.find(c => c.id === CID)) CID = OV.classes[0]?.id ?? null; await loadBoard(); render(); }

/* ---------------------------------------------------------------- frame + tabs */
function frame() {
  document.title = `Faculty | ${site.name}`;
  const sel = h('select.classsel', { onchange: async e => { CID = +e.target.value; try { await loadBoard(); } catch { /* */ } render(); } },
    OV.classes.map(c => h('option', { value: c.id, selected: c.id === CID }, `${c.name} (${c.code})${c.active ? '' : ' — off'}`)));
  const tab = (id, label) => h('button.tabbtn', { 'aria-pressed': String(TAB === id), onclick: () => { TAB = id; render(); } }, label);
  root.replaceChildren(
    h('header.top', h('h1', `${site.name} faculty`), h('span.livedot.down', 'Connecting'),
      h('span.selwrap', 'Class: ', sel),
      h('button.btn.quiet.small', { onclick: () => { if (CID) location.href = '/api/faculty/progress.csv?klass=' + CID; } }, 'Download CSV'),
      h('button.btn.quiet.small', { onclick: async () => { await api('/faculty/logout', {}).catch(() => {}); login(); } }, 'Log out')),
    h('nav.tabs2', tab('monitor', 'Monitor'), tab('classes', 'Classes'), tab('accounts', 'Accounts')),
    h('div.tabbody'), h('dialog', { onclose: () => { openId = null; } }));
  render();
}

function render() {
  const sel = $('.classsel');
  if (sel) sel.replaceChildren(...OV.classes.map(c => h('option', { value: c.id, selected: c.id === CID }, `${c.name} (${c.code})${c.active ? '' : ' — off'}`)));
  for (const b of document.querySelectorAll('.tabbtn')) b.setAttribute('aria-pressed', String(b.textContent.toLowerCase() === TAB));
  const box = $('.tabbody');
  if (!box) return frame();
  if (TAB === 'monitor') monitor(box);
  else if (TAB === 'classes') classesTab(box);
  else accountsTab(box);
}

/* ---------------------------------------------------------------- MONITOR */
function monitor(box) {
  const set = (k, v) => { F[k] = v; table(); };
  box.replaceChildren(
    h('div.fac', h('main', h('div.counts'), h('section.roomsbox'),
      h('div.tools', h('label', 'Find a student', h('input', { type: 'search', placeholder: 'Name, roll or email', value: F.text, oninput: e => set('text', e.target.value) })),
        h('label', 'Stream', h('select', { onchange: e => set('stream', e.target.value) }, h('option', { value: '' }, 'All streams'), site.streams.map(s => h('option', { selected: s === F.stream }, s)))),
        h('label', 'Sort by', h('select', { onchange: e => set('sort', e.target.value) }, [['roll', 'Roll number'], ['points', 'Most points'], ['seen', 'Last active']].map(([v, l]) => h('option', { value: v, selected: v === F.sort }, l)))),
        h('label.check', h('input', { type: 'checkbox', checked: F.stuck, onchange: e => set('stuck', e.target.checked) }), 'Only students who are stuck')),
      h('div.boardbox')), h('aside.feed', h('h2', 'Happening now'), h('ol'))));
  if (!CID) { $('.boardbox').replaceChildren(h('div.empty', h('h2', 'No class selected'), h('p', 'Create a class in the Classes tab.'))); return; }
  draw();
}

function draw() { counts(); rooms(); table(); feed(); }

function counts() {
  if (!$('.counts') || !D) return;
  const s = D.students;
  const solved = s.reduce((a, x) => a + Object.values(x.rooms).reduce((b, r) => b + r.solved.length, 0), 0);
  const card = (v, label, cls = '') => h('div.stat' + cls, h('b', String(v)), h('span', label));
  $('.counts').replaceChildren(
    card(s.filter(online).length, 'online now', '.live'),
    card(s.length, 'in this class'),
    card(s.reduce((a, x) => a + Object.values(x.rooms).filter(r => r.done).length, 0), 'rooms finished'),
    card(solved, 'questions solved'),
    card(s.filter(stuck).length, 'need help', s.filter(stuck).length ? '.warn' : ''));
}

function rooms() {
  const box = $('.roomsbox'); if (!box || !D) return;
  const total = D.students.length;
  if (!total) { box.replaceChildren(); return; }
  box.replaceChildren(h('h2', 'Rooms at a glance'), h('div.rglist', D.rooms.map(r => {
    let fin = 0, prog = 0, nw = 0;
    for (const s of D.students) { const p = s.rooms[r.id]; if (p.done) fin++; else if (p.solved.length) prog++; if (online(s) && s.room === r.id) nw++; }
    const pc = x => (100 * x / total) + '%';
    return h('div.rgcard', h('div.rgtop', h('b', r.title), nw ? h('span.rgnow', `${nw} now`) : h('span.rgday', r.day)),
      h('div.rgbar', { title: `${fin} finished, ${prog} in progress, ${total - fin - prog} not started` }, h('i.fin', { style: `width:${pc(fin)}` }), h('i.prog', { style: `width:${pc(prog)}` })),
      h('div.rgleg', h('span', h('b', String(fin)), ' finished'), h('span', h('b', String(prog)), ' in progress')));
  })));
}

function table(fresh = new Map()) {
  const box = $('.boardbox'); if (!box || !D) return;
  if (!D.students.length) { box.replaceChildren(h('div.empty', h('h2', 'No students yet'), h('p', `Students appear here when they log in with this class's code (${D.class.code}).`))); return; }
  const t = F.text.trim().toLowerCase();
  const list = D.students.filter(s => (!t || s.name.toLowerCase().includes(t) || s.roll.toLowerCase().includes(t) || s.email.toLowerCase().includes(t)) && (!F.stream || s.stream === F.stream) && (!F.stuck || stuck(s)));
  list.sort((a, b) => (F.sort === 'points' ? b.points - a.points : F.sort === 'seen' ? b.seen - a.seen : 0) || a.roll.localeCompare(b.roll, undefined, { numeric: true }));
  const hadFocus = document.activeElement?.dataset?.sid;
  box.replaceChildren(list.length ? h('table.board', h('thead', h('tr', h('th', 'Student'), D.rooms.map(r => h('th', r.title)), h('th', 'Points'), h('th', 'Now'))),
    h('tbody', list.map(s => {
      const k = stuck(s), f = fresh.get(s.id) || {};
      return h('tr', { onclick: () => detail(s.id) },
        h('td.who', h('button', { type: 'button', 'data-sid': String(s.id) }, s.name), h('small', `${s.roll}, ${s.stream}`)),
        D.rooms.map(r => { const p = s.rooms[r.id], n = r.tasks_q.flat().length;
          return h('td.r', { 'data-l': r.title }, ports(r, p.solved, f[r.id]), p.done ? h('small.done', `Finished ${clock(p.done)}`) : h('small', `${p.solved.length} of ${n}`)); }),
        h('td.num', h('b', String(s.points)), (() => { const sv = Object.values(s.rooms).reduce((a, r) => a + r.solved.length, 0); return h('div.pbar', { title: `${sv} of ${TOTALQ()} questions` }, h('i', { style: `width:${TOTALQ() ? 100 * sv / TOTALQ() : 0}%` })); })()),
        h('td.now', online(s) ? h('span.online', s.room && room(s.room) ? `In ${room(s.room).title}` : 'In the room list') : h('span', `Seen ${ago(s.seen)}`),
          k ? h('div', h('span.help', `Stuck: ${k.wrong} wrong, ${room(k.room) ? room(k.room).title : k.room}`)) : ''));
    }))) : h('div.empty', h('h2', 'No student matches'), h('p', 'Clear the search box or the filters.')));
  if (hadFocus) $(`[data-sid="${hadFocus}"]`)?.focus();
}

function feed() {
  const ol = $('.feed ol'); if (!ol || !D) return;
  ol.replaceChildren(...(D.events.length ? D.events.map(e => h('li' + (e.kind === 'done' ? '.done' : ''), h('b', e.name), ' ', e.text,
    h('small', (e.room && room(e.room) && !['start', 'done'].includes(e.kind) ? room(e.room).title + ', ' : '') + ago(e.at)))) : [h('li', 'Nothing yet. Solves and finished rooms appear here live.')]));
}

/* student drill-down (scoped to the current class) */
async function detail(id, refresh) {
  let d; try { d = await api(`/faculty/student/${CID}/${id}`); } catch (e) { toast(e.message); return; }
  if (refresh && openId !== id) return;
  const dlg = $('dialog'), s = d.row, top = dlg.scrollTop; openId = id;
  const confirmRow = (label, question, run) => { const box = h('div.acts', h('button.btn.quiet.danger', { onclick: () => box.replaceChildren(h('span', question), h('button.btn', { onclick: run }, label), h('button.btn.quiet', { onclick: () => detail(id, true) }, 'Cancel')) }, label)); return box; };
  dlg.replaceChildren(h('div.det', h('header', h('div', h('h2', s.name), h('span', `${s.roll} · ${s.stream} · ${d.email}`), h('span', `${s.points} points, ${s.wrong} wrong answers, ${s.hints} hints in this class.`)), h('button.btn.quiet.small', { onclick: () => dlg.close() }, 'Close')),
    d.rooms.map(r => [h('h3', r.title), r.tasks.map((t, i) => [h('h4', `${i + 1}. ${t.title}`), h('ul', t.questions.map(q => h('li', h('span.port' + (q.at ? '.on' : '')), h('span', rich(q.prompt)),
      h('small', [q.at ? clock(q.at) : '', q.wrong ? `${q.wrong} wrong` : '', q.hint ? 'hint' : ''].filter(Boolean).join(', ')))))])]).flat(3),
    h('h3', 'Latest commands'),
    d.commands.length ? h('div.cmds', d.commands.map(c => h('div', h('span', `${clock(c.at)} ${c.term}: `), c.line))) : h('p', 'No commands yet.'),
    confirmRow('Clear progress in this class', `Clear ${s.name}'s progress in ${D.class.name}?`, async () => { try { await api(`/faculty/accounts/${CID}/${id}/reset`, {}); toast('Progress cleared'); detail(id, true); } catch (e) { toast(e.message); } })));
  if (!dlg.open) dlg.showModal();
  dlg.scrollTop = refresh ? top : 0;
}

/* ---------------------------------------------------------------- CLASSES */
function roomPicker(selected) {
  const all = selected === '*';
  const allBox = h('input', { type: 'checkbox', checked: all });
  const picked = r => (all && !r.exam) || (Array.isArray(selected) && selected.includes(r.id));
  const group = exam => OV.all_rooms.filter(r => !!r.exam === exam).map(r => h('label.rpick', h('input', { type: 'checkbox', value: r.id, checked: picked(r), disabled: all }), `${r.title} (${r.day})`));
  const practice = group(false), tests = group(true), boxes = [...practice, ...tests];
  const inp = b => b.querySelector('input');
  allBox.onchange = () => { boxes.forEach(b => { inp(b).disabled = allBox.checked; inp(b).checked = false; }); if (allBox.checked) practice.forEach(b => { inp(b).checked = true; }); };
  const tick = h('button.btn.quiet.small', { type: 'button', onclick: () => { allBox.checked = false; boxes.forEach(b => { inp(b).disabled = false; inp(b).checked = tests.includes(b); }); } }, 'Tick only the test rooms');
  const wrap = h('div.rpickwrap', h('label.rpick.all', allBox, h('b', 'All practice rooms'), ' (includes ones added later, never the test rooms)'),
    h('div.rpicklist', practice), h('div.rpickhead', h('b', 'Test rooms'), tick), h('div.rpicklist', tests));
  wrap.read = () => allBox.checked ? '*' : boxes.map(inp).filter(i => i.checked).map(i => i.value);
  return wrap;
}

function classesTab(box) {
  const err = h('p.msg.bad', { hidden: true });
  const code = h('input', { maxLength: 40, placeholder: 'e.g. midsem-aiml' });
  const name = h('input', { maxLength: 120, placeholder: 'e.g. Mid-sem Exam (AIML)' });
  const picker = roomPicker('*');
  const create = h('button.btn', 'Create class');
  const form = h('form.classform', { onsubmit: async e => {
    e.preventDefault(); create.disabled = true; err.hidden = true;
    try { await api('/faculty/classes', { code: code.value.trim(), name: name.value.trim(), rooms: picker.read(), active: true }); OV = await api('/faculty/overview'); code.value = name.value = ''; render(); toast('Class created'); }
    catch (x) { err.textContent = x.message; err.hidden = false; } finally { create.disabled = false; }
  } }, h('h3', 'Create a class code'), h('div.frow', h('label.field', 'Class code', code), h('label.field', 'Display name', name)), h('p.sub', 'Which rooms should this code open?'), picker, create, err);

  const list = h('div.classlist', OV.classes.map(c => {
    const roomText = c.rooms === '*' ? 'All practice rooms' : `${c.room_count} room${c.room_count === 1 ? '' : 's'}`;
    return h('div.classcard' + (c.active ? '' : '.off'),
      h('div.cctop', h('b', c.name), h('code', c.code), c.active ? '' : h('span.offtag', 'inactive')),
      h('div.ccmeta', `${roomText} · ${c.members} student${c.members === 1 ? '' : 's'}`),
      h('div.acts',
        h('button.btn.quiet.small', { onclick: () => editClass(c) }, 'Edit'),
        h('button.btn.quiet.small', { onclick: async () => { try { await api('/faculty/classes/' + c.id, { active: !c.active }, 'PATCH'); OV = await api('/faculty/overview'); render(); } catch (e) { toast(e.message); } } }, c.active ? 'Turn off' : 'Turn on'),
        h('button.btn.quiet.small.danger', { onclick: () => delClass(c) }, 'Delete')));
  }));
  box.replaceChildren(h('div.manage', h('section.card', form), h('section', h('h3', 'Existing classes'), list)));
}

function editClass(c) {
  const dlg = $('dialog'); openId = null;
  const err = h('p.msg.bad', { hidden: true });
  const code = h('input', { maxLength: 40, value: c.code });
  const name = h('input', { maxLength: 120, value: c.name });
  const picker = roomPicker(c.rooms);
  dlg.replaceChildren(h('div.det', h('header', h('h2', 'Edit class'), h('button.btn.quiet.small', { onclick: () => dlg.close() }, 'Close')),
    h('div.frow', h('label.field', 'Class code', code), h('label.field', 'Display name', name)),
    h('p.sub', 'Rooms in this class'), picker,
    h('div.acts', h('button.btn', { onclick: async () => {
      try { await api('/faculty/classes/' + c.id, { code: code.value.trim(), name: name.value.trim(), rooms: picker.read() }, 'PATCH'); OV = await api('/faculty/overview'); if (CID === c.id) await loadBoard(); dlg.close(); render(); toast('Saved'); }
      catch (x) { err.textContent = x.message; err.hidden = false; }
    } }, 'Save changes')), err));
  if (!dlg.open) dlg.showModal();
}

function delClass(c) {
  const dlg = $('dialog'); openId = null;
  dlg.replaceChildren(h('div.det', h('h2', 'Delete class'), h('p', `Delete "${c.name}" (${c.code})? This removes all progress recorded under this class code. Accounts are kept.`),
    h('div.acts', h('button.btn.danger', { onclick: async () => { try { await api('/faculty/classes/' + c.id, undefined, 'DELETE'); if (CID === c.id) CID = null; OV = await api('/faculty/overview'); if (!CID) CID = OV.classes[0]?.id ?? null; await loadBoard().catch(() => {}); dlg.close(); render(); toast('Class deleted'); } catch (e) { toast(e.message); } } }, 'Delete class'),
      h('button.btn.quiet', { onclick: () => dlg.close() }, 'Cancel'))));
  if (!dlg.open) dlg.showModal();
}

/* ---------------------------------------------------------------- ACCOUNTS */
let acctQuery = '';
async function accountsTab(box) {
  box.replaceChildren(h('div.manage', h('div.tools', h('label', 'Find an account', h('input', { type: 'search', value: acctQuery, placeholder: 'Name, roll or email', oninput: e => { acctQuery = e.target.value; clearTimeout(accountsTab._t); accountsTab._t = setTimeout(fillAccounts, 250); } }))), h('div.acctbox', 'Loading…')));
  fillAccounts();
}
async function fillAccounts() {
  const box = $('.acctbox'); if (!box) return;
  let data; try { data = await api('/faculty/accounts?query=' + encodeURIComponent(acctQuery)); } catch (e) { box.replaceChildren(h('p', e.message)); return; }
  if (!data.accounts.length) { box.replaceChildren(h('div.empty', h('h2', 'No accounts'), h('p', 'Students appear here after they register.'))); return; }
  box.replaceChildren(h('table.board.acct', h('thead', h('tr', h('th', 'Name'), h('th', 'Email'), h('th', 'Roll'), h('th', 'Stream'), h('th', 'Classes'), h('th', 'Last active'), h('th', 'Actions'))),
    h('tbody', data.accounts.map(a => h('tr',
      h('td', a.name, a.locked ? h('span.offtag', 'locked') : ''),
      h('td', h('small', a.email)), h('td', a.roll), h('td', a.stream),
      h('td', h('small', a.classes.join(', ') || '—')),
      h('td', h('small', a.seen ? ago(a.seen) : '—')),
      h('td.acttd',
        h('button.btn.quiet.small', { onclick: () => resetPw(a) }, 'Reset password'),
        h('button.btn.quiet.small', { onclick: () => editAcct(a) }, 'Edit'),
        h('button.btn.quiet.small.danger', { onclick: () => delAcct(a) }, 'Delete')))))));
}

async function resetPw(a) {
  const dlg = $('dialog'); openId = null;
  let r; try { r = await api(`/faculty/accounts/${a.id}/password`, {}); } catch (e) { return toast(e.message); }
  dlg.replaceChildren(h('div.det', h('h2', 'Temporary password set'), h('p', `Give this to ${a.name} (${a.email}). They log in with it and the class code, then can keep using it.`),
    h('p.temppw', r.password),
    h('div.acts', h('button.btn', { onclick: async () => { try { await navigator.clipboard.writeText(r.password); toast('Copied'); } catch { toast('Select and copy it'); } } }, 'Copy'), h('button.btn.quiet', { onclick: () => dlg.close() }, 'Done'))));
  if (!dlg.open) dlg.showModal();
}

function editAcct(a) {
  const dlg = $('dialog'); openId = null;
  const err = h('p.msg.bad', { hidden: true });
  const name = h('input', { maxLength: 60, value: a.name });
  const roll = h('input', { maxLength: 30, value: a.roll });
  const stream = h('select', site.streams.map(s => h('option', { selected: s === a.stream }, s)));
  dlg.replaceChildren(h('div.det', h('header', h('h2', 'Edit account'), h('button.btn.quiet.small', { onclick: () => dlg.close() }, 'Close')), h('p', h('small', a.email)),
    h('label.field', 'Full name', name), h('label.field', 'Roll number', roll), h('label.field', 'Stream', stream),
    h('div.acts', h('button.btn', { onclick: async () => { try { await api('/faculty/accounts/' + a.id, { name: name.value, roll: roll.value, stream: stream.value }, 'PATCH'); dlg.close(); fillAccounts(); toast('Saved'); } catch (x) { err.textContent = x.message; err.hidden = false; } } }, 'Save')), err));
  if (!dlg.open) dlg.showModal();
}

function delAcct(a) {
  const dlg = $('dialog'); openId = null;
  dlg.replaceChildren(h('div.det', h('h2', 'Delete account'), h('p', `Delete ${a.name} (${a.email}) and all their progress in every class? This cannot be undone.`),
    h('div.acts', h('button.btn.danger', { onclick: async () => { try { await api('/faculty/accounts/' + a.id, undefined, 'DELETE'); dlg.close(); fillAccounts(); toast('Account deleted'); } catch (e) { toast(e.message); } } }, 'Delete account'),
      h('button.btn.quiet', { onclick: () => dlg.close() }, 'Cancel'))));
  if (!dlg.open) dlg.showModal();
}

setInterval(() => { if (D && TAB === 'monitor') { counts(); table(); feed(); } }, 30000);
site = await api('/site').catch(() => site);
start();
