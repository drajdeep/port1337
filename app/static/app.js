import { $, h, api, toast, ports, copy, rich, plain, logos, credit } from './lib.js';
import { Term } from './terminal.js';

const root = $('#app');
let site = { name: 'Port 1337', streams: [] };
let view = null; // the open room, so it can be cleaned up

const fail = e => { if (e.status === 401) showJoin(); else toast(e.message); };

function go(path) { history.pushState(null, '', path); route(); }
addEventListener('popstate', () => route());

async function route() {
  view?.close(); view = null;
  const m = location.pathname.match(/^\/room\/([\w-]+)/);
  try {
    if (m) view = new RoomView(await api('/rooms/' + m[1]));
    else showRack(await api('/me'));
  } catch (e) {
    if (e.status === 401) showJoin();
    else if (e.status === 404) { history.replaceState(null, '', '/'); route(); }
    else root.replaceChildren(h('div.rack', h('h2', 'The lab did not load'), h('p', e.message), h('button.btn', { onclick: route }, 'Try again')));
  }
}

/* ---------------------------------------------------------------- login / register */
function showJoin(mode = 'login') {
  view?.close(); view = null;
  document.title = site.name;
  const reg = mode === 'register';
  const err = h('p.msg.bad', { role: 'alert', hidden: true });
  const field = (label, name, extra = {}) => h('label.field', label, h('input', { name, required: true, autocomplete: 'off', ...extra }));
  const btn = h('button.btn', reg ? 'Create account' : 'Log in');
  const lit = [0, 2, 3, 6, 9, 13, 14, 17, 22];
  const panel = h('div.bigports', { 'aria-hidden': 'true' }, Array.from({ length: 24 }, (_, i) => h('i' + (i === 19 ? '.you' : lit.includes(i) ? '.lit' : ''))));
  const fields = reg ? [
    field('Full name', 'name', { maxLength: 60, autocomplete: 'name' }),
    field('Roll number', 'roll', { maxLength: 30 }),
    h('label.field', 'Stream', h('select', { name: 'stream', required: true }, h('option', { value: '' }, 'Choose'), site.streams.map(s => h('option', s)))),
    field('Email', 'email', { type: 'email', maxLength: 120, autocomplete: 'email' }),
    field('Password (8+ characters)', 'password', { type: 'password', minLength: 8, autocomplete: 'new-password' }),
    field('Class code', 'code', { maxLength: 40 }),
  ] : [
    field('Email', 'email', { type: 'email', maxLength: 120, autocomplete: 'email' }),
    field('Password', 'password', { type: 'password', autocomplete: 'current-password' }),
    field('Class code', 'code', { maxLength: 40 }),
  ];
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault();
      const d = Object.fromEntries(new FormData(form));
      btn.disabled = true; err.hidden = true;
      try { await api(reg ? '/register' : '/login', d); const p = $('.you', panel); p.className = 'lit'; setTimeout(route, 300); }
      catch (x) { err.textContent = x.message; err.hidden = false; btn.disabled = false; }
    },
  },
  h('h2', reg ? 'Create your account' : 'Log in'),
  ...fields, btn, err,
  h('p.note', reg
    ? ['Already have an account? ', h('a', { href: '#', onclick: e => { e.preventDefault(); showJoin('login'); } }, 'Log in'), '.']
    : ['New here? ', h('a', { href: '#', onclick: e => { e.preventDefault(); showJoin('register'); } }, 'Create an account'), '.']),
  h('p.note', 'Enter the class code your faculty gave you. Different codes open different sets of rooms, and you use the same account for all of them.'),
  h('p.note', 'Your faculty can see your progress, your wrong answers and the commands you type here.'));
  root.replaceChildren(h('main.join', h('div.face', h('h1', site.name), panel,
    h('p', 'Break into practice computers, then learn to defend them. Everything here is simulated, so nothing you do can harm a real system.'), credit()), form));
}

async function switchClass() {
  const code = prompt('Enter the class code to switch to:');
  if (!code) return;
  try { await api('/switch', { code: code.trim() }); route(); } catch (x) { toast(x.message); }
}

/* ---------------------------------------------------------------- rack */
function showRack(d) {
  document.title = site.name;
  const total = d.rooms.reduce((a, r) => a + r.points, 0);
  root.replaceChildren(
    h('header.top', logos(), h('h1', site.name), h('span', `${d.name}, ${d.roll}`), h('span', h('b', String(d.score)), ` of ${total} points`),
      h('button.btn.quiet.small', { onclick: switchClass }, 'Switch class'),
      h('button.btn.quiet.small', { onclick: async () => { await api('/leave', {}).catch(() => {}); showJoin(); } }, 'Log out')),
    h('main.rack', h('h2', d.class.name), h('p', 'Each socket is one question. Solve it and the socket lights up.'),
      d.rooms.map(r => {
        const n = r.tasks_q.flat().length, s = r.solved.length;
        return h('section.unit', h('div', h('div.meta', h('span', r.day), h('span', r.level), h('span', `About ${r.minutes} minutes`)),
          h('h3', r.title), h('p', r.summary), h('p', h('b', r.exam ? 'This tests: ' : 'You will practise: '), r.learn.join(', ') + '.'), ports(r, r.solved)),
        h('div.side', h('span', s === n ? 'Finished' : `${s} of ${n} solved`),
          h('a.btn' + (s === n ? '.quiet' : ''), { href: '/room/' + r.id, onclick: e => { if (e.ctrlKey || e.metaKey) return; e.preventDefault(); go('/room/' + r.id); } },
            s === n ? 'Open again' : s || r.running ? 'Continue' : 'Open room')));
      }), credit()));
  scrollTo(0, 0);
}

/* ---------------------------------------------------------------- one room */
class RoomView {
  constructor(room) {
    this.r = room; this.base = '/rooms/' + room.id;
    this.terms = []; this.timers = [];
    document.title = `${room.title} | ${site.name}`;
    this.portBox = h('div.portbox', { style: 'margin-right:auto' });
    this.tasks = h('div.tasks');
    this.machine = h('section.machine', { 'aria-label': 'Practice machine' });
    const sw = (id, name) => h('button', { type: 'button', 'aria-pressed': String(id === 'tasks'), onclick: () => this.show(id) }, name);
    this.sw = { tasks: sw('tasks', 'Tasks'), machine: sw('machine', 'Machine') };
    this.el = h('div.room', { 'data-show': 'tasks' },
      h('header.roombar', h('a.back', { href: '/', onclick: e => { e.preventDefault(); go('/'); } }, '← All rooms'), h('h1', room.title), this.portBox),
      h('main.split', this.tasks, this.divider(), this.machine), h('nav.switch', this.sw.tasks, this.sw.machine));
    root.replaceChildren(this.el);
    const w = localStorage.getItem('split:width');
    if (w) this.el.style.setProperty('--split', w);
    this.drawPorts();
    let open;
    try { open = JSON.parse(sessionStorage.getItem('open:' + room.id)); } catch { open = null; }
    if (Array.isArray(open)) this.open = new Set(open);
    else { const first = room.tasks.findIndex(t => t.questions.some(q => !room.solved.includes(q.id))); this.open = new Set([Math.max(0, first)]); }
    this.drawTasks();
    if (room.machine) this.boot(room.machine, true); else this.drawOff();
    this.onmsg = e => { if (this.frame && e.source === this.frame.contentWindow && e.data?.labNav) this.nav(e.data.labNav); };
    addEventListener('message', this.onmsg);
    this.timers.push(setInterval(() => { if (!document.hidden) api('/ping', { room: room.id }).catch(() => {}); }, 30000));
  }

  close() {
    this.terms.forEach(t => { try { sessionStorage.setItem('scroll:' + this.r.id + ':' + t.id, [...t.term.out.children].slice(-200).map(k => k.outerHTML).join('')); } catch { /* quota */ } });
    this.timers.forEach(clearInterval); clearInterval(this.clock); removeEventListener('message', this.onmsg); this.closed = true;
  }

  clearScroll() { try { Object.keys(sessionStorage).filter(k => k.startsWith('scroll:' + this.r.id + ':')).forEach(k => sessionStorage.removeItem(k)); } catch { /* ignore */ } }
  show(id) {
    this.el.dataset.show = id;
    for (const [k, b] of Object.entries(this.sw)) b.setAttribute('aria-pressed', String(k === id));
    if (id === 'machine') this.sel?.term?.focus();
  }

  drawPorts(fresh) { this.portBox.replaceChildren(ports(this.r, this.r.solved, fresh)); }

  divider() {
    const bar = h('div.divider', { role: 'separator', 'aria-label': 'Drag to resize the panels', title: 'Drag to resize' });
    const move = e => {
      const split = this.el.querySelector('.split'), rect = split.getBoundingClientRect();
      const pct = Math.max(24, Math.min(76, ((e.clientX - rect.left) / rect.width) * 100));
      this.el.style.setProperty('--split', pct.toFixed(1) + '%');
    };
    const up = () => {
      document.removeEventListener('pointermove', move); document.removeEventListener('pointerup', up);
      document.body.style.userSelect = ''; bar.classList.remove('drag');
      localStorage.setItem('split:width', this.el.style.getPropertyValue('--split') || '44%');
    };
    bar.addEventListener('pointerdown', e => {
      e.preventDefault(); bar.classList.add('drag'); document.body.style.userSelect = 'none';
      document.addEventListener('pointermove', move); document.addEventListener('pointerup', up);
    });
    bar.addEventListener('dblclick', () => { this.el.style.setProperty('--split', '44%'); localStorage.setItem('split:width', '44%'); });
    return bar;
  }

  saveOpen() { try { sessionStorage.setItem('open:' + this.r.id, JSON.stringify([...this.open])); } catch { /* storage full */ } }

  fill(html) {
    const m = this.r.machine;
    return html.replaceAll('{IP}', m ? m.ip : 'MACHINE_IP').replaceAll('{ATTACK}', m ? m.attack_ip : 'YOUR_IP');
  }

  drawTasks() {
    const { r } = this, all = r.tasks_q.flat();
    const top = this.tasks.scrollTop;
    this.tasks.replaceChildren(
      r.solved.length === all.length ? h('div.finish', h('h2', `You finished ${r.title}`), h('p', `${r.points} points. Your faculty can see it.`)) : '',
      ...r.tasks.map((t, i) => {
        const n = t.questions.filter(q => r.solved.includes(q.id)).length, full = n === t.questions.length, open = this.open.has(i);
        const body = h('div.tbody', { hidden: !open, id: 'task' + i });
        body.innerHTML = this.fill(t.body); // written by the room author and served by this site
        body.querySelectorAll('pre.cmd').forEach(p => {
          const text = p.textContent;
          p.append(h('button', { type: 'button', onclick: async e => { const b = e.currentTarget; b.textContent = await copy(text) ? 'Copied' : 'Select it'; setTimeout(() => { b.textContent = 'Copy'; }, 1500); } }, 'Copy'));
        });
        body.append(...t.questions.map(q => this.question(q)));
        const head = h('button', {
          type: 'button', 'aria-expanded': String(open), 'aria-controls': 'task' + i,
          onclick: () => { const o = body.hidden; body.hidden = !o; head.setAttribute('aria-expanded', String(o)); this.open[o ? 'add' : 'delete'](i); this.saveOpen(); },
        }, h('span.n', String(i + 1)), t.title, h('span.c', full ? 'Done' : `${n} of ${t.questions.length}`));
        return h('section.task' + (full ? '.full' : ''), head, body);
      }));
    this.tasks.scrollTop = top;
  }

  question(q) {
    const { r } = this, solved = r.solved.includes(q.id);
    const msg = h('p.msg', { role: 'status', hidden: true });
    const box = h('div.q', h('p', h('span.port' + (solved ? '.on' : '')), h('span', rich(q.prompt))));
    if (solved) { box.append(h('p.msg.good', `Solved, ${q.points} points`)); if (q.kind !== 'patch') return box; }
    const btn = h('button.btn', { type: 'submit' }, q.kind === 'text' || q.kind === 'choice' ? 'Check answer' : q.button);
    let read = () => '', ui = '';
    const dkey = `draft:${this.r.you || 'me'}:${this.r.id}:${q.id}`;
    const saveDraft = v => { try { v ? localStorage.setItem(dkey, v.slice(0, 6000)) : localStorage.removeItem(dkey); } catch { /* full */ } };
    if (q.kind === 'text') {
      const inp = h('input', { type: 'text', placeholder: q.shape, autocomplete: 'off', spellcheck: false, 'aria-label': plain(q.prompt), value: localStorage.getItem(dkey) || '', oninput: e => saveDraft(e.target.value) });
      inp.setAttribute('autocapitalize', 'off');
      ui = inp; read = () => inp.value;
    } else if (q.kind === 'choice' || q.kind === 'patch') {
      ui = h('div.opts', { role: 'radiogroup', 'aria-label': plain(q.prompt) }, q.options.map(o => h('label', h('input', { type: 'radio', name: q.id, value: o }), o)));
      read = () => $('input:checked', ui)?.value || '';
    } else if (q.kind === 'code') {
      const ta = h('textarea.code', { rows: 4, placeholder: q.shape, spellcheck: false, 'aria-label': plain(q.prompt), value: localStorage.getItem(dkey) || '', oninput: e => saveDraft(e.target.value) });
      ta.setAttribute('autocapitalize', 'off'); ta.setAttribute('autocomplete', 'off');
      ui = ta; read = () => ta.value;
    } else if (q.kind === 'matrix') {
      ui = h('table.matrix', h('thead', h('tr', h('th'), q.cols.map(c => h('th', c)))), h('tbody', q.rows.map((row, i) => h('tr', h('th', row), q.cols.map((c, j) =>
        h('td', { 'data-l': c }, h('select', { name: `${i},${j}`, 'aria-label': `${row}, ${c}` }, h('option', { value: '' }, 'Choose'), q.options.map(o => h('option', o)))))))));
      read = () => Object.fromEntries([...ui.querySelectorAll('select')].map(s => [s.name, s.value]));
    }
    const hintBox = h('p.hint', { hidden: !r.hints[q.id] }, rich(r.hints[q.id] || ''));
    const hintBtn = q.hint && !r.hints[q.id] && !solved ? h('button.btn.quiet', {
      type: 'button', onclick: async () => {
        try { r.hints[q.id] = (await api(this.base + '/hint', { q: q.id })).hint; hintBox.replaceChildren(...rich(r.hints[q.id])); hintBox.hidden = false; hintBtn.remove(); } catch (e) { fail(e); }
      },
    }, 'Show hint') : '';
    box.append(h('form', {
      onsubmit: async e => {
        e.preventDefault(); btn.disabled = true;
        try {
          const a = await api(this.base + '/answer', { q: q.id, value: read() });
          if (a.ok && !solved) return this.solved(q, a);
          msg.textContent = a.message; msg.className = 'msg ' + (a.ok ? 'good' : 'bad'); msg.hidden = false;
        } catch (x) {
          if (x.status === 422) { msg.textContent = x.message; msg.className = 'msg bad'; msg.hidden = false; } else fail(x);
        } finally { btn.disabled = false; }
      },
    }, h('div.ans', ui, btn, hintBtn), msg, hintBox));
    return box;
  }

  solved(q, a) {
    this.r.solved.push(q.id);
    try { localStorage.removeItem(`draft:${this.r.you || 'me'}:${this.r.id}:${q.id}`); } catch { /* ignore */ }
    const i = this.r.tasks.findIndex(t => t.questions.includes(q));
    const full = this.r.tasks[i].questions.every(x => this.r.solved.includes(x.id));
    if (full && i + 1 < this.r.tasks.length) this.open.add(i + 1);
    toast(`${a.message} +${a.points} points`);
    // keep answers being typed in other questions
    const typed = [...this.tasks.querySelectorAll('.q input[type=text]')].map(x => [x.getAttribute('aria-label'), x.value]);
    this.drawPorts([q.id]); this.drawTasks();
    for (const [l, v] of typed) if (v) { const x = [...this.tasks.querySelectorAll('.q input[type=text]')].find(y => y.getAttribute('aria-label') === l); if (x) x.value = v; }
    if (this.r.solved.length === this.r.tasks_q.flat().length) this.tasks.scrollTop = 0;
  }

  /* ---- machine ---- */
  drawOff(note) {
    clearInterval(this.clock); this.terms = []; this.frame = null; this.sel = null; this.r.machine = null;
    this.clearScroll();
    const b = h('button.btn', { onclick: async () => { b.disabled = true; try { this.boot(await api(this.base + '/start', {})); } catch (e) { b.disabled = false; fail(e); } } }, 'Start machine');
    this.machine.replaceChildren(h('div.off', h('h2', note || 'The machine is off'), h('p', `Start it to get your own private target and a terminal to attack it from. It runs for ${this.r.minutes} minutes and you can add more time.`), b));
    this.drawTasks();
  }

  async boot(info, resumed) {
    this.r.machine = info; this.drawTasks();
    if (!resumed && info.boot > 0.2) {
      const bar = h('i');
      this.machine.replaceChildren(h('div.off', h('h2', 'Starting your machine'), h('p', 'Your target is getting an address on the lab network.'), h('div.boot', bar)));
      bar.animate([{ width: '0%' }, { width: '100%' }], { duration: info.boot * 1000, fill: 'forwards' });
      await new Promise(ok => setTimeout(ok, info.boot * 1000));
      if (this.closed) return;
    }
    this.tabs = h('div.tabs'); this.panes = h('div.panes');
    this.left = h('span.left'); this.end = Date.now() + info.left * 1000;
    const act = (name, fn) => h('button.btn.quiet.small', { onclick: fn }, name);
    this.machine.replaceChildren(h('div.on', h('div.status', h('span', 'Target ', h('code', info.ip)), this.left,
      act('Add 30 minutes', async () => { try { const i = await api(this.base + '/extend', {}); this.end = Date.now() + i.left * 1000; this.tick(); } catch (e) { this.lost(e); } }),
      act('Stop', async () => { await api(this.base + '/stop', {}).catch(() => {}); this.drawOff(); })), this.tabs, this.panes));
    clearInterval(this.clock); this.clock = setInterval(() => this.tick(), 1000); this.tick();
    this.terms = [];
    if (info.home) this.makeWeb(info.home);
    try {
      const old = resumed ? await api(this.base + '/terms') : [];
      if (old.length) old.forEach(t => this.addTerm(t, 'Reconnected. Earlier output is not kept.'));
      else await this.newTerm(0);
    } catch (e) { this.lost(e); }
    if (this.terms[0]) this.select(this.terms[0]);
  }

  tick() {
    const s = Math.max(0, Math.round((this.end - Date.now()) / 1000));
    this.left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')} left`;
    this.left.className = 'left' + (s < 300 ? ' low' : '');
    if (!s) this.drawOff('Time is up and the machine stopped');
  }

  lost(e) { if (e.status === 409 && /not running/.test(e.message)) this.drawOff('The machine stopped'); else fail(e); }

  async newTerm(login) {
    try { const t = this.addTerm(await api(this.base + '/term', { login })); this.select(t); } catch (e) { this.lost(e); }
  }

  addTerm(info, note) {
    const term = new Term(this.base, info);
    term.onlost = e => this.lost(e);
    let cached = null;
    try { cached = sessionStorage.getItem('scroll:' + this.r.id + ':' + info.id); } catch { cached = null; }
    if (note && cached) { term.out.innerHTML = cached; term.print('\x1b[30m— reconnected, your session is still running —\x1b[0m'); }
    else if (note) term.print('\x1b[30m' + note + '\x1b[0m');
    else if (!this.terms.length) term.print('\x1b[30mType help to see the commands. Tab completes names, and the up arrow brings back old commands.\x1b[0m');
    const t = { id: info.id, name: info.label, term, el: term.el };
    this.terms.push(t); this.panes.append(t.el);
    return t;
  }

  select(t) { this.sel = t; for (const x of [...this.terms, ...(this.web ? [this.web] : [])]) x.el.hidden = x !== t; this.drawTabs(); t.term?.focus(); }

  drawTabs() {
    const seen = {};
    const tab = t => h('div.tab' + (t === this.sel ? '.sel' : ''), h('button', { type: 'button', 'aria-pressed': String(t === this.sel), onclick: () => this.select(t) }, t.term ? `${t.name}${(seen[t.name] = (seen[t.name] || 0) + 1) > 1 ? ' ' + seen[t.name] : ''}` : t.name),
      t.term && this.terms.length > 1 ? h('button.x', { type: 'button', 'aria-label': 'Close ' + t.name, onclick: () => this.shut(t) }, '×') : '');
    const L = this.r.machine.logins;
    this.tabs.replaceChildren(...this.terms.map(tab), ...(this.web ? [tab(this.web)] : []),
      ...L.map((l, i) => h('button.add', { type: 'button', 'aria-label': `New terminal: ${l}`, onclick: () => this.newTerm(i) }, L.length > 1 ? `+ ${l}` : '+')));
  }

  shut(t) {
    api(`${this.base}/term/${t.id}`, undefined, 'DELETE').catch(() => {});
    this.terms = this.terms.filter(x => x !== t); t.el.remove();
    if (this.sel === t) this.select(this.terms[0]); else this.drawTabs();
  }

  /* ---- lab browser ---- */
  makeWeb(home) {
    this.trail = []; this.url = home;
    this.addr = h('input', { type: 'text', value: home, 'aria-label': 'Address', spellcheck: false, autocomplete: 'off' });
    this.addr.setAttribute('autocapitalize', 'off');
    this.frame = h('iframe', { title: 'Lab website', sandbox: 'allow-scripts allow-forms' });
    this.log = h('div.log', { hidden: true });
    this.logBtn = h('button.btn.quiet.small', { type: 'button', onclick: () => { this.log.hidden = !this.log.hidden; this.frame.hidden = !this.log.hidden; this.logBtn.textContent = this.log.hidden ? 'Requests' : 'Page'; } }, 'Requests');
    const el = h('div.web', { hidden: true }, h('form', { onsubmit: e => { e.preventDefault(); this.nav({ url: this.addr.value, method: 'GET', body: '' }, true); } },
      h('button.btn.quiet.small', { type: 'button', onclick: () => { if (this.trail.length > 1) { this.trail.pop(); this.nav({ url: this.trail.pop(), method: 'GET', body: '' }, true); } } }, 'Back'),
      this.addr, h('button.btn.small', 'Go'), this.logBtn), h('div', { style: 'min-height:0;overflow:auto' }, this.frame, this.log));
    this.web = { name: 'Browser', el }; this.panes.append(el);
    this.nav({ url: home, method: 'GET', body: '' }, true);
  }

  async nav(n, typed) {
    let url = String(n.url);
    if (!typed) { try { url = new URL(url, this.url).href; } catch { return; } }
    try {
      const r = await api(this.base + '/browse', { url, method: String(n.method || 'GET'), body: String(n.body || '') });
      this.addr.value = this.url = r.url; this.trail.push(r.url);
      if (r.error) this.frame.srcdoc = `<p style="font:17px system-ui;padding:24px">${r.error.replace(/[<&]/g, '')}</p>`;
      else this.frame.srcdoc = r.html;
      this.log.replaceChildren(h('p', 'What the browser sent and what came back for the last page.'), ...r.log.flatMap(x => [h('b', 'Request'), h('pre', x.request), h('b', 'Response'), h('pre', x.response)]));
    } catch (e) { this.lost(e); }
  }
}

site = await api('/site').catch(() => site);
route();
