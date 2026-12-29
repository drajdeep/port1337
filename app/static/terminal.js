import { h, api, toast } from './lib.js';

const ANSI = /\x1b\[(\d*)m/g;

function paint(text) {
  const out = document.createDocumentFragment();
  let cls = '', last = 0, m;
  ANSI.lastIndex = 0;
  const put = s => { if (s) out.append(cls ? h('span.' + cls, s) : s); };
  while ((m = ANSI.exec(text))) {
    put(text.slice(last, m.index));
    cls = m[1] && m[1] !== '0' ? 'a' + m[1] : '';
    last = ANSI.lastIndex;
  }
  put(text.slice(last));
  return out;
}

export class Term {
  constructor(base, info) {
    this.base = base; this.id = info.id; this.label = info.label;
    this.hist = []; this.at = 0; this.queue = []; this.busy = false; this.stop = null;
    this.out = h('div', { 'aria-live': 'polite' });
    this.prompt = h('label');
    this.input = h('input', { type: 'text', autocomplete: 'off', spellcheck: false, 'aria-label': `${info.label} terminal`, enterKeyHint: 'send', onkeydown: e => this.key(e), onpaste: e => this.paste(e) });
    this.input.setAttribute('autocapitalize', 'off'); this.input.setAttribute('autocorrect', 'off');
    this.row = h('div.row', this.prompt, this.input);
    this.screen = h('div.term', { onclick: () => { if (!String(getSelection())) this.input.focus({ preventScroll: true }); } }, this.out, this.row);
    const key = (name, fn) => h('button', { type: 'button', onpointerdown: e => e.preventDefault(), onclick: fn }, name);
    this.el = h('div', this.screen, h('div.keys',
      key('Tab', () => this.complete()), key('Up', () => this.recall(-1)), key('Down', () => this.recall(1)),
      key('Ctrl+C', () => this.interrupt()), key('Ctrl+Z', () => this.control('\x1a', '^Z'))));
    this.setPrompt(info);
  }

  setPrompt(s) {
    this.ps = s.prompt; this.secret = s.secret;
    this.prompt.replaceChildren(paint(s.prompt));
    this.input.type = s.secret ? 'password' : 'text';
  }

  print(text) {
    this.out.append(h('pre', paint(text)));
    while (this.out.childElementCount > 1500) this.out.firstChild.remove();
    this.screen.scrollTop = this.screen.scrollHeight;
  }

  focus() { if (matchMedia('(hover:hover)').matches) this.input.focus({ preventScroll: true }); this.screen.scrollTop = this.screen.scrollHeight; }

  async run(line, echo) {
    if (this.busy) { this.queue.push(line); return; }
    this.busy = true; this.row.hidden = true;
    this.print(this.ps + (echo ?? (this.secret ? '' : line)));
    try {
      const r = await api(`${this.base}/term/${this.id}`, { line });
      if (r.clear) this.out.replaceChildren();
      let cut = false;
      for (const [text, wait] of r.chunks) {
        if (wait) cut = await new Promise(ok => { const t = setTimeout(() => ok(false), wait); this.stop = () => { clearTimeout(t); ok(true); }; });
        this.stop = null;
        if (cut) { this.print('^C'); break; }
        this.print(text.replace(/\n$/, ''));
      }
      this.setPrompt(r);
    } catch (e) {
      this.print('\x1b[31m' + e.message + '\x1b[0m');
      if (e.status === 409 || e.status === 410) this.onlost?.(e);
    }
    this.busy = false; this.row.hidden = false;
    this.screen.scrollTop = this.screen.scrollHeight;
    if (this.queue.length) this.run(this.queue.shift());
    else if (this.el.isConnected && !this.el.hidden) this.focus();
  }

  send() {
    const line = this.input.value;
    this.input.value = '';
    if (line.trim() && !this.secret && this.hist.at(-1) !== line) this.hist.push(line);
    this.at = this.hist.length;
    this.run(line);
  }

  control(ch, shown) { if (!this.busy) { const typed = this.input.value; this.input.value = ''; this.run(ch, typed + shown); } }
  interrupt() { this.queue = []; if (this.busy) this.stop?.(); else this.control('\x03', '^C'); }

  recall(d) {
    if (!this.hist.length || this.secret) return;
    this.at = Math.max(0, Math.min(this.hist.length, this.at + d));
    this.input.value = this.hist[this.at] || '';
    requestAnimationFrame(() => this.input.setSelectionRange(9999, 9999));
  }

  async complete() {
    const line = this.input.value;
    if (this.secret || this.busy) return;
    let opts;
    try { opts = (await api(`${this.base}/term/${this.id}/complete`, { line })).options; } catch (e) { toast(e.message); return; }
    if (!opts.length || this.input.value !== line) return;
    const word = line.split(/[\s|;&<>]/).at(-1);
    let pre = opts[0];
    for (const o of opts) while (!o.toLowerCase().startsWith(pre.toLowerCase())) pre = pre.slice(0, -1);
    const full = opts.length === 1 && !pre.endsWith('/') ? pre + ' ' : pre;
    if (pre.length >= word.length && full !== word) this.input.value = line.slice(0, line.length - word.length) + full;
    if (opts.length > 1 && pre.length <= word.length) this.print(this.ps + line + '\n' + opts.join('  '));
  }

  paste(e) {
    const t = (e.clipboardData || window.clipboardData).getData('text');
    if (!/\n/.test(t.trim())) return;
    e.preventDefault();
    const lines = t.replace(/\r/g, '').split('\n').filter(l => l.trim()).slice(0, 30);
    lines[0] = this.input.value + lines[0];
    this.input.value = '';
    lines.forEach(l => this.run(l));
  }

  key(e) {
    const c = e.ctrlKey && !e.metaKey && !e.altKey;
    const k = e.key.toLowerCase();
    if (e.key === 'Enter') { e.preventDefault(); this.send(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); this.recall(-1); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); this.recall(1); }
    else if (e.key === 'Tab' && !e.shiftKey && this.input.value) { e.preventDefault(); this.complete(); }
    else if (c && k === 'c' && !String(getSelection()) && this.input.selectionStart === this.input.selectionEnd) { e.preventDefault(); this.interrupt(); }
    else if (c && k === 'z' && !this.input.value) { e.preventDefault(); this.control('\x1a', '^Z'); }
    else if (c && k === 'd' && !this.input.value) { e.preventDefault(); this.control('\x04', ''); }
    else if (c && k === 'l') { e.preventDefault(); this.out.replaceChildren(); }
  }
}
