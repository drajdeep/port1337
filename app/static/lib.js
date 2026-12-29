export const $ = (s, el = document) => el.querySelector(s);

/** h('div.name', {props}, ...children) builds an element. Text is always inserted as text. */
export function h(tag, props, ...kids) {
  if (props === null || typeof props !== 'object' || props instanceof Node || Array.isArray(props)) { kids.unshift(props); props = {}; }
  const [name, ...cls] = tag.split('.');
  const el = document.createElement(name || 'div');
  if (cls.length) el.className = cls.join(' ');
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter(k => k !== null && k !== undefined && k !== false));
  return el;
}

export class ApiError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

export async function api(path, body, method) {
  let r;
  try {
    r = await fetch('/api' + path, {
      method: method || (body === undefined ? 'GET' : 'POST'),
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? (method ? '' : undefined) : JSON.stringify(body),
    });
  } catch { throw new ApiError(0, 'The lab server did not answer. Check your network and try again.'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(r.status, typeof data.detail === 'string' ? data.detail : 'Something in that request was not accepted.');
  return data;
}


/** The two institute logos, for the top header. On small white chips so they read on the dark bar. */
export const logos = (size = 34) => h('div.logos',
  h('img', { src: '/static/uem-mark.png', alt: 'UEM', height: size }),
  h('img', { src: '/static/iem-mark.png', alt: 'IEM', height: size }));

/** The credit line, shown small at the foot of each page. */
export const credit = () => h('p.credit', 'Developed and Maintained by Rajdeep Das, IEM-UEM.');

let toastTimer;
export function toast(msg) {
  const t = $('#toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
}

/** Text with `code` parts. */
export const rich = t => t.split('`').map((x, i) => i % 2 ? h('code', x) : x).filter(x => x !== '');
export const plain = t => t.replaceAll('`', '');

/** One port per question, grouped by task. */
export function ports(room, solved, fresh) {
  const total = room.tasks_q.flat().length, done = room.tasks_q.flat().filter(q => solved.includes(q)).length;
  return h('div.ports', { role: 'img', 'aria-label': `${done} of ${total} questions solved` },
    room.tasks_q.map(t => h('div.group', t.map(q => h('span.port' + (solved.includes(q) ? '.on' : '') + (fresh && fresh.includes(q) ? '.new' : ''))))));
}

/** Plain-HTTP pages cannot use navigator.clipboard, so fall back to the older way. */
export async function copy(text) {
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch { /* fall through */ }
  const a = h('textarea', { value: text, style: 'position:fixed;top:0;left:0;opacity:0' });
  document.body.append(a); a.select(); a.setSelectionRange(0, text.length);
  const ok = document.execCommand('copy');
  a.remove();
  return ok;
}
