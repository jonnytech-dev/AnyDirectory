/* AnyDirectory - shared browser helpers (every signed-in page loads this).
   No inline event handlers: pages wire their own listeners. */
(function () {
    'use strict';

    const ICONS = '/static/icons.svg';
    // Data the server put in the page: <script id="page-data" type="application/json">
    let pageData = {};
    try { pageData = JSON.parse((document.getElementById('page-data') || {}).textContent || '{}'); } catch (e) { pageData = {}; }
    const csrf = () => (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

    // Text made safe for HTML (contents and attribute values)
    function esc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function icon(name, cls) {
        return `<svg class="${cls || 'i'}" aria-hidden="true" focusable="false"><use href="${ICONS}#${esc(name)}"/></svg>`;
    }

    const PROVIDER_ICON = { google_workspace: 'google', active_directory: 'ad', entra_id: 'entra', ldap: 'ldap' };
    const providerIcon = (type, cls) => icon(PROVIDER_ICON[type] || 'generic', cls);
    const PROVIDER_NAME = { google_workspace: 'Google Workspace', active_directory: 'Active Directory', entra_id: 'Microsoft Entra ID', ldap: 'LDAP Directory' };

    /* How a row names its directory: the provider name, plus the connection
       name when two connections of the same kind exist (so they can be told apart). */
    function directoryLabel(row, integrations) {
        const name = PROVIDER_NAME[row.provider] || row.provider;
        const same = (integrations || []).filter(i => i.provider === row.provider).length;
        return same > 1 ? `${name} · ${row.integration_name}` : name;
    }

    /* The Directory column: logos only, one per directory the record is in
       (row.directories when the server merged the same email across directories).
       The names are in the tooltips and the accessible label. */
    function directoryLogos(row, integrations) {
        const list = row.directories && row.directories.length ? row.directories : [row];
        const names = list.map(e => directoryLabel(e, integrations));
        const label = list.length === 1 ? names[0] : `In ${list.length} directories: ${names.join(', ')}`;
        return `<span class="cell-provider multi" role="img" aria-label="${esc(label)}">${list.map((e, k) =>
            `<span class="dir-logo" title="${esc(names[k])}">${providerIcon(e.provider)}</span>`).join('')}</span>`;
    }

    /* Forms that ask before they submit: <form data-confirm="Delete this?">.
       (No inline onsubmit handlers: the Content-Security-Policy does not allow them.) */
    document.addEventListener('submit', (ev) => {
        const f = ev.target;
        if (f instanceof HTMLFormElement && f.dataset.confirm && !window.confirm(f.dataset.confirm)) ev.preventDefault();
    }, true);

    // JSON request with the CSRF header. Throws Error(message) with .status and .data on failure.
    async function api(method, url, body) {
        const opts = { method, headers: { 'Accept': 'application/json' }, cache: 'no-store', credentials: 'same-origin' };
        if (method !== 'GET') opts.headers['X-CSRF-Token'] = csrf();
        if (body !== undefined && body !== null) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        let res;
        try {
            res = await fetch(url, opts);
        } catch (e) {
            const err = new Error('The server could not be reached. Check your connection and try again.');
            err.status = 0;
            throw err;
        }
        if (res.status === 401) {
            window.location.href = '/login';
            throw new Error('Your session ended. Sign in again.');
        }
        let data = {};
        try { data = await res.json(); } catch (e) { data = {}; }
        if (!res.ok) {
            const err = new Error(data.error || `Request failed (${res.status})`);
            err.status = res.status;
            err.data = data;
            throw err;
        }
        return data;
    }

    function toast(message, type, ms) {
        const box = document.getElementById('toasts');
        if (!box) return;
        const kind = type === 'error' ? 'bad' : type === 'info' ? 'info' : 'ok';
        const el = document.createElement('div');
        el.className = `toast ${kind}`;
        el.setAttribute('role', kind === 'bad' ? 'alert' : 'status');
        el.innerHTML = icon(kind === 'bad' ? 'alert' : kind === 'info' ? 'info' : 'check') + `<div>${esc(message)}</div>`;
        box.appendChild(el);
        setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 250); }, ms || (kind === 'bad' ? 7000 : 3800));
    }

    function ago(iso) {
        if (!iso) return 'never';
        const t = new Date(iso).getTime();
        if (isNaN(t)) return '';
        const s = Math.max(0, Math.round((Date.now() - t) / 1000));
        if (s < 45) return 'just now';
        const m = Math.round(s / 60);
        if (m < 60) return `${m} min ago`;
        const h = Math.round(m / 60);
        if (h < 24) return `${h} hr ago`;
        const d = Math.round(h / 24);
        if (d < 30) return `${d} day${d > 1 ? 's' : ''} ago`;
        return new Date(t).toLocaleDateString();
    }

    function when(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        return d.toLocaleString(undefined, { month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' });
    }

    // integration status -> css class
    const STATUS_CLASS = { connected: 's-ok', demo: 's-ok', unreachable: 's-bad', disabled: 's-off', not_verified: 's-warn' };
    const HEALTH_CLASS = { in_sync: 's-ok', out_of_sync: 's-warn', syncing: 's-warn', failed: 's-bad', unknown: 's-off', not_runnable: 's-off', no_rules: 's-off' };
    const USER_STATUS = { active: ['s-ok', 'Active'], disabled: ['s-off', 'Disabled'], suspended: ['s-warn', 'Suspended'], unknown: ['s-off', 'Unknown'] };

    function initials(name) {
        const words = String(name || '?').replace(/[^\p{L}\p{N} ]/gu, ' ').trim().split(/\s+/);
        return ((words[0] || '?')[0] + (words.length > 1 ? words[words.length - 1][0] : '')).toUpperCase();
    }
    function avatar(name) {
        const colors = ['mint', 'blue', 'pink', 'lavender'];
        let h = 0;
        for (const ch of String(name || '')) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
        return `<span class="avatar ${colors[h % 4]}" aria-hidden="true">${esc(initials(name))}</span>`;
    }

    // ---- dialogs (native <dialog>)
    function openDialog(el) {
        if (typeof el === 'string') el = document.getElementById(el);
        if (!el) return null;
        if (!el.open) el.showModal();
        const first = el.querySelector('[autofocus], input:not([type=hidden]):not([disabled]), select, textarea, button.btn-primary');
        if (first) setTimeout(() => first.focus(), 30);
        return el;
    }
    function closeDialog(el) {
        if (typeof el === 'string') el = document.getElementById(el);
        if (el && el.open) el.close();
    }
    document.addEventListener('click', (ev) => {
        const closer = ev.target.closest('[data-close]');
        if (closer) { closeDialog(closer.closest('dialog')); return; }
        // click on the backdrop closes a dialog
        if (ev.target.tagName === 'DIALOG' && ev.target.classList.contains('dlg') && !ev.target.dataset.sticky) {
            const r = ev.target.getBoundingClientRect();
            if (ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom) ev.target.close();
        }
        // menus close when you click elsewhere
        document.querySelectorAll('details.account-menu[open], details.row-menu[open]').forEach(d => {
            if (!d.contains(ev.target)) d.removeAttribute('open');
        });
    });
    document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') document.querySelectorAll('details.account-menu[open], details.row-menu[open]').forEach(d => d.removeAttribute('open'));
    });

    /* A confirmation dialog built on demand.
       opts: {title, body (HTML, already escaped), confirm, danger, typeToConfirm, code (ask for a 6-digit code), codeHint,
              noCancel (an information box with one button)}
       Resolves to {code} or null when cancelled. */
    function confirmBox(opts) {
        return new Promise((resolve) => {
            const d = document.createElement('dialog');
            d.className = 'dlg';
            const typeField = opts.typeToConfirm ? `
                <div class="form-group"><label class="form-label" for="cf-type">Type <strong>${esc(opts.typeToConfirm)}</strong> to confirm</label>
                <input class="form-input" id="cf-type" autocomplete="off" spellcheck="false"></div>` : '';
            const codeField = opts.code ? `
                <div class="form-group"><label class="form-label" for="cf-code">Your current 6-digit code</label>
                <input class="form-input code-input-sm" id="cf-code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000000">
                <p class="field-hint">${esc(opts.codeHint || 'From your authenticator app. Changes like this need it.')}</p></div>` : '';
            d.innerHTML = `<form method="dialog" class="dlg-inner">
                <div class="dlg-head"><h2>${esc(opts.title || 'Are you sure?')}</h2><button type="button" class="btn btn-icon" data-close aria-label="Close">${icon('x')}</button></div>
                <div class="dlg-body">${opts.body || ''}${typeField}${codeField}<p class="field-error" id="cf-err" hidden></p></div>
                <div class="dlg-foot">${opts.noCancel ? '' : '<button type="button" class="btn" data-close>Cancel</button>'}
                <button type="submit" class="btn ${opts.danger ? 'btn-danger' : 'btn-primary'}" id="cf-ok">${esc(opts.confirm || 'Confirm')}</button></div></form>`;
            document.body.appendChild(d);
            const ok = d.querySelector('#cf-ok');
            const typed = d.querySelector('#cf-type');
            const codeIn = d.querySelector('#cf-code');
            const check = () => { ok.disabled = !!typed && typed.value.trim() !== opts.typeToConfirm; };
            if (typed) { typed.addEventListener('input', check); check(); }
            let result = null;
            d.querySelector('form').addEventListener('submit', (ev) => {
                ev.preventDefault();
                if (typed && typed.value.trim() !== opts.typeToConfirm) return;
                const code = codeIn ? codeIn.value.replace(/\s/g, '') : '';
                if (codeIn && !/^\d{6}$/.test(code) && !/^[A-Za-z0-9-]{8,}$/.test(code)) {
                    const e = d.querySelector('#cf-err'); e.textContent = 'Enter the 6-digit code from your authenticator app.'; e.hidden = false; return;
                }
                result = { code };
                d.close();
            });
            d.addEventListener('close', () => { d.remove(); resolve(result); });
            openDialog(d);
        });
    }

    // Numbered pager. onGo(page) is called with the chosen page.
    function pager(el, page, pages, onGo) {
        if (!el) return;
        if (pages <= 1) { el.innerHTML = ''; return; }
        const nums = [];
        const add = (n) => nums.push(n);
        const win = [1, page - 1, page, page + 1, pages].filter(n => n >= 1 && n <= pages);
        let last = 0;
        [...new Set(win)].sort((a, b) => a - b).forEach(n => { if (n - last > 1) add('…'); add(n); last = n; });
        el.innerHTML = `<button type="button" data-go="${page - 1}" ${page <= 1 ? 'disabled' : ''} aria-label="Previous page">${icon('chevron-left')}</button>` +
            nums.map(n => n === '…' ? '<span class="gap">…</span>' :
                `<button type="button" data-go="${n}" class="${n === page ? 'current' : ''}" ${n === page ? 'aria-current="page"' : ''}>${n}</button>`).join('') +
            `<button type="button" data-go="${page + 1}" ${page >= pages ? 'disabled' : ''} aria-label="Next page">${icon('chevron-right')}</button>`;
        el.querySelectorAll('[data-go]').forEach(b => b.addEventListener('click', () => onGo(parseInt(b.dataset.go, 10))));
    }

    function debounce(fn, ms) {
        let t;
        return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms || 250); };
    }

    // Show / hide password buttons: <button data-reveal="inputId">
    document.addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-reveal]');
        if (!b) return;
        const input = document.getElementById(b.dataset.reveal);
        if (!input) return;
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        b.setAttribute('aria-pressed', show ? 'true' : 'false');
        b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
        b.innerHTML = icon(show ? 'eye-off' : 'eye');
    });

    function params() { return new URLSearchParams(window.location.search); }
    function setParams(obj) {
        const p = params();
        Object.entries(obj).forEach(([k, v]) => { if (v === null || v === undefined || v === '' ) p.delete(k); else p.set(k, v); });
        const qs = p.toString();
        history.replaceState(null, '', window.location.pathname + (qs ? `?${qs}` : ''));
    }

    window.AD = {
        esc, icon, providerIcon, directoryLabel, directoryLogos, PROVIDER_NAME, api, toast, ago, when, avatar, initials,
        openDialog, closeDialog, confirm: confirmBox, pager, debounce, params, setParams,
        STATUS_CLASS, HEALTH_CLASS, USER_STATUS,
        data: pageData, can: pageData.can || {}, caps: pageData.caps || {},
    };
})();
