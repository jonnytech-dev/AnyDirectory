/* Activity page: the audit log with filters, paging, details and CSV export. */
(function () {
    'use strict';

    // "rule:1" / "integration:2" are ids: show the name the row already carries instead
    function shownTarget(a) {
        const t = a.target || '';
        if (!t || t === 'system') return '';
        if (t.startsWith('rule:')) return a.rule || '';
        if (t.startsWith('integration:')) return a.integration ? '' : t;
        return t.replace(/^(user|group|ou):/, '');
    }

    const { esc, icon, providerIcon, api, toast } = AD;
    const $ = (id) => document.getElementById(id);
    const state = { category: 'all', page: 1, per_page: 10, integrations: [], optionsLoaded: false };
    const RESULT = { success: 's-ok', failed: 's-bad', partial: 's-warn' };
    const CAT_ICON = { sync: 'sync', directory: 'edit', auth: 'signin', integration: 'plug', settings: 'gear' };
    const EVENT_ICON = { create_group: 'users', create_user: 'user', delete_user: 'trash', delete_group: 'trash', delete_ou: 'trash',
        integration_test: 'plug', connection_test: 'plug', reset_password_changed: 'key', reset_code_requested: 'key', password_change: 'key',
        account_password_reset: 'key', sync_preview: 'layers', logout: 'logout', export_activity: 'download', export_users: 'download' };

    function iso(d) { return d.toISOString().slice(0, 10); }
    function range() {
        const v = $('fRange').value;
        if (v === 'all') return {};
        if (v === 'custom') return { start: $('fStart').value, end: $('fEnd').value };
        const d = new Date(Date.now() - (parseInt(v, 10) - (v === '1' ? 0 : 1)) * 86400000);
        return v === '1' ? { start: iso(new Date(Date.now() - 86400000)) } : { start: iso(d) };
    }
    function query(extra) {
        const p = new URLSearchParams({ category: state.category, q: $('q').value.trim(), action: $('fAction').value,
            integration: $('fIntegration').value, result: $('fResult').value, ...range(), ...(extra || {}) });
        [...p.keys()].forEach(k => { if (!p.get(k)) p.delete(k); });
        return p;
    }

    async function load() {
        const p = query({ page: state.page, per_page: state.per_page });
        if (!state.optionsLoaded) p.set('options', '1');
        const body = $('body');
        try {
            const d = await api('GET', `/api/v2/activity?${p}`);
            if (d.options) fillOptions(d.options);
            if (!d.items.length) {
                body.innerHTML = '<tr><td colspan="6"><div class="empty"><strong>No activity found</strong>Try a wider date range or fewer filters.</div></td></tr>';
            } else {
                body.innerHTML = d.items.map(a => {
                    const it = state.integrations.find(i => i.id === a.integration_id);
                    const integ = a.integration ? `<span class="cell-provider">${it ? providerIcon(it.provider) : icon('generic')}<span>${esc(a.integration)}</span></span>` : '<span class="dim">—</span>';
                    return `<tr class="clickable" data-id="${a.id}" tabindex="0" aria-label="${esc(a.event)} details">
                        <td data-label="When" class="nowrap">${esc(AD.when(a.timestamp))}</td>
                        <td data-label="Event"><span class="cell-provider">${icon(EVENT_ICON[a.action] || CAT_ICON[a.category] || 'info')}<span>${esc(a.event)}${shownTarget(a) ? ` <span class="cell-sub">${esc(shownTarget(a))}</span>` : ''}</span></span></td>
                        <td data-label="Integration">${integ}</td>
                        <td data-label="By">${esc(a.actor === 'self-service' ? 'Self-service reset' : a.actor)}</td>
                        <td data-label="Result"><span class="pill round ${RESULT[a.result] || 's-off'}">${esc(a.result_label)}</span></td>
                        <td class="col-actions">${icon('chevron-right')}</td></tr>`;
                }).join('');
            }
            const from = d.total ? (d.page - 1) * d.per_page + 1 : 0, to = Math.min(d.total, d.page * d.per_page);
            $('showing').textContent = `Showing ${from}–${to} of ${d.total.toLocaleString()} event${d.total === 1 ? '' : 's'}`;
            AD.pager($('pager'), d.page, d.pages, (n) => { state.page = n; load(); });
            $('exportBtn').href = `/api/v2/activity/export.csv?${query()}`;
        } catch (e) {
            body.innerHTML = `<tr><td colspan="6"><div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div></td></tr>`;
            $('showing').textContent = '';
        }
    }

    function fillOptions(o) {
        state.optionsLoaded = true;
        state.integrations = o.integrations;
        $('fAction').innerHTML = '<option value="">All event types</option>' + o.actions.map(a => `<option value="${esc(a.key)}">${esc(a.label)}</option>`).join('');
        $('fIntegration').innerHTML = '<option value="all">All integrations</option>' + o.integrations.map(i => `<option value="${i.id}">${esc(i.name)}</option>`).join('');
        $('fResult').innerHTML = '<option value="">All results</option>' + o.results.map(r => `<option value="${esc(r.key)}">${esc(r.label)}</option>`).join('');
        // provider icons for the integration column
        api('GET', '/api/v2/integrations').then(d => { state.integrations = d.integrations; }).catch(() => {});
    }

    function renderValue(v) {
        if (v === null || v === undefined) return '<span class="dim">—</span>';
        if (typeof v === 'boolean') return v ? 'Yes' : 'No';
        if (Array.isArray(v)) return v.length ? `<ul class="info-list" style="margin:0">${v.slice(0, 30).map(x => `<li>${typeof x === 'object' ? esc(JSON.stringify(x)) : esc(x)}</li>`).join('')}</ul>` : '<span class="dim">none</span>';
        if (typeof v === 'object') return `<dl class="kv">${Object.entries(v).map(([k, x]) => `<dt>${esc(k)}</dt><dd>${renderValue(x)}</dd>`).join('')}</dl>`;
        return esc(v);
    }

    async function openDetail(id) {
        $('detailBody').innerHTML = '<div class="skeleton" style="width:70%"></div>';
        AD.openDialog('detailDialog');
        try {
            const a = await api('GET', `/api/v2/activity/${id}`);
            $('detailTitle').textContent = a.event;
            $('detailBody').innerHTML = `<dl class="kv" style="margin-bottom:1.2rem">
                <dt>When</dt><dd>${esc(AD.when(a.timestamp))}</dd>
                <dt>Result</dt><dd><span class="pill round ${RESULT[a.result] || 's-off'}">${esc(a.result_label)}</span></dd>
                <dt>Performed by</dt><dd>${esc(a.actor)}</dd>
                <dt>Target</dt><dd>${esc(shownTarget(a) || '–')}</dd>
                <dt>Integration</dt><dd>${esc(a.integration || '—')}</dd>
                <dt>Sync rule</dt><dd>${esc(a.rule || '—')}</dd>
                <dt>From address</dt><dd>${esc(a.source || '—')}</dd>
                <dt>Event code</dt><dd><code>${esc(a.action)}</code></dd></dl>
                <h3 style="font-size:1rem;margin-bottom:.6rem">Details</h3>${a.details ? renderValue(a.details) : '<p class="muted">No further details.</p>'}
                <p class="field-hint" style="margin-top:1rem">Passwords, codes and secrets are never recorded.</p>`;
        } catch (e) { $('detailBody').innerHTML = `<div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div>`; }
    }

    $('catTabs').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-cat]');
        if (!b) return;
        state.category = b.dataset.cat; state.page = 1;
        $('catTabs').querySelectorAll('[data-cat]').forEach(t => t.setAttribute('aria-selected', t === b ? 'true' : 'false'));
        load();
    });
    ['fAction', 'fIntegration', 'fResult', 'fStart', 'fEnd'].forEach(id => $(id).addEventListener('change', () => { state.page = 1; load(); }));
    $('fRange').addEventListener('change', () => { $('customRange').hidden = $('fRange').value !== 'custom'; state.page = 1; load(); });
    $('q').addEventListener('input', AD.debounce(() => { state.page = 1; load(); }, 300));
    $('refreshBtn').addEventListener('click', () => { load(); toast('Refreshed.', 'info', 1500); });
    $('body').addEventListener('click', (ev) => { const r = ev.target.closest('tr[data-id]'); if (r) openDetail(r.dataset.id); });
    $('body').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { const r = ev.target.closest('tr[data-id]'); if (r) openDetail(r.dataset.id); } });

    load();
})();
