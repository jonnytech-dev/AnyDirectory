/* Overview page */
(function () {
    'use strict';
    const { esc, icon, providerIcon, api, toast, ago, avatar } = AD;
    const $ = (id) => document.getElementById(id);
    const state = { kind: 'users', q: '', integration: 'all', integrations: [] };
    const PLACEHOLDER = { users: 'Search users…', groups: 'Search groups…', ous: 'Search organizational units…' };

    const FILTER_FROM = 6;
    function filterDirs() {
        const q = ($('dirFilter').value || '').trim().toLowerCase();
        $('providerRow').querySelectorAll('.dir-chip[data-find]').forEach(el => { el.hidden = !!q && !el.dataset.find.includes(q); });
    }

    async function loadIntegrations() {
        const row = $('providerRow');
        try {
            const data = await api('GET', '/api/v2/integrations');
            state.integrations = data.integrations;
            // One compact row per directory: icon, name, provider and a status dot. The list scrolls when it
            // is long, and a filter box appears once there are more than FILTER_FROM directories.
            const all = data.integrations;
            $('dirCount').textContent = all.length;
            row.innerHTML = all.map(it => {
                const cls = AD.STATUS_CLASS[it.status] || 's-off';
                return `<a class="dir-chip" href="/directory?integration=${it.id}" data-find="${esc((it.name + ' ' + it.provider_name).toLowerCase())}" title="${esc(it.provider_name)}: ${esc(it.name)} (${esc(it.status_label)})">
                    <span class="dc-icon">${providerIcon(it.provider, 'i')}</span>
                    <span class="dc-text"><span class="dc-name">${esc(it.name)}</span><span class="dc-sub">${esc(it.provider_name)}</span></span>
                    <span class="dc-dot ${cls}" aria-hidden="true"></span><span class="sr-only">${esc(it.status_label)}</span>
                </a>`;
            }).join('') || `<div class="empty"><strong>No directories connected</strong>Add one on the Integrations page.</div>`;
            $('dirFilterWrap').hidden = all.length <= FILTER_FROM;
            filterDirs();
            const sel = $('dirProvider');
            const keep = sel.value;
            sel.innerHTML = '<option value="all">All providers</option>' + data.integrations.filter(i => i.enabled)
                .map(i => `<option value="${i.id}">${esc(i.provider_name)}: ${esc(i.name)}</option>`).join('');
            sel.value = [...sel.options].some(o => o.value === keep) ? keep : 'all';
        } catch (e) {
            row.innerHTML = `<div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div>`;
        }
    }

    async function loadHealth() {
        const line = $('healthLine');
        try {
            const h = await api('GET', '/api/v2/sync/health');
            const o = h.overall;
            const cls = AD.HEALTH_CLASS[o.state] || 's-off';
            let label = o.label;
            if (o.state === 'out_of_sync') label = `Out of sync · ${o.pending} pending change${o.pending === 1 ? '' : 's'}`;
            line.innerHTML = `<span class="pill ${cls}">${esc(label)}</span>` +
                (o.checked_at ? `<span class="checked">Last checked ${esc(ago(o.checked_at))}</span>` : '') +
                (o.state === 'no_rules' || o.state === 'not_runnable' || o.state === 'unknown' || o.state === 'failed'
                    ? `<span class="checked">${esc(o.message || '')}</span>` : '');
            // Pending changes: add up every rule
            const sum = { create: 0, update: 0, move: 0, delete: 0, ignored: 0 };
            let known = false;
            h.rules.forEach(r => { if (r.counts) { known = true; Object.keys(sum).forEach(k => { sum[k] += r.counts[k] || 0; }); } });
            $('pCreate').textContent = known ? sum.create : '–';
            $('pUpdate').textContent = known ? sum.update : '–';
            $('pMove').textContent = known ? sum.move : '–';
            $('pDelete').textContent = known ? sum.delete : '–';
            $('pendingNote').textContent = !h.rules.length ? 'No sync rules yet.'
                : !known ? (h.rules[0].message || 'Not available right now.')
                : (sum.ignored ? `${sum.ignored} item(s) on the keep list are not counted.` : (h.rules.length > 1 ? `Across ${h.rules.length} sync rules.` : `Sync rule: ${h.rules[0].rule_name}.`));
        } catch (e) {
            line.innerHTML = `<span class="pill s-off">Unknown</span><span class="checked">${esc(e.message)}</span>`;
        }
    }

    async function loadSummary() {
        try {
            const s = await api('GET', '/api/v2/directory/summary');
            const n = s.integrations.length;
            // Same as the lists: someone in several directories (same email) counts once
            const u = s.unique || s.totals;
            $('mUsers').textContent = u.users.toLocaleString();
            $('mGroups').textContent = u.groups.toLocaleString();
            $('mOus').textContent = s.totals.ous.toLocaleString();
            const across = n === 1 ? 'In 1 directory' : `Across ${n} directories`;
            $('mUsersNote').textContent = n > 1 && s.totals.users !== u.users ? `${across} · ${s.totals.users.toLocaleString()} accounts in all` : across;
            $('mGroupsNote').textContent = across;
            const ouDirs = s.integrations.filter(i => i.ous !== null && i.ous !== undefined).length;
            $('mOusNote').textContent = ouDirs === n ? across : `In ${ouDirs} of ${n} directories (others have no OUs)`;
            ['mUsersNote', 'mGroupsNote', 'mOusNote'].forEach(id => $(id).title = s.aggregation);
            if (s.errors.length) $('mUsersNote').textContent += ` · ${s.errors.length} could not be read`;
        } catch (e) {
            ['mUsers', 'mGroups', 'mOus'].forEach(id => { $(id).textContent = '–'; });
            $('mUsersNote').textContent = e.message;
        }
    }

    function head(kind) {
        const cols = kind === 'users' ? ['Name', 'Email', 'Provider', 'Status']
            : kind === 'groups' ? ['Name', 'Email', 'Provider', 'Members'] : ['Name', 'Path', 'Provider', 'Kind'];
        $('dirHead').innerHTML = `<tr>${cols.map((c, i) => `<th class="${i === 1 ? 'hide-sm' : ''}">${c}${i === 0 ? ` ${icon('arrow-up', 'i i-sm')}` : ''}</th>`).join('')}</tr>`;
    }

    function cellProvider(r) {
        return AD.directoryLogos(r, state.integrations);
    }

    async function loadDirectory() {
        const body = $('dirBody');
        head(state.kind);
        $('dirSearch').placeholder = PLACEHOLDER[state.kind];
        const qs = new URLSearchParams({ integration: state.integration, q: state.q, per_page: 12 });
        try {
            const d = await api('GET', `/api/v2/directory/${state.kind}?${qs}`);
            const bad = d.sources.filter(s => s.error && s.supported);
            if (!d.items.length) {
                body.innerHTML = `<tr><td colspan="4"><div class="empty"><strong>${state.q ? 'No matches' : 'Nothing here yet'}</strong>${state.q ? 'Try a different search.' : ''}</div></td></tr>`;
            } else if (state.kind === 'users') {
                body.innerHTML = d.items.map(u => {
                    const [cls, label] = AD.USER_STATUS[u.status] || AD.USER_STATUS.unknown;
                    return `<tr><td data-label="Name"><span class="cell-name">${avatar(u.display_name)}<span>${esc(u.display_name)}</span></span></td>
                        <td class="hide-sm" data-label="Email">${esc(u.email || '–')}</td><td data-label="Provider">${cellProvider(u)}</td>
                        <td data-label="Status"><span class="status ${cls}">${label}</span></td></tr>`;
                }).join('');
            } else if (state.kind === 'groups') {
                body.innerHTML = d.items.map(g => `<tr><td data-label="Name"><span class="cell-name"><span>${esc(g.name)}</span></span></td>
                    <td class="hide-sm" data-label="Email">${esc(g.email || '–')}</td><td data-label="Provider">${cellProvider(g)}</td>
                    <td data-label="Members">${g.member_count === null || g.member_count === undefined ? '–' : g.member_count}</td></tr>`).join('');
            } else {
                body.innerHTML = d.items.map(o => `<tr><td data-label="Name">${esc(o.name)}</td><td class="hide-sm" data-label="Path">${esc(o.path || '–')}</td>
                    <td data-label="Provider">${cellProvider(o)}</td><td data-label="Kind">${o.kind === 'administrative_unit' ? 'Administrative unit' : 'Organizational unit'}</td></tr>`).join('');
            }
            $('dirFoot').textContent = `Showing ${d.items.length} of ${d.total.toLocaleString()}` + (bad.length ? ` · ${bad.map(b => b.name).join(', ')} could not be read` : '');
            $('viewAllDirs').href = `/directory?tab=${state.kind}${state.integration !== 'all' ? `&integration=${state.integration}` : ''}`;
        } catch (e) {
            body.innerHTML = `<tr><td colspan="4"><div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div></td></tr>`;
        }
    }

    async function loadActivity() {
        const feed = $('activityFeed');
        if (!feed) return;
        try {
            const d = await api('GET', '/api/v2/activity?category=sync&per_page=5');
            if (!d.items.length) { feed.innerHTML = '<li class="muted">No sync activity yet.</li>'; return; }
            const cls = { success: 's-ok', failed: 's-bad', partial: 's-warn' };
            feed.innerHTML = d.items.map(a => `<li><span class="dot ${cls[a.result] || 's-off'}" title="${esc(a.result_label)}"></span>
                <span class="what">${esc(a.event)}${a.rule ? ` · ${esc(a.rule)}` : ''}<span class="sr-only"> (${esc(a.result_label)})</span></span>
                <span class="when">${esc(ago(a.timestamp))}</span></li>`).join('');
        } catch (e) {
            feed.innerHTML = `<li class="muted">${esc(e.message)}</li>`;
        }
    }

    function loadAll() {
        return Promise.all([loadIntegrations().then(loadDirectory), loadHealth(), loadSummary(), loadActivity()]);
    }

    $('dirTabs').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-kind]');
        if (!b) return;
        state.kind = b.dataset.kind;
        $('dirTabs').querySelectorAll('[data-kind]').forEach(t => t.setAttribute('aria-selected', t === b ? 'true' : 'false'));
        const add = $('dirAdd');
        if (add) add.hidden = state.kind !== 'users';
        loadDirectory();
    });
    $('dirFilter').addEventListener('input', filterDirs);
    $('dirSearch').addEventListener('input', AD.debounce(() => { state.q = $('dirSearch').value.trim(); loadDirectory(); }, 250));
    $('dirProvider').addEventListener('change', () => { state.integration = $('dirProvider').value; loadDirectory(); });
    $('refreshBtn').addEventListener('click', async () => {
        const b = $('refreshBtn');
        b.disabled = true;
        b.querySelector('svg').classList.add('spin');
        try { await loadAll(); toast('Refreshed.', 'info', 1800); } finally { b.disabled = false; b.querySelector('svg').classList.remove('spin'); }
    });
    const openSync = () => AD.sync && AD.sync.open();
    if ($('syncButton')) $('syncButton').addEventListener('click', openSync);
    if ($('reviewChanges')) $('reviewChanges').addEventListener('click', openSync);
    if (AD.sync) AD.sync.onChange(() => { loadHealth(); loadActivity(); loadSummary(); loadDirectory(); });

    loadAll();
})();
