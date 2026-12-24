/* Directory page: browse and manage users, groups and OUs across integrations.
   The server checks every permission and capability again; this only decides what to show. */
(function () {
    'use strict';
    const { esc, icon, providerIcon, api, toast, avatar } = AD;
    const $ = (id) => document.getElementById(id);
    const CAN = AD.can, CAPS = AD.caps;
    const PER_PAGE = 10;
    const p0 = AD.params();
    const state = {
        integration: p0.get('integration') || 'all',
        kind: ['users', 'groups', 'ous'].includes(p0.get('tab')) ? p0.get('tab') : 'users',
        q: '', ou: '', status: '', page: 1,
        integrations: [], caps: {}, items: [], sources: [],
    };
    const NOUN = { users: ['user', 'users'], groups: ['group', 'groups'], ous: ['organizational unit', 'organizational units'] };

    // ------------------------------------------------------------------ what may be done where
    const byId = (id) => state.integrations.find(i => i.id === Number(id));
    const capsOf = (id) => (state.caps[id] || {}).capabilities || [];
    const blockOf = (id) => (state.caps[id] || {}).write_block || null;
    function allowed(id, cap) {
        const it = byId(id);
        if (!it || !it.enabled || !capsOf(id).includes(cap)) return false;
        if (it.provider === 'active_directory' && blockOf(id)) return false;
        return true;
    }
    const PERM = { create_user: 'create_user', update_user: 'edit_user', delete_user: 'delete_user', create_group: 'create_group',
        update_group: 'edit_group', delete_group: 'delete_group' };
    function may(id, cap) {
        if (cap === 'create_ou' || cap === 'delete_ou') return CAPS.manage_ous && allowed(id, cap);
        return !!CAN[PERM[cap]] && allowed(id, cap);
    }
    const createCap = () => ({ users: 'create_user', groups: 'create_group', ous: 'create_ou' })[state.kind];
    const targets = (cap) => state.integrations.filter(i => may(i.id, cap));

    // ------------------------------------------------------------------ loading
    async function loadIntegrations() {
        const d = await api('GET', '/api/v2/integrations');
        state.integrations = d.integrations;
        await Promise.all(d.integrations.filter(i => i.enabled).map(async (i) => {
            try { state.caps[i.id] = await api('GET', `/api/v2/directory/${i.id}/capabilities`); } catch (e) { state.caps[i.id] = { capabilities: [] }; }
        }));
        if (state.integration !== 'all' && !byId(state.integration)) state.integration = 'all';
        renderSelector();
    }

    function renderSelector() {
        const enabled = state.integrations.filter(i => i.enabled);
        const bad = enabled.filter(i => ['unreachable', 'not_verified'].includes(i.status)).length;
        const on = (v) => String(state.integration) === String(v);
        $('dirSelector').innerHTML =
            `<button type="button" class="dir-chip ${on('all') ? 'selected' : ''}" role="radio" aria-checked="${on('all')}" data-int="all">
                <span class="dc-icon">${icon('layers', 'i')}</span>
                <span class="dc-text"><span class="dc-name">All directories</span><span class="dc-sub">${bad ? `${bad} need${bad === 1 ? 's' : ''} attention` : `${enabled.length} connected`}</span></span>
                <span class="dc-dot ${bad ? 's-warn' : 's-ok'}" aria-hidden="true"></span></button>` +
            state.integrations.map(i => `
            <button type="button" class="dir-chip ${on(i.id) ? 'selected' : ''}" role="radio" aria-checked="${on(i.id)}" data-int="${i.id}"
                data-find="${esc((i.name + ' ' + i.provider_name).toLowerCase())}" title="${esc(i.provider_name)}: ${esc(i.name)} (${esc(i.status_label)})" ${i.enabled ? '' : 'aria-disabled="true"'}>
                <span class="dc-icon">${providerIcon(i.provider, 'i')}</span>
                <span class="dc-text"><span class="dc-name">${esc(i.name)}</span><span class="dc-sub">${esc(i.provider_name)}</span></span>
                <span class="dc-dot ${AD.STATUS_CLASS[i.status] || 's-off'}" aria-hidden="true"></span><span class="sr-only">${esc(i.status_label)}</span></button>`).join('');
        $('dirFilterWrap').hidden = state.integrations.length <= 6;
        filterDirs();
    }

    function filterDirs() {
        const q = ($('dirFilter').value || '').trim().toLowerCase();
        $('dirSelector').querySelectorAll('.dir-chip[data-find]').forEach(el => { el.hidden = !!q && !el.dataset.find.includes(q); });
    }

    async function loadCounts() {
        try {
            const s = await api('GET', `/api/v2/directory/summary?integration=${encodeURIComponent(state.integration)}`);
            // All directories: a user, group or OU found in several directories counts once
            const u = state.integration === 'all' && s.unique ? s.unique : s.totals;
            $('cUsers').textContent = u.users.toLocaleString();
            $('cGroups').textContent = u.groups.toLocaleString();
            const noOus = s.integrations.every(i => i.ous === null || i.ous === undefined);
            $('cOus').textContent = noOus ? '–' : (state.integration === 'all' && s.unique ? s.unique : s.totals).ous.toLocaleString();
        } catch (e) { ['cUsers', 'cGroups', 'cOus'].forEach(id => { $(id).textContent = ''; }); }
    }

    async function loadOuFilter() {
        const sel = $('ouFilter');
        const it = state.integration !== 'all' ? byId(state.integration) : null;
        const show = state.kind === 'users' && it && capsOf(it.id).includes('list_ous');
        sel.hidden = !show;
        $('statusFilter').hidden = state.kind !== 'users';
        if (!show) { state.ou = ''; return; }
        try {
            const d = await api('GET', `/api/v2/directory/${it.id}/org-units`);
            sel.innerHTML = '<option value="">All organizational units</option>' + d.orgUnits.map(o => `<option value="${esc(o.path)}">${esc(o.path)}</option>`).join('');
            sel.value = state.ou;
        } catch (e) { sel.hidden = true; }
    }

    function notices() {
        const out = [];
        const it = state.integration !== 'all' ? byId(state.integration) : null;
        if (it) {
            const block = blockOf(it.id);
            if (block) out.push(['info', block]);
            else if (it.implementation === 'read_only') out.push(['info', `${it.provider_name} is read-only in this version: you can browse it here, but changes are made in ${it.provider_name} itself.`]);
            else if (it.demo_data && it.config_source === 'stored') out.push(['info', 'This connection shows fixed, read-only demo data in Demo mode.']);
            if (state.kind === 'ous' && it.provider === 'entra_id') out.push(['info', 'Microsoft Entra ID has administrative units, not organizational units. They scope admin roles and do not hold users the way an OU does, so they are listed here for reference only.']);
            if (state.kind === 'ous' && it.provider === 'google_workspace') out.push(['info', 'Google org units are read-only here. Create, rename and move them in the Google Admin console; the sync mirrors them to Active Directory.']);
        }
        state.sources.filter(s => s.error && s.supported).forEach(s => out.push(['bad', `${s.name} could not be read: ${s.error}`]));
        $('dirNotice').innerHTML = out.map(([k, t]) => `<div class="notice ${k}" style="margin-bottom:.8rem">${icon(k === 'bad' ? 'alert' : 'info')}<p>${esc(t)}</p></div>`).join('');
    }

    function renderHead() {
        const cols = {
            users: ['Name', 'Email', 'Directory', 'Organizational unit', 'Status'],
            groups: ['Name', 'Email', 'Directory', 'Members', 'Description'],
            ous: ['Name', 'Path', 'Directory', 'Kind'],
        }[state.kind];
        $('head').innerHTML = `<tr>${cols.map((c, i) => `<th scope="col" class="${i === 4 && state.kind === 'groups' ? 'hide-sm' : ''}">${c}${i === 0 ? ` ${icon('arrow-up', 'i i-sm')}` : ''}</th>`).join('')}<th class="col-actions"><span class="sr-only">Actions</span></th></tr>`;
    }

    // One row can stand for the same person or group in several directories:
    // r.directories holds each directory's own record (the server matches them by email).
    const entriesOf = (r) => (r.directories && r.directories.length ? r.directories : [r]);
    const dirCell = (r) => AD.directoryLogos(r, state.integrations);
    function statusCell(r) {
        const list = entriesOf(r);
        const distinct = [...new Set(list.map(e => e.status || 'unknown'))];
        return distinct.map(st => {
            const [cls, label] = AD.USER_STATUS[st] || AD.USER_STATUS.unknown;
            const where = distinct.length > 1 ? list.filter(e => (e.status || 'unknown') === st).map(e => AD.directoryLabel(e, state.integrations)).join(', ') : '';
            return `<span class="status ${cls}"${where ? ` title="${esc(where)}"` : ''}>${label}${where ? `<span class="sr-only"> in ${esc(where)}</span>` : ''}</span>`;
        }).join(' ');
    }

    function actionsFor(r) {
        const list = entriesOf(r);
        if (list.length === 1) return actionsForOne(list[0]).map(a => [...a, 0]);
        // Several directories: each action names the directory it acts on
        const out = [];
        list.forEach((e, d) => actionsForOne(e).forEach(([act, ic, label]) => {
            const where = AD.directoryLabel(e, state.integrations);
            out.push([act, ic, act === 'delete' ? `Delete from ${where}` : `Edit in ${where}`, d]);
        }));
        return out.sort((a, b) => (a[0] === 'delete') - (b[0] === 'delete'));
    }

    function actionsForOne(r) {
        const id = r.integration_id, a = [];
        if (state.kind === 'users') {
            if (may(id, 'update_user')) a.push(['edit', 'edit', 'Edit or set password']);
            if (may(id, 'delete_user')) a.push(['delete', 'trash', 'Delete user']);
        } else if (state.kind === 'groups') {
            if (may(id, 'update_group')) a.push(['edit', 'edit', 'Edit and members']);
            if (may(id, 'delete_group')) a.push(['delete', 'trash', 'Delete group']);
        } else if (r.kind === 'ou' && !r.protected && may(id, 'delete_ou')) {
            a.push(['delete', 'trash', 'Delete (only if empty)']);
        }
        return a;
    }

    function rowMenu(r, i) {
        const acts = actionsFor(r);
        if (!acts.length) return '';
        return `<details class="row-menu"><summary aria-label="Actions for ${esc(r.display_name || r.name)}">${icon('more')}</summary>
            <div class="menu-panel" role="menu">${acts.map(([act, ic, label, d]) => `<button type="button" role="menuitem" data-act="${act}" data-i="${i}" data-d="${d}" class="${act === 'delete' ? 'danger' : ''}">${icon(ic)} ${esc(label)}</button>`).join('')}</div></details>`;
    }

    async function loadList() {
        renderHead();
        $('q').placeholder = `Search ${NOUN[state.kind][1]}…`;
        const qs = new URLSearchParams({ integration: state.integration, q: state.q, page: state.page, per_page: PER_PAGE });
        if (state.kind === 'users') { if (state.ou) qs.set('ou', state.ou); if (state.status) qs.set('status', state.status); }
        const body = $('body');
        try {
            const d = await api('GET', `/api/v2/directory/${state.kind}?${qs}`);
            state.items = d.items;
            state.sources = d.sources;
            notices();
            if (!d.items.length) {
                const filtered = state.q || state.ou || state.status;
                body.innerHTML = `<tr><td colspan="7"><div class="empty"><strong>${filtered ? 'No matches' : `No ${NOUN[state.kind][1]} here`}</strong>${filtered ? 'Try a different search or filter.' : ''}</div></td></tr>`;
            } else if (state.kind === 'users') {
                body.innerHTML = d.items.map((u, i) => {
                    return `<tr><td data-label="Name"><span class="cell-name">${avatar(u.display_name)}<span>${esc(u.display_name)}</span></span></td>
                        <td data-label="Email">${esc(u.email || '–')}</td><td data-label="Directory">${dirCell(u)}</td>
                        <td data-label="OU">${esc(u.ou || '–')}</td><td data-label="Status">${statusCell(u)}</td>
                        <td class="col-actions">${rowMenu(u, i)}</td></tr>`;
                }).join('');
            } else if (state.kind === 'groups') {
                body.innerHTML = d.items.map((g, i) => `<tr><td data-label="Name"><span class="cell-name"><span>${esc(g.name)}</span></span></td>
                    <td data-label="Email">${esc(g.email || '–')}</td><td data-label="Directory">${dirCell(g)}</td>
                    <td data-label="Members">${g.member_count === null || g.member_count === undefined ? '–' : g.member_count}</td>
                    <td class="hide-sm" data-label="Description">${esc(g.description || '')}</td><td class="col-actions">${rowMenu(g, i)}</td></tr>`).join('');
            } else {
                body.innerHTML = d.items.map((o, i) => `<tr><td data-label="Name">${esc(o.name)}${entriesOf(o).some(e => e.protected) ? ' <span class="badge">Base</span>' : ''}</td>
                    <td data-label="Path">${esc(o.path || '–')}</td><td data-label="Directory">${dirCell(o)}</td>
                    <td data-label="Kind">${o.kind === 'administrative_unit' ? 'Administrative unit' : 'Organizational unit'}</td><td class="col-actions">${rowMenu(o, i)}</td></tr>`).join('');
            }
            const from = d.total ? (d.page - 1) * d.per_page + 1 : 0, to = Math.min(d.total, d.page * d.per_page);
            $('showing').textContent = `Showing ${from}–${to} of ${d.total.toLocaleString()} ${NOUN[state.kind][d.total === 1 ? 0 : 1]}`;
            renderPager(d.page, d.pages);
        } catch (e) {
            body.innerHTML = `<tr><td colspan="7"><div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div></td></tr>`;
            $('showing').textContent = '';
            $('pager').innerHTML = '';
        }
        updateChrome();
    }

    function renderPager(page, pages) {
        const el = $('pager');
        if (pages <= 1) { el.innerHTML = ''; return; }
        el.innerHTML = `<button type="button" data-go="${page - 1}" ${page <= 1 ? 'disabled' : ''}>${icon('chevron-left', 'i i-sm')} Previous</button>
            <span class="page-label">Page ${page} of ${pages}</span>
            <button type="button" class="next-accent" data-go="${page + 1}" ${page >= pages ? 'disabled' : ''}>Next ${icon('chevron-right', 'i i-sm')}</button>`;
        el.querySelectorAll('[data-go]').forEach(b => b.addEventListener('click', () => { state.page = +b.dataset.go; loadList(); }));
    }

    function updateChrome() {
        const it = state.integration !== 'all' ? byId(state.integration) : null;
        $('ouTabLabel').textContent = it && it.provider === 'entra_id' ? 'Administrative units' : 'Organizational units';
        const add = $('addBtn');
        if (add) {
            const cap = createCap();
            const list = targets(cap).filter(i => state.integration === 'all' || String(i.id) === String(state.integration));
            add.hidden = !list.length;
            add.dataset.action = `add-${NOUN[state.kind][0].split(' ')[0] === 'organizational' ? 'ou' : NOUN[state.kind][0]}`;
            add.querySelector('span').textContent = state.kind === 'ous' ? 'Add OU' : `Add ${NOUN[state.kind][0]}`;
        }
        const exp = $('exportBtn');
        if (exp) {
            exp.hidden = state.kind !== 'users';
            exp.href = `/api/v2/directory/export.csv?integration=${encodeURIComponent(state.integration)}&q=${encodeURIComponent(state.q)}`;
        }
        AD.setParams({ integration: state.integration === 'all' ? null : state.integration, tab: state.kind === 'users' ? null : state.kind });
    }

    async function reloadAll() {
        await loadIntegrations();
        await Promise.all([loadCounts(), loadOuFilter(), loadList()]);
    }

    // ------------------------------------------------------------------ dialogs
    // The message sits under the form, so a long dialog scrolls to it: an error is never off screen
    function showErr(id, msg) { const e = $(id); e.textContent = msg || ''; e.hidden = !msg; if (msg) e.scrollIntoView({ block: 'nearest' }); }
    const pairedOf = (list) => list.map(i => (state.caps[i.id] || {}).paired).filter(Boolean);
    function whyNot(i, paired) {
        if (paired.includes(i.name)) return 'included through the sync rule';
        if (!i.enabled) return 'disabled';
        if (blockOf(i.id)) return 'follows a sync rule';
        return 'view only';
    }
    // withAll (creating): "All directories" first when a create would reach more than one directory,
    // then each directory that can be chosen, then the others greyed out with the reason
    function dirOptions(sel, list, current, withAll) {
        const paired = pairedOf(list);
        const reach = new Set([...list.map(i => i.name), ...paired]).size;
        const all = withAll && list.length && reach > 1 ? `<option value="all">All directories (${reach})</option>` : '';
        const others = withAll ? state.integrations.filter(i => !list.includes(i))
            .map(i => `<option disabled>${esc(i.provider_name)}: ${esc(i.name)} (${whyNot(i, paired)})</option>`).join('') : '';
        sel.innerHTML = all + list.map(i => `<option value="${i.id}">${esc(i.provider_name)}: ${esc(i.name)}</option>`).join('') + others;
        if (current && list.some(i => String(i.id) === String(current))) sel.value = String(current);
        else if (all) sel.value = 'all';
        else if (list.length) sel.value = String(list[0].id);
    }
    // The connections a create goes to: every allowed one for "All directories", or the one chosen
    const chosen = (sel, cap) => sel.value === 'all' ? targets(cap) : [byId(Number(sel.value))].filter(Boolean);
    function allHint(list) {
        const paired = pairedOf(list);
        const skipped = state.integrations.filter(i => !list.includes(i) && !paired.includes(i.name));
        let text = `Created in ${list.filter(i => !paired.includes(i.name)).map(i => i.name).join(', ')}`;
        if (paired.length) text += `, and in ${paired.join(', ')} through the sync rule`;
        text += '. Every directory is checked for duplicates before anything is created.';
        if (skipped.length) text += ` Not included: ${skipped.map(i => `${i.name} (${whyNot(i, paired)})`).join(', ')}.`;
        return text;
    }
    function pairedHint(id) {
        const it = byId(id); const paired = (state.caps[id] || {}).paired;
        if (!it) return '';
        if (it.provider === 'google_workspace' && paired) return `Created in ${paired} first, then in ${it.name}. If either fails, nothing is left behind.`;
        if (it.provider === 'google_workspace') return `Created in ${it.name} only. No sync rule copies it anywhere yet.`;
        if ((state.caps[id] || {}).follows) return `Created in ${it.name} only. A sync rule writes to ${it.name}, so the new item goes on that rule's ignore list and the sync will not delete it.`;
        return `Created in ${it.name} only.`;
    }

    let userCtx = null;
    async function openUser(row) {
        userCtx = row ? { mode: 'edit', row } : { mode: 'create' };
        const form = $('userForm'); form.reset(); showErr('uErr');
        const list = targets('create_user');
        const editing = !!row;
        $('userDialogTitle').textContent = editing ? `Edit ${row.display_name}` : 'Add user';
        $('uSave').textContent = editing ? 'Save changes' : 'Create user';
        $('uDirWrap').hidden = false;
        $('uDir').disabled = editing;
        if (editing) {
            const it = byId(row.integration_id);
            $('uDir').innerHTML = `<option value="${it.id}">${esc(it.provider_name)}: ${esc(it.name)}</option>`;
        } else {
            dirOptions($('uDir'), list, state.integration !== 'all' ? state.integration : null, true);
        }
        $('uEmail').value = editing ? row.email : '';
        $('uEmail').readOnly = editing;
        $('uFirst').value = editing ? row.first_name : '';
        $('uLast').value = editing ? row.last_name : '';
        $('uPwLegend').textContent = editing ? 'New password (optional)' : 'Password';
        await userDirChanged();
        AD.openDialog('userDialog');
    }

    // With "All directories", org units and groups are offered only when exactly one Google Workspace is included
    function ouSource(sel, cap) {
        const gws = chosen(sel, cap).filter(i => i.provider === 'google_workspace');
        return gws.length === 1 ? gws[0].id : null;
    }
    async function userDirChanged() {
        const all = $('uDir').value === 'all';
        const id = all ? ouSource($('uDir'), 'create_user') : Number($('uDir').value);
        const it = byId(id);
        const editing = userCtx && userCtx.mode === 'edit';
        const isGws = !!(it && it.provider === 'google_workspace');
        const paired = (state.caps[id] || {}).paired;
        $('uDirHint').textContent = editing ? ((state.caps[id] || {}).follows || '') : all ? allHint(targets('create_user')) : pairedHint(id);
        $('uPwHint').textContent = editing
            ? (isGws && paired ? `Leave empty to keep the current password. A new one is set in ${it.name} and ${paired} together.` : 'Leave empty to keep the current password.')
            : 'At least 8 characters.';
        $('uOuWrap').hidden = !isGws;
        $('uGroupsWrap').hidden = !isGws;
        $('uGroups').dataset.loaded = '';
        if (!isGws) return;
        try {
            const [ous, groups] = await Promise.all([
                api('GET', `/api/v2/directory/${id}/org-units`),
                api('GET', `/api/v2/directory/groups?integration=${id}&per_page=100`),
            ]);
            const current = editing ? (userCtx.row.org_unit_path || '/') : '/';
            $('uOu').innerHTML = ous.orgUnits.map(o => `<option value="${esc(o.path)}">${esc(o.path === '/' ? 'Top level (/)' : o.path)}</option>`).join('');
            $('uOu').value = current;
            const mine = new Set(editing ? (userCtx.row.member_of || []) : []);
            $('uGroups').innerHTML = groups.items.length ? groups.items.map(g => `<label><input type="checkbox" value="${esc(g.email)}" ${mine.has(g.email) ? 'checked' : ''}> ${esc(g.name)}<span class="sub">${esc(g.email)}</span></label>`).join('')
                : '<p class="muted" style="margin:.4rem">No groups yet.</p>';
            $('uGroups').dataset.loaded = '1';
        } catch (e) { showErr('uErr', e.message); }
    }

    async function submitUser(ev) {
        ev.preventDefault();
        showErr('uErr');
        const all = $('uDir').value === 'all';
        const id = all ? ouSource($('uDir'), 'create_user') : Number($('uDir').value);
        const it = byId(id);
        const pw = $('uPw').value, pw2 = $('uPw2').value;
        const editing = userCtx.mode === 'edit';
        const email = $('uEmail').value.trim();
        if (!editing && (!email || !$('uFirst').value.trim() || !$('uLast').value.trim() || !pw)) return showErr('uErr', 'Fill in email, first name, last name and password.');
        if ((pw || pw2) && pw !== pw2) return showErr('uErr', 'The two passwords do not match.');
        if (pw && pw.length < 8) return showErr('uErr', 'Use at least 8 characters for the password.');
        const body = { firstName: $('uFirst').value.trim(), lastName: $('uLast').value.trim() };
        if (pw) { body.password = pw; body.confirmPassword = pw2; }
        if (it && it.provider === 'google_workspace') {
            body.orgUnitPath = $('uOu').value || '/';
            // Only when the list loaded, and keeping memberships of groups the list did not show
            // (it shows the first 100): a group that is not on screen is never removed by mistake.
            if ($('uGroups').dataset.loaded === '1') {
                const shown = new Set([...$('uGroups').querySelectorAll('input')].map(c => c.value.toLowerCase()));
                const hidden = editing ? (userCtx.row.member_of || []).filter(g => !shown.has(String(g).toLowerCase())) : [];
                body.groups = [...$('uGroups').querySelectorAll('input:checked')].map(c => c.value).concat(hidden);
            }
        }
        const btn = $('uSave'); btn.disabled = true;
        try {
            let res;
            if (editing) res = await api('PUT', `/api/v2/directory/${id}/users/${encodeURIComponent(userCtx.row.id)}`, body);
            else if (all) res = await api('POST', '/api/v2/directory/many/users', { ...body, email, targets: targets('create_user').map(i => i.id) });
            else res = await api('POST', `/api/v2/directory/${id}/users`, { ...body, email });
            AD.closeDialog('userDialog');
            if (res.partial) toast(res.message, 'error', 15000); else toast(res.message || 'Saved.');
            (res.warnings || []).forEach(w => toast(w, 'error', 9000));
            await Promise.all([loadCounts(), loadList()]);
        } catch (e) { showErr('uErr', e.message); } finally { btn.disabled = false; }
    }

    let groupCtx = null;
    async function openGroup(row) {
        groupCtx = row ? { mode: 'edit', row } : { mode: 'create' };
        $('groupForm').reset(); showErr('gErr');
        const editing = !!row;
        $('groupDialogTitle').textContent = editing ? `Edit ${row.name}` : 'Add group';
        $('gSave').textContent = editing ? 'Save changes' : 'Create group';
        if (editing) {
            const it = byId(row.integration_id);
            $('gDir').innerHTML = `<option value="${it.id}">${esc(it.provider_name)}: ${esc(it.name)}</option>`;
            $('gDir').disabled = true;
        } else {
            $('gDir').disabled = false;
            dirOptions($('gDir'), targets('create_group'), state.integration !== 'all' ? state.integration : null, true);
        }
        $('gName').value = editing ? row.name : '';
        $('gEmail').value = editing ? row.email : '';
        $('gEmail').readOnly = editing;
        $('gDesc').value = editing ? row.description : '';
        groupDirChanged();
        $('gMembersWrap').hidden = !editing;
        $('gMembers').innerHTML = '';
        if (editing) {
            try {
                const m = await api('GET', `/api/v2/directory/${row.integration_id}/groups/${encodeURIComponent(row.id)}/members`);
                $('gMembers').innerHTML = m.members.map(memberRow).join('') || '<p class="muted" id="gNone" style="margin:.4rem">No members yet.</p>';
            } catch (e) { showErr('gErr', e.message); }
        }
        AD.openDialog('groupDialog');
    }
    const memberRow = (email) => `<label><input type="checkbox" value="${esc(email)}" checked> ${esc(email)}</label>`;
    function groupDirChanged() {
        const all = $('gDir').value === 'all';
        const editing = !!(groupCtx && groupCtx.mode === 'edit');
        const list = editing ? [byId(Number($('gDir').value))].filter(Boolean) : chosen($('gDir'), 'create_group');
        const isGws = list.some(i => i.provider === 'google_workspace');
        $('gEmailWrap').hidden = !isGws;
        $('gName').readOnly = editing && !isGws;
        $('gDirHint').textContent = editing ? ((state.caps[Number($('gDir').value)] || {}).follows || '') : all ? allHint(targets('create_group')) : pairedHint(Number($('gDir').value));
    }
    const findPeople = AD.debounce(async () => {
        const q = $('gFind').value.trim();
        const box = $('gMembers');
        box.querySelectorAll('.found').forEach(n => n.remove());
        if (!q || !groupCtx || groupCtx.mode !== 'edit') return;
        try {
            const d = await api('GET', `/api/v2/directory/users?integration=${groupCtx.row.integration_id}&q=${encodeURIComponent(q)}&per_page=8`);
            const have = new Set([...box.querySelectorAll('input')].map(i => i.value));
            d.items.filter(u => u.email && !have.has(u.email)).forEach(u => {
                const l = document.createElement('label');
                l.className = 'found';
                l.innerHTML = `<input type="checkbox" value="${esc(u.email)}"> ${esc(u.display_name)}<span class="sub">${esc(u.email)}</span>`;
                box.prepend(l);
            });
        } catch (e) { /* ignore */ }
    }, 300);

    async function submitGroup(ev) {
        ev.preventDefault();
        showErr('gErr');
        const all = $('gDir').value === 'all';
        const id = Number($('gDir').value);
        const editing = groupCtx.mode === 'edit';
        const body = { name: $('gName').value.trim(), description: $('gDesc').value.trim() };
        if (!body.name) return showErr('gErr', 'A group name is required.');
        if (!editing && chosen($('gDir'), 'create_group').some(i => i.provider === 'google_workspace')) {
            body.email = $('gEmail').value.trim();
            if (!body.email) return showErr('gErr', 'Google groups need an email address.');
        }
        if (editing) body.members = [...$('gMembers').querySelectorAll('input:checked')].map(c => c.value);
        const btn = $('gSave'); btn.disabled = true;
        try {
            const res = editing
                ? await api('PUT', `/api/v2/directory/${id}/groups/${encodeURIComponent(groupCtx.row.id)}`, body)
                : all ? await api('POST', '/api/v2/directory/many/groups', { ...body, targets: targets('create_group').map(i => i.id) })
                : await api('POST', `/api/v2/directory/${id}/groups`, body);
            AD.closeDialog('groupDialog');
            if (res.partial) toast(res.message, 'error', 15000); else toast(res.message || 'Saved.');
            (res.warnings || []).forEach(w => toast(w, 'error', 9000));
            await Promise.all([loadCounts(), loadList()]);
        } catch (e) { showErr('gErr', e.message); } finally { btn.disabled = false; }
    }

    async function openOu() {
        $('ouForm').reset(); showErr('oErr');
        dirOptions($('oDir'), targets('create_ou'), state.integration !== 'all' ? state.integration : null);
        await ouDirChanged();
        AD.openDialog('ouDialog');
    }
    async function ouDirChanged() {
        const id = Number($('oDir').value);
        try {
            const d = await api('GET', `/api/v2/directory/${id}/org-units`);
            $('oParent').innerHTML = d.orgUnits.map(o => `<option value="${esc(o.id)}">${esc(o.path === '/' ? `${o.name} (base)` : o.path)}</option>`).join('');
        } catch (e) { showErr('oErr', e.message); }
    }
    async function submitOu(ev) {
        ev.preventDefault();
        showErr('oErr');
        const name = $('oName').value.trim();
        if (!name) return showErr('oErr', 'Give the OU a name.');
        try {
            const res = await api('POST', `/api/v2/directory/${Number($('oDir').value)}/ous`, { parent: $('oParent').value, name });
            AD.closeDialog('ouDialog');
            toast(res.message || 'Created.');
            await Promise.all([loadCounts(), loadList()]);
        } catch (e) { showErr('oErr', e.message); }
    }

    async function remove(row) {
        const it = byId(row.integration_id);
        const paired = (state.caps[it.id] || {}).paired;
        const label = row.email || row.name;
        let where = `It is deleted from ${esc(it.name)} (${esc(it.provider_name)}).`;
        if (it.provider === 'google_workspace' && paired) where += ` ${esc(paired)} follows at the next sync: it will be deleted there too, unless you keep it in the sync preview.`;
        if (state.kind === 'ous') where = `The OU is deleted from ${esc(it.name)} only if it is empty. Nothing inside is ever deleted with it.`;
        const ok = await AD.confirm({
            title: `Delete ${row.display_name || row.name}?`,
            body: `<p>${where}</p><div class="notice bad">${icon('alert')}<p>This cannot be undone from AnyDirectory.</p></div>`,
            confirm: 'Delete', danger: true,
            typeToConfirm: state.kind === 'ous' ? row.name : label,
        });
        if (!ok) return;
        try {
            const res = await api('DELETE', `/api/v2/directory/${it.id}/${state.kind}/${encodeURIComponent(state.kind === 'ous' ? (row.dn || row.id) : row.id)}`);
            toast(res.message || 'Deleted.');
            await Promise.all([loadCounts(), loadList()]);
        } catch (e) { toast(e.message, 'error'); }
    }

    // ------------------------------------------------------------------ wiring
    $('dirFilter').addEventListener('input', filterDirs);
    $('dirSelector').addEventListener('click', (ev) => {
        const card = ev.target.closest('[data-int]');
        if (!card) return;
        if (card.getAttribute('aria-disabled') === 'true') { toast('This connection is disabled. Turn it on in Integrations to browse it.', 'info'); return; }
        state.integration = card.dataset.int;
        state.page = 1; state.ou = '';
        renderSelector();
        loadCounts(); loadOuFilter(); loadList();
    });
    $('kindTabs').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-kind]');
        if (!b) return;
        state.kind = b.dataset.kind; state.page = 1; state.q = ''; $('q').value = '';
        $('kindTabs').querySelectorAll('[data-kind]').forEach(t => t.setAttribute('aria-selected', t === b ? 'true' : 'false'));
        loadOuFilter(); loadList();
    });
    $('q').addEventListener('input', AD.debounce(() => { state.q = $('q').value.trim(); state.page = 1; loadList(); }, 250));
    $('ouFilter').addEventListener('change', () => { state.ou = $('ouFilter').value; state.page = 1; loadList(); });
    $('statusFilter').addEventListener('change', () => { state.status = $('statusFilter').value; state.page = 1; loadList(); });
    $('refreshBtn').addEventListener('click', async () => {
        const b = $('refreshBtn'); b.disabled = true; b.querySelector('svg').classList.add('spin');
        try { await reloadAll(); } finally { b.disabled = false; b.querySelector('svg').classList.remove('spin'); }
    });
    if ($('addBtn')) $('addBtn').addEventListener('click', () => {
        if (state.kind === 'users') openUser(null); else if (state.kind === 'groups') openGroup(null); else openOu();
    });
    $('body').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-act]');
        if (!b) return;
        b.closest('details').removeAttribute('open');
        const r = state.items[+b.dataset.i];
        const row = entriesOf(r)[+b.dataset.d || 0];     // the record in the chosen directory
        if (b.dataset.act === 'delete') remove(row);
        else if (state.kind === 'users') openUser(row);
        else openGroup(row);
    });
    $('uDir').addEventListener('change', userDirChanged);
    $('gDir').addEventListener('change', groupDirChanged);
    $('oDir').addEventListener('change', ouDirChanged);
    $('gFind').addEventListener('input', findPeople);
    $('userForm').addEventListener('submit', submitUser);
    $('groupForm').addEventListener('submit', submitGroup);
    $('ouForm').addEventListener('submit', submitOu);

    // initial tab state from the address
    $('kindTabs').querySelectorAll('[data-kind]').forEach(t => t.setAttribute('aria-selected', t.dataset.kind === state.kind ? 'true' : 'false'));
    reloadAll().then(() => {
        const add = p0.get('add');
        if (add === 'user' && targets('create_user').length) { state.kind = 'users'; openUser(null); }
        else if (add === 'group' && targets('create_group').length) openGroup(null);
        AD.setParams({ add: null });
    });
})();
