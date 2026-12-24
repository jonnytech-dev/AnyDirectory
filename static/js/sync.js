/* Sync preview and apply (Overview and Integrations pages).
   The preview never changes anything. Applying needs the Run sync permission
   (checked by the server), then a confirmation; deletions need the count typed. */
(function () {
    'use strict';
    const { esc, icon, api, toast } = AD;
    const dlg = document.getElementById('syncDialog');
    if (!dlg) return;
    const box = document.getElementById('syncPreviewContent');
    const confirmBtn = document.getElementById('confirmSyncBtn');
    const ruleSelect = document.getElementById('syncRuleSelect');
    const emailBtn = document.getElementById('emailToggleBtn');
    const CAN = AD.can;
    const SHOW = 5;

    let rules = [];
    let ruleId = null;
    let lastPreview = null;
    let ignorable = [];
    const listeners = [];

    function currentRule() { return rules.find(r => r.id === ruleId) || null; }

    async function loadRules() {
        const data = await api('GET', '/api/v2/integrations');
        rules = data.rules || [];
        return rules;
    }

    function ruleLine(rule) {
        if (!rule) return '';
        return `${esc(rule.source ? rule.source.name : '?')} ${icon('arrow-right', 'i i-sm')} ${esc(rule.destination ? rule.destination.name : '?')} · one-way, ${rule.source ? esc(rule.source.provider_name) : ''} is the source of truth`;
    }

    async function open(id) {
        AD.openDialog(dlg);
        box.innerHTML = '<div class="skeleton" style="width:60%;margin-bottom:.6rem"></div><div class="skeleton" style="width:85%"></div>';
        if (confirmBtn) confirmBtn.disabled = true;
        try {
            await loadRules();
        } catch (e) {
            box.innerHTML = `<div class="sp-error">${esc(e.message)}</div>`;
            return;
        }
        if (!rules.length) {
            box.innerHTML = `<div class="empty"><strong>No sync rules yet</strong>Add a rule on the Integrations page to keep two directories in step.</div>`;
            document.getElementById('syncRuleLine').textContent = '';
            return;
        }
        const usable = rules.filter(r => r.enabled);
        ruleId = id || (usable[0] || rules[0]).id;
        const pick = document.getElementById('syncRulePick');
        pick.hidden = rules.length < 2;
        ruleSelect.innerHTML = rules.map(r => `<option value="${r.id}" ${r.id === ruleId ? 'selected' : ''}>${esc(r.name)}${r.enabled ? '' : ' (off)'}</option>`).join('');
        loadEmail();
        await refresh();
    }

    async function refresh() {
        const rule = currentRule();
        document.getElementById('syncRuleLine').innerHTML = ruleLine(rule);
        if (rule && !rule.runnable) {
            box.innerHTML = `<div class="notice info">${icon('info')}<p>${esc(rule.not_runnable_reason)}</p></div>`;
            if (confirmBtn) confirmBtn.disabled = true;
            return;
        }
        box.innerHTML = '<div class="skeleton" style="width:60%;margin-bottom:.6rem"></div><div class="skeleton" style="width:85%"></div>';
        try {
            lastPreview = await api('GET', `/api/sync-preview?rule=${encodeURIComponent(ruleId)}`);
            render(lastPreview);
        } catch (e) {
            box.innerHTML = `<div class="sp-error">Could not load the preview: ${esc(e.message)}</div>`;
            if (confirmBtn) confirmBtn.disabled = true;
        }
    }

    function btnFor(kind, item) {
        if (!CAN.trigger_sync) return '';
        ignorable.push(item);
        const i = ignorable.length - 1;
        return kind === 'keep'
            ? `<button type="button" class="sp-btn" data-keep="${i}" title="Leave this in the destination. The sync will skip it.">Keep</button>`
            : `<button type="button" class="sp-btn sp-btn-quiet" data-unkeep="${i}" title="Let the sync delete this again.">Stop keeping</button>`;
    }
    const row = (cls, main, sub, button) => `<div class="sp-row ${cls}"><div class="sp-main">${main}${sub ? `<div class="sp-sub">${sub}</div>` : ''}</div>${button || ''}</div>`;
    function rows(list) {
        if (list.length <= SHOW) return list.join('');
        return list.slice(0, SHOW).join('') + `<div class="sp-rest" hidden>${list.slice(SHOW).join('')}</div>` +
            `<button type="button" class="sp-more" data-all="${list.length}">Show all ${list.length}</button>`;
    }
    const section = (cls, title, count, body, openIt) => `<details class="sp-section ${cls}" ${openIt ? 'open' : ''}><summary><span>${title}</span><span class="sp-count">${count}</span></summary>${body}</details>`;
    const sub = (text, note) => `<div class="sp-subtitle">${text}${note ? ` <span>${note}</span>` : ''}</div>`;

    function render(p) {
        ignorable = [];
        if (p.error) {
            box.innerHTML = `<div class="sp-error">${esc(p.error)}</div>`;
            if (confirmBtn) confirmBtn.disabled = true;
            return;
        }
        const e = esc;
        const dest = (currentRule() && currentRule().destination) ? currentRule().destination.name : 'the destination';
        const ousCreate = p.ous_to_create || [], ous = p.ous_to_delete || [], membership = p.group_membership_changes || [];
        const usersDel = p.users_to_delete.filter(u => !u.ignored), groupsDel = p.groups_to_delete.filter(g => !g.ignored);
        const ousDel = ous.filter(o => !o.ignored && o.action === 'delete'), ousHeld = ous.filter(o => !o.ignored && o.action === 'not_empty');
        const usersKept = p.users_to_delete.filter(u => u.ignored), groupsKept = p.groups_to_delete.filter(g => g.ignored), ousKept = ous.filter(o => o.ignored);
        const nCreate = ousCreate.length + p.users_to_create.length + p.groups_to_create.length;
        const nUpdate = p.users_to_update.length + p.groups_to_update.length;
        const nDelete = usersDel.length + groupsDel.length + ousDel.length;
        const nKept = usersKept.length + groupsKept.length + ousKept.length;

        let html = '<div class="sp-summary">';
        if (nCreate) html += `<span class="sp-chip sp-create">${nCreate} to create</span>`;
        if (nUpdate) html += `<span class="sp-chip sp-update">${nUpdate} to update</span>`;
        if (membership.length) html += `<span class="sp-chip sp-member">${membership.length} membership change${membership.length > 1 ? 's' : ''}</span>`;
        html += nDelete ? `<span class="sp-chip sp-delete">${nDelete} to delete</span>` : '<span class="sp-chip sp-none">0 to delete</span>';
        if (nKept) html += `<span class="sp-chip sp-ignored">${nKept} kept</span>`;
        html += '</div>';
        const total = nCreate + nUpdate + nDelete + membership.length;
        if (!total) html += `<div class="sp-allgood">Everything is already in sync.${nKept ? ` ${nKept} kept item${nKept > 1 ? 's are' : ' is'} left alone.` : ''}</div>`;
        if (nDelete + ousHeld.length + nKept > 0) {
            html += `<p class="sp-help"><strong>Keep</strong> leaves an item in ${e(dest)}; the sync skips it until you stop keeping it.${CAN.trigger_sync ? ' The full list is under Settings, Ignore list.' : ''}</p>`;
        }
        if (nDelete) {
            let body = '';
            if (usersDel.length) body += sub(`Users (${usersDel.length})`) + rows(usersDel.map(u => row('sp-del', e(u.email), '', btnFor('keep', { type: 'user', identifier: u.email, name: u.name || u.email }))));
            if (groupsDel.length) body += sub(`Groups (${groupsDel.length})`) + rows(groupsDel.map(g => row('sp-del', e(g.name), '', btnFor('keep', { type: 'group', identifier: g.sam_name, name: g.name }))));
            if (ousDel.length) body += sub(`Organizational units (${ousDel.length})`, 'deleted only if still empty') + rows(ousDel.map(o => row('sp-del', e(o.name), e(o.dn), btnFor('keep', { type: 'ou', identifier: o.identifier, name: o.name }))));
            html += section('sp-sec-delete', `Will be deleted from ${e(dest)}`, nDelete, body, true);
        }
        const guarded = (p.protected_users || []).concat(p.protected_groups || []);
        if (guarded.length) html += section('sp-sec-held', `Left alone: protected in ${e(dest)}`, guarded.length, rows(guarded.map(g => row('sp-held', e(g.name), e(g.detail)))), true);
        if (ousHeld.length) html += section('sp-sec-held', 'Not deleted yet: still in use', ousHeld.length, rows(ousHeld.map(o => row('sp-held', e(o.name), `${e(o.dn)}<br>Still holds ${o.remaining} object${o.remaining > 1 ? 's' : ''}.`))), true);
        if (nCreate) {
            let body = '';
            if (ousCreate.length) body += sub(`Organizational units (${ousCreate.length})`) + rows(ousCreate.map(o => row('sp-new', e(o.name), e(o.dn))));
            if (p.users_to_create.length) body += sub(`Users (${p.users_to_create.length})`) + rows(p.users_to_create.map(u => row('sp-new', e(u.email))));
            if (p.groups_to_create.length) body += sub(`Groups (${p.groups_to_create.length})`) + rows(p.groups_to_create.map(g => row('sp-new', `${e(g.name)} <span class="sp-dim">(${e(g.email)})</span>`)));
            html += section('sp-sec-create', 'Will be created', nCreate, body, nCreate <= 3);
        }
        if (nUpdate) {
            let body = '';
            if (p.users_to_update.length) body += sub(`Users (${p.users_to_update.length})`) + rows(p.users_to_update.map(u => {
                const c = u.changes || {}, labels = [];
                if (c.firstName !== undefined) labels.push('first name');
                if (c.lastName !== undefined) labels.push('last name');
                if (c.organizationalUnit !== undefined) labels.push(`moves to ${e(c.organizationalUnit)}`);
                return row('sp-upd', `${e(u.email)}${labels.length ? ` <span class="sp-dim">(${labels.join(', ')})</span>` : ''}`);
            }));
            if (p.groups_to_update.length) body += sub(`Groups (${p.groups_to_update.length})`) + rows(p.groups_to_update.map(g => row('sp-upd', e(g.name))));
            html += section('sp-sec-update', 'Will be updated', nUpdate, body, nUpdate <= 3);
        }
        if (membership.length) {
            html += section('sp-sec-member', 'Group membership', membership.length, rows(membership.map(c => row('sp-mem',
                `<strong>${e(c.name)}</strong>` +
                ((c.add || []).length ? `<div class="sp-add">+ Add: ${c.add.map(e).join(', ')}</div>` : '') +
                ((c.remove || []).length ? `<div class="sp-remove">− Remove: ${c.remove.map(e).join(', ')}</div>` : '')))), membership.length <= 3);
        }
        if (nKept) {
            const why = n => n ? `<span class="sp-why">Why: ${e(n)}</span>` : '';
            const list = usersKept.map(u => row('sp-kept', e(u.email), why(u.note), btnFor('stop', { type: 'user', identifier: u.email, name: u.name || u.email })))
                .concat(groupsKept.map(g => row('sp-kept', e(g.name), why(g.note), btnFor('stop', { type: 'group', identifier: g.sam_name, name: g.name }))))
                .concat(ousKept.map(o => row('sp-kept', e(o.name), `${e(o.dn)}${o.note ? '<br>' : ''}${why(o.note)}`, btnFor('stop', { type: 'ou', identifier: o.identifier, name: o.name }))));
            html += section('sp-sec-ignored', `Kept in ${e(dest)}`, nKept, rows(list), true);
        }
        box.innerHTML = html;
        if (confirmBtn) {
            confirmBtn.disabled = total === 0;
            confirmBtn.dataset.deletes = nDelete;
            confirmBtn.textContent = nDelete ? `Apply sync (${nDelete} deletion${nDelete > 1 ? 's' : ''})` : 'Apply sync';
            confirmBtn.classList.toggle('btn-danger', nDelete > 0);
            confirmBtn.classList.toggle('btn-primary', nDelete === 0);
        }
    }

    // Keep / stop keeping, "show all", wired once by delegation
    box.addEventListener('click', async (ev) => {
        const more = ev.target.closest('.sp-more');
        if (more) {
            const rest = more.previousElementSibling;
            rest.hidden = !rest.hidden;
            more.textContent = rest.hidden ? `Show all ${more.dataset.all}` : 'Show fewer';
            return;
        }
        const keep = ev.target.closest('[data-keep]');
        if (keep) {
            const it = ignorable[+keep.dataset.keep];
            const r = keep.closest('.sp-row');
            if (r.querySelector('.sp-note-edit')) return;
            keep.hidden = true;
            const ed = document.createElement('div');
            ed.className = 'sp-note-edit';
            ed.innerHTML = '<input type="text" maxlength="200" placeholder="Why keep it? (optional)" aria-label="Why keep it?"><button type="button" class="sp-btn">Keep</button><button type="button" class="sp-btn sp-btn-quiet">Cancel</button>';
            r.appendChild(ed);
            const input = ed.querySelector('input');
            const save = async () => {
                try {
                    await api('POST', '/api/ignored-items', { type: it.type, identifier: it.identifier, reason: input.value, rule_id: ruleId });
                    toast(`${it.name} will be kept`);
                    await refresh(); notify();
                } catch (e) { toast(e.message, 'error'); }
            };
            ed.querySelectorAll('button')[0].addEventListener('click', save);
            ed.querySelectorAll('button')[1].addEventListener('click', () => { ed.remove(); keep.hidden = false; });
            input.addEventListener('keydown', k => { if (k.key === 'Enter') save(); });
            input.focus();
            return;
        }
        const unkeep = ev.target.closest('[data-unkeep]');
        if (unkeep) {
            const it = ignorable[+unkeep.dataset.unkeep];
            try {
                await api('DELETE', `/api/ignored-items/${encodeURIComponent(it.type)}/${encodeURIComponent(it.identifier)}?rule=${encodeURIComponent(ruleId)}`);
                toast(`${it.name} is no longer kept`);
                await refresh(); notify();
            } catch (e) { toast(e.message, 'error'); }
        }
    });

    ruleSelect.addEventListener('change', () => { ruleId = parseInt(ruleSelect.value, 10); refresh(); });

    async function loadEmail() {
        try {
            const d = await api('GET', '/api/settings/email');
            emailBtn.setAttribute('aria-checked', d.send_emails ? 'true' : 'false');
        } catch (e) { /* the switch stays off */ }
    }
    emailBtn.addEventListener('click', async () => {
        if (emailBtn.disabled) return;
        const on = emailBtn.getAttribute('aria-checked') === 'true';
        try {
            await api('POST', '/api/settings/email', { send_emails: !on });
            emailBtn.setAttribute('aria-checked', on ? 'false' : 'true');
            toast(on ? 'New users will not be emailed. Their first passwords are shown to you after the sync.' : 'New users will be emailed their first password.');
        } catch (e) { toast(e.message, 'error'); }
    });

    if (confirmBtn) confirmBtn.addEventListener('click', async () => {
        const rule = currentRule();
        const deletes = parseInt(confirmBtn.dataset.deletes || '0', 10);
        const ok = await AD.confirm({
            title: 'Apply this sync?',
            body: `<p>${esc(rule ? rule.destination.name : 'The destination')} will be changed to match ${esc(rule ? rule.source.name : 'the source')}, exactly as previewed.</p>` +
                (deletes ? `<div class="notice bad">${icon('alert')}<p>This deletes ${deletes} item${deletes > 1 ? 's' : ''}. Deleted accounts cannot be brought back by ${esc('AnyDirectory')}.</p></div>` : ''),
            confirm: deletes ? `Apply and delete ${deletes}` : 'Apply sync',
            danger: deletes > 0,
            typeToConfirm: deletes ? `delete ${deletes}` : null,
        });
        if (!ok) return;
        confirmBtn.disabled = true;
        confirmBtn.innerHTML = '<span class="loading"></span> Syncing…';
        try {
            const data = await api('POST', '/api/sync', { rule_id: ruleId });
            AD.closeDialog(dlg);
            const failures = (data.differences || []).filter(d => d.action && String(d.action).endsWith('_failed'));
            if (!data.success) toast('The sync failed. Nothing more was changed after the error. See Activity for details.', 'error');
            else if (!failures.length) toast('Sync applied.');
            else {
                toast(`Sync finished with ${failures.length} problem${failures.length > 1 ? 's' : ''}. The other changes were made; these were not:`, 'error', 9000);
                failures.slice(0, 5).forEach(f => toast(`${f.type} ${f.email || f.name || ''}: ${f.error || f.action}`, 'error', 10000));
            }
            if (data.pending_credentials && data.pending_credentials.length) {
                document.getElementById('credentialsList').innerHTML = data.pending_credentials.map(c =>
                    `<div class="cred"><strong>${esc(c.name)}</strong><div class="muted">${esc(c.email)}</div><code>${esc(c.temp_password)}</code></div>`).join('');
                AD.openDialog('credentialsDialog');
            }
        } catch (e) {
            toast(`Sync not applied: ${e.message}`, 'error');
        } finally {
            confirmBtn.disabled = false;
            confirmBtn.textContent = 'Apply sync';
            notify();
        }
    });

    function notify() { listeners.forEach(fn => { try { fn(); } catch (e) { /* ignore */ } }); }

    AD.sync = { open, onChange: (fn) => listeners.push(fn) };
})();
