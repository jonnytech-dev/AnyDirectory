/* Integrations page: connections, connection tests, sync participation and sync rules.
   Changing a connection or rule is Owner-only and needs the Owner's code (enforced by the server). */
(function () {
    'use strict';
    const { esc, icon, providerIcon, api, toast, ago } = AD;
    const $ = (id) => document.getElementById(id);
    const CAPS = AD.caps;
    const state = { integrations: [], rules: [], types: [], canManage: false, canTest: false };

    // ------------------------------------------------------------------ health
    async function loadHealth() {
        const line = $('healthLine');
        try {
            const h = await api('GET', '/api/v2/sync/health');
            const o = h.overall;
            let label = o.label;
            if (o.state === 'out_of_sync') label = `Out of sync · ${o.pending} pending change${o.pending === 1 ? '' : 's'}`;
            line.innerHTML = `<span class="pill ${AD.HEALTH_CLASS[o.state] || 's-off'}">${esc(label)}</span>` +
                (o.checked_at ? `<span class="checked">Last checked ${esc(ago(o.checked_at))}</span>` : '') +
                (['no_rules', 'not_runnable', 'unknown', 'failed'].includes(o.state) && o.message ? `<span class="checked">${esc(o.message)}</span>` : '');
        } catch (e) {
            line.innerHTML = `<span class="pill s-off">Unknown</span><span class="checked">${esc(e.message)}</span>`;
        }
    }

    // ------------------------------------------------------------------ cards
    // "Users, groups, OUs (read and write) · Sync source · Password reset"
    function capsSummary(it) {
        const c = new Set(it.capabilities);
        const kinds = [['users', 'list_users', ['create_user', 'update_user', 'delete_user']],
                       ['groups', 'list_groups', ['create_group', 'update_group', 'delete_group']],
                       ['OUs', 'list_ous', ['create_ou', 'delete_ou']],
                       ['administrative units', 'list_admin_units', []]];
        const rw = [], ro = [];
        kinds.forEach(([label, read, writes]) => {
            if (!c.has(read)) return;
            (writes.some(w => c.has(w)) ? rw : ro).push(label);
        });
        const cap = (list) => list.length ? list[0][0].toUpperCase() + list[0].slice(1) + (list.length > 1 ? ', ' + list.slice(1).join(', ') : '') : '';
        const parts = [];
        if (rw.length) parts.push(`${cap(rw)} (read and write)`);
        if (ro.length) parts.push(`${rw.length ? ro.join(', ') : cap(ro)} (read-only)`);
        if (c.has('sync_source')) parts.push('Sync source');
        if (c.has('sync_destination')) parts.push('Sync destination');
        if (c.has('password_reset_destination')) parts.push('Password reset');
        return parts.length ? esc(parts.join(' · ')) : '–';
    }

    function card(it) {
        const statusCls = AD.STATUS_CLASS[it.status] || 's-off';
        const test = it.last_test_at ? `${esc(ago(it.last_test_at))}${it.last_test_ok === false ? ' · <span class="s-bad">failed</span>' : ''}` : 'Not tested yet';
        const syncSwitch = `<button type="button" class="switch" role="switch" aria-checked="${it.sync_enabled}" data-sync="${it.id}"
            aria-label="Sync enabled for ${esc(it.name)}" ${state.canManage && it.enabled ? '' : 'disabled'}></button>`;
        const warn = [];
        if (it.tls_verified === false) warn.push(`<div class="notice warn" style="margin-top:.9rem">${icon('alert')}<p>LDAPS certificates are not checked for this connection. Turn on certificate checking (setup_secrets.py, or the connection settings) so a fake server cannot read the service account password.</p></div>`);
        if (it.last_test_ok === false && it.last_test_message) warn.push(`<div class="notice bad" style="margin-top:.9rem">${icon('alert')}<p>${esc(it.last_test_message)}</p></div>`);
        return `<article class="int-card ${it.enabled ? '' : 'is-disabled'}" aria-labelledby="int-${it.id}">
            <div class="int-head">${providerIcon(it.provider, 'i')}
                <div><h3 id="int-${it.id}">${esc(it.provider_name)}</h3>
                <div class="meta"><span class="status ${statusCls}">${esc(it.status_label)}</span>
                ${it.implementation === 'read_only' ? '<span class="badge badge-warn">Read-only</span>' : ''}
                ${it.config_source === 'legacy' ? '<span class="badge">Default</span>' : ''}</div></div></div>
            <dl class="kv">
                <dt>Connection name</dt><dd><strong>${esc(it.name)}</strong></dd>
                <dt>Last connection check</dt><dd>${test}</dd>
                <dt>Can do</dt><dd>${capsSummary(it)}</dd>
                <dt>Sync enabled</dt><dd>${syncSwitch}${it.rules.length ? ` <span class="muted" style="font-size:.85rem;margin-left:.4rem">in ${it.rules.length} rule${it.rules.length > 1 ? 's' : ''}</span>` : ''}</dd>
            </dl>${warn.join('')}
            <div class="int-actions">
                <button type="button" class="btn" data-settings="${it.id}">${icon('gear')} Settings</button>
                ${state.canTest ? `<button type="button" class="btn" data-test="${it.id}">${icon('play')} Test connection</button>` : ''}
            </div></article>`;
    }

    async function loadAll() {
        try {
            const d = await api('GET', '/api/v2/integrations');
            state.integrations = d.integrations;
            state.rules = d.rules;
            state.canManage = d.can_manage;
            state.canTest = d.can_test;
            $('intGrid').innerHTML = d.integrations.map(card).join('') ||
                '<div class="empty"><strong>No integrations yet</strong>Add your first directory to get started.</div>';
            renderRules();
        } catch (e) {
            $('intGrid').innerHTML = `<div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div>`;
        }
        loadHealth();
    }

    // ------------------------------------------------------------------ rules
    const RUN = { success: ['s-ok', 'Last run succeeded'], partial: ['s-warn', 'Last run had problems'], failed: ['s-bad', 'Last run failed'] };
    function renderRules() {
        const box = $('rules');
        if (!state.rules.length) {
            box.innerHTML = '<div class="empty"><strong>No sync rules</strong>Nothing is synced until a rule exists. Add one to copy a source directory to a destination.</div>';
            return;
        }
        box.innerHTML = state.rules.map(r => {
            const run = r.last_run_status ? RUN[r.last_run_status] || ['s-off', r.last_run_status] : ['s-off', 'Never run'];
            return `<div class="rule-row">
                <span class="rule-end">${providerIcon(r.source.provider)} ${esc(r.source.name)}</span>
                <span aria-label="to">${icon('arrow-right')}</span>
                <span class="rule-end">${providerIcon(r.destination.provider)} ${esc(r.destination.name)}</span>
                <span class="vsep" aria-hidden="true"></span>
                <div class="grow">
                    <div style="font-weight:500">${esc(r.name)}</div>
                    <div class="rule-meta"><span>Direction <b>One-way</b></span><span>Schedule <b>Manual</b></span><span>Conflicts <b>Source wins</b></span>
                        <span class="status ${run[0]}">${esc(run[1])}${r.last_run_at ? ` · ${esc(ago(r.last_run_at))}` : ''}</span></div>
                    ${r.runnable ? '' : `<div class="field-hint">${esc(r.not_runnable_reason)}</div>`}
                </div>
                <button type="button" class="switch" role="switch" aria-checked="${r.enabled}" data-rule-toggle="${r.id}" aria-label="Rule ${esc(r.name)} on" ${state.canManage ? '' : 'disabled'}></button>
                ${AD.can.preview_sync ? `<button type="button" class="btn btn-sm" data-rule-preview="${r.id}">${icon('eye', 'i i-sm')} Preview</button>` : ''}
                ${state.canManage ? `<button type="button" class="btn btn-sm btn-icon" data-rule-remove="${r.id}" aria-label="Remove rule ${esc(r.name)}" title="Remove rule">${icon('trash')}</button>` : ''}
            </div>`;
        }).join('');
    }

    // ------------------------------------------------------------------ actions on cards
    async function testConnection(id, btn) {
        const it = state.integrations.find(i => i.id === id);
        btn.disabled = true;
        const old = btn.innerHTML;
        btn.innerHTML = '<span class="loading"></span> Testing…';
        try {
            const r = await api('POST', `/api/v2/integrations/${id}/test`);
            const steps = r.steps || [];
            const flagged = steps.filter(s => !s.ok || s.detail.startsWith('Not checked'));
            if (steps.length > 1 && flagged.length) showTestResult(it, r);
            else toast(`${it.name}: ${r.message}`, r.ok ? 'success' : 'error', r.ok ? 4500 : 10000);
        } catch (e) { toast(e.message, 'error'); } finally { btn.disabled = false; btn.innerHTML = old; await loadAll(); }
    }

    // Each check on its own line: a tick, a cross, or "not checked"
    function showTestResult(it, r) {
        const line = (s) => {
            const unknown = s.ok && s.detail.startsWith('Not checked');
            const cls = !s.ok ? 'bad' : unknown ? 'unknown' : 'good';
            const mark = !s.ok ? '✖' : unknown ? '?' : '✔';
            return `<li class="check-${cls}"><span class="check-mark" aria-hidden="true">${mark}</span><div><strong>${esc(s.label)}</strong>`
                + `<span class="sr-only">${!s.ok ? ' (missing)' : unknown ? ' (not checked)' : ' (ok)'}</span><p>${esc(s.detail)}</p></div></li>`;
        };
        const missing = r.steps.some(s => !s.ok);
        const body = `<p>${esc(r.message)}</p><ul class="check-list">${r.steps.map(line).join('')}</ul>`
            + (missing ? '<p class="field-hint">Grant the missing rights in Active Directory (see docs/going-live.md, section 3.3), then test again. '
                + 'This check only reads; it changed nothing.</p>' : '<p class="field-hint">This check only reads; it changed nothing.</p>');
        AD.confirm({ title: `${it.name}: connection test`, body, confirm: 'Close', noCancel: true });
    }

    async function withCode(title, bodyHtml, fn, confirmLabel, danger, typeToConfirm) {
        const ok = await AD.confirm({ title, body: bodyHtml, confirm: confirmLabel || 'Confirm', danger, code: true, typeToConfirm });
        if (!ok) return false;
        await fn(ok.code);
        return true;
    }

    async function toggleSync(id, sw) {
        const it = state.integrations.find(i => i.id === id);
        const turnOn = sw.getAttribute('aria-checked') !== 'true';
        try {
            if (turnOn) {
                await withCode(`Let ${it.name} take part in sync?`, `<p>Sync rules that use ${esc(it.name)} will be able to run again.</p>`,
                    (code) => api('POST', `/api/v2/integrations/${id}/state`, { sync_enabled: true, code }), 'Turn on');
            } else {
                await api('POST', `/api/v2/integrations/${id}/state`, { sync_enabled: false });
                toast(`Sync is off for ${it.name}. Rules that use it will not run.`, 'info');
            }
        } catch (e) { toast(e.message, 'error'); }
        loadAll();
    }

    // ------------------------------------------------------------------ settings drawer
    function fieldHtml(f, value, saved, editable) {
        const id = `f-${f.name}`;
        const dis = editable ? '' : 'disabled';
        const help = f.help ? `<p class="field-hint">${esc(f.help)}</p>` : '';
        if (f.kind === 'checkbox') {
            return `<div class="form-group"><label class="check"><input type="checkbox" id="${id}" data-field="${esc(f.name)}" ${value ? 'checked' : ''} ${dis}><span>${esc(f.label)}${help}</span></label></div>`;
        }
        if (f.kind === 'select') {
            return `<div class="form-group"><label class="form-label" for="${id}">${esc(f.label)}</label><select class="form-select" id="${id}" data-field="${esc(f.name)}" ${dis}>
                ${f.options.map(([v, l]) => `<option value="${esc(v)}" ${String(value) === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>${help}</div>`;
        }
        if (f.secret) {
            return `<div class="form-group"><label class="form-label" for="${id}">${esc(f.label)}</label>
                <input class="form-input" type="password" id="${id}" data-field="${esc(f.name)}" autocomplete="new-password" placeholder="${saved ? 'Saved. Leave empty to keep it.' : ''}" ${dis}>
                ${saved ? '<p class="field-hint">A value is saved. It is never shown again; type a new one only to replace it.</p>' : help}</div>`;
        }
        return `<div class="form-group"><label class="form-label" for="${id}">${esc(f.label)}${f.required ? '' : ' <span class="dim">(optional)</span>'}</label>
            <input class="form-input" type="${f.kind === 'number' ? 'number' : 'text'}" id="${id}" data-field="${esc(f.name)}" value="${esc(value === undefined || value === null ? '' : value)}" maxlength="${f.max_length}" ${dis}>${help}</div>`;
    }

    function collect(root) {
        const out = {};
        root.querySelectorAll('[data-field]').forEach(el => { out[el.dataset.field] = el.type === 'checkbox' ? el.checked : el.value; });
        return out;
    }

    async function openSettings(id) {
        const dlg = $('settingsDialog');
        $('setBody').innerHTML = '<div class="skeleton" style="width:70%"></div>';
        $('setFoot').innerHTML = '';
        AD.openDialog(dlg);
        let d;
        try { d = await api('GET', `/api/v2/integrations/${id}`); } catch (e) { $('setBody').innerHTML = `<div class="notice bad">${icon('alert')}<p>${esc(e.message)}</p></div>`; return; }
        const it = d.integration, type = d.type;
        $('setTitle').textContent = `${type.name}: ${it.name}`;
        const stored = it.config_source === 'stored';
        const editable = state.canManage && stored;
        let html = `<dl class="kv" style="margin-bottom:1rem">
            <dt>Status</dt><dd><span class="status ${AD.STATUS_CLASS[it.status] || 's-off'}">${esc(it.status_label)}</span></dd>
            <dt>Access</dt><dd>${esc(type.status_label)}</dd>
            <dt>Last check</dt><dd>${it.last_test_at ? `${esc(AD.when(it.last_test_at))}: ${esc(it.last_test_message || '')}` : 'Not tested yet'}</dd>
            <dt>Sync rules</dt><dd>${it.rules.length ? it.rules.map(rid => esc((state.rules.find(r => r.id === rid) || {}).name || `#${rid}`)).join(', ') : 'None'}</dd>
            <dt>Can do</dt><dd>${it.capability_labels.map(l => `<span class="badge" style="margin:0 .25rem .25rem 0">${esc(l)}</span>`).join('')}</dd></dl>`;
        if (it.write_block) html += `<div class="notice info" style="margin-bottom:1rem">${icon('info')}<p>${esc(it.write_block)}</p></div>`;
        if (it.follows) html += `<div class="notice info" style="margin-bottom:1rem">${icon('info')}<p>${esc(it.follows)}</p></div>`;
        (type.notes || []).forEach(n => { html += `<div class="notice info" style="margin-bottom:.6rem">${icon('info')}<p>${esc(n)}</p></div>`; });
        html += `<h3 style="font-size:1.05rem;margin:1.2rem 0 .5rem">Permissions it needs</h3><ul class="info-list">${type.permissions.map(p => `<li>${esc(p)}</li>`).join('')}</ul>`;
        if (state.canManage) {
            html += `<h3 style="font-size:1.05rem;margin:1.2rem 0 .7rem">Connection settings</h3>
                <div class="form-group"><label class="form-label" for="setName">Connection name</label><input class="form-input" id="setName" maxlength="80" value="${esc(it.name)}"></div>`;
            if (!stored) {
                html += `<div class="notice info" style="margin-bottom:1rem">${icon('lock')}<p>This default connection keeps its settings in the encrypted secrets file on the server. Change them there with <code>python setup_secrets.py --live</code>, then restart. Only the name can be changed here.</p></div>`;
            }
            html += `<div id="setFields">${type.fields.map(f => fieldHtml(f, (it.config || {})[f.name], (it.secrets_saved || {})[f.name], editable)).join('')}</div>
                <p class="field-error" id="setErr" role="alert" hidden></p>`;
        }
        $('setBody').innerHTML = html;
        if (state.canManage) {
            $('setFoot').innerHTML = `<div class="left">
                    <button type="button" class="btn btn-sm" id="setToggle">${it.enabled ? 'Disable' : 'Enable'}</button>
                    ${stored ? `<button type="button" class="btn btn-sm" id="setRemove" style="color:var(--bad)">${icon('trash', 'i i-sm')} Remove</button>` : ''}</div>
                <button type="button" class="btn" data-close>Close</button><button type="submit" class="btn btn-primary">Save</button>`;
            $('setToggle').addEventListener('click', () => toggleEnabled(it));
            if (stored) $('setRemove').addEventListener('click', () => removeIntegration(it));
        } else {
            $('setFoot').innerHTML = '<span class="left">Only the Owner can change connections.</span><button type="button" class="btn" data-close>Close</button>';
        }
        $('setForm').dataset.id = id;
        $('setForm').dataset.stored = stored ? '1' : '';
    }

    $('setForm').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const id = Number($('setForm').dataset.id);
        const config = $('setForm').dataset.stored ? collect($('setFields')) : {};
        const err = $('setErr');
        try {
            await withCode('Save these settings?', '<p>The connection will need a new connection test before it can sync.</p>', async (code) => {
                await api('PUT', `/api/v2/integrations/${id}`, { name: $('setName').value, config, code });
                toast('Saved.');
                AD.closeDialog('settingsDialog');
                loadAll();
            }, 'Save');
        } catch (e) { err.textContent = e.message; err.hidden = false; }
    });

    async function toggleEnabled(it) {
        try {
            if (it.enabled) {
                const ok = await AD.confirm({ title: `Disable ${it.name}?`, body: `<p>It stops showing in Directory and Overview, and its sync rules stop running. Nothing in the directory itself changes.</p>`, confirm: 'Disable' });
                if (!ok) return;
                await api('POST', `/api/v2/integrations/${it.id}/state`, { enabled: false });
            } else {
                await withCode(`Enable ${it.name}?`, '<p>It will be browsable again, and its sync rules can run.</p>',
                    (code) => api('POST', `/api/v2/integrations/${it.id}/state`, { enabled: true, code }), 'Enable');
            }
            AD.closeDialog('settingsDialog');
            loadAll();
        } catch (e) { toast(e.message, 'error'); }
    }

    async function removeIntegration(it) {
        const deps = it.rules.length ? `<div class="notice warn">${icon('alert')}<p>${it.rules.length} sync rule${it.rules.length > 1 ? 's use' : ' uses'} this connection. Remove ${it.rules.length > 1 ? 'them' : 'it'} first.</p></div>` : '';
        try {
            await withCode(`Remove ${it.name}?`, `<p>AnyDirectory forgets this connection and its saved secret. Nothing in the directory itself is changed or deleted.</p>${deps}`,
                async (code) => {
                    const r = await api('DELETE', `/api/v2/integrations/${it.id}`, { code });
                    toast(r.message);
                    AD.closeDialog('settingsDialog');
                    loadAll();
                }, 'Remove', true, it.name);
        } catch (e) { toast(e.message, 'error', 9000); }
    }

    // ------------------------------------------------------------------ add integration
    let chosen = null;
    async function openAdd() {
        chosen = null;
        $('addStep1').hidden = false; $('addStep2').hidden = true; $('addBack').hidden = true; $('addSave').hidden = true;
        $('addErr').hidden = true;
        if (!state.types.length) {
            try { state.types = (await api('GET', '/api/v2/provider-types')).types; } catch (e) { toast(e.message, 'error'); return; }
        }
        $('typeGrid').innerHTML = state.types.map(t => `<button type="button" class="type-card" data-type="${esc(t.key)}">${providerIcon(t.key, 'i')}
            <span><strong>${esc(t.name)}</strong> ${t.status === 'read_only' ? '<span class="badge badge-warn">Read-only</span>' : '<span class="badge">Read and write</span>'}<p>${esc(t.summary)}</p></span></button>`).join('');
        AD.openDialog('addDialog');
    }
    $('typeGrid').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-type]');
        if (!b) return;
        chosen = state.types.find(t => t.key === b.dataset.type);
        $('addStep1').hidden = true; $('addStep2').hidden = false; $('addBack').hidden = false; $('addSave').hidden = false;
        $('addTitle').textContent = `Add ${chosen.name}`;
        $('addTypeInfo').innerHTML = `<div class="notice info">${icon('shield')}<div><p><strong>Permissions it needs</strong></p>${chosen.permissions.map(p => `<p>${esc(p)}</p>`).join('')}
            ${(chosen.notes || []).map(n => `<p>${esc(n)}</p>`).join('')}${AD.data.demo ? '<p>In Demo mode it shows fixed, read-only sample data and makes no connection.</p>' : ''}</div></div>`;
        $('addFields').innerHTML = chosen.fields.map(f => fieldHtml(f, f.default, false, true)).join('');
        $('addName').value = '';
        $('addName').focus();
    });
    $('addBack').addEventListener('click', () => { $('addTitle').textContent = 'Add integration'; openAdd(); });
    $('addForm').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (!chosen) return;
        const err = $('addErr'); err.hidden = true;
        try {
            const r = await api('POST', '/api/v2/integrations', { provider: chosen.key, name: $('addName').value, config: collect($('addFields')), code: $('addCode').value.replace(/\s/g, '') });
            AD.closeDialog('addDialog');
            toast(r.message);
            loadAll();
        } catch (e) { err.textContent = e.message; err.hidden = false; }
    });

    // ------------------------------------------------------------------ rules: add, toggle, remove
    function openRule() {
        const src = state.integrations.filter(i => i.enabled && i.capabilities.includes('sync_source'));
        const dst = state.integrations.filter(i => i.enabled && i.capabilities.includes('sync_destination'));
        const opt = (i) => `<option value="${i.id}">${esc(i.provider_name)}: ${esc(i.name)}</option>`;
        $('ruleSource').innerHTML = src.map(opt).join('') || '<option value="">No connection can be a source yet</option>';
        $('ruleDest').innerHTML = dst.map(opt).join('') || '<option value="">No connection can be a destination yet</option>';
        $('ruleErr').hidden = true;
        $('ruleForm').reset();
        AD.openDialog('ruleDialog');
    }
    $('ruleForm').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const err = $('ruleErr'); err.hidden = true;
        try {
            const r = await api('POST', '/api/v2/rules', { source_id: $('ruleSource').value, destination_id: $('ruleDest').value, name: $('ruleName').value, code: $('ruleCode').value.replace(/\s/g, '') });
            AD.closeDialog('ruleDialog');
            toast(r.message);
            loadAll();
        } catch (e) { err.textContent = e.message; err.hidden = false; }
    });

    $('rules').addEventListener('click', async (ev) => {
        const t = ev.target.closest('[data-rule-toggle]');
        const p = ev.target.closest('[data-rule-preview]');
        const rm = ev.target.closest('[data-rule-remove]');
        if (p && AD.sync) { AD.sync.open(Number(p.dataset.rulePreview)); return; }
        if (t && !t.disabled) {
            const id = Number(t.dataset.ruleToggle);
            const rule = state.rules.find(r => r.id === id);
            try {
                if (rule.enabled) await api('PUT', `/api/v2/rules/${id}`, { enabled: false });
                else await withCode(`Turn on "${rule.name}"?`, '<p>People with Run sync can then apply it after a preview.</p>',
                    (code) => api('PUT', `/api/v2/rules/${id}`, { enabled: true, code }), 'Turn on');
            } catch (e) { toast(e.message, 'error'); }
            loadAll();
            return;
        }
        if (rm) {
            const id = Number(rm.dataset.ruleRemove);
            const rule = state.rules.find(r => r.id === id);
            const kept = rule.kept_count ? `<div class="notice warn">${icon('alert')}<p>Its keep list (${rule.kept_count} item${rule.kept_count > 1 ? 's' : ''}) is forgotten too.</p></div>` : '';
            try {
                await withCode(`Remove "${rule.name}"?`, `<p>The rule stops. Nothing in either directory is changed or deleted.</p>${kept}`, async (code) => {
                    toast((await api('DELETE', `/api/v2/rules/${id}`, { code, confirm_ignored: true })).message);
                }, 'Remove', true);
            } catch (e) { toast(e.message, 'error'); }
            loadAll();
        }
    });

    $('intGrid').addEventListener('click', (ev) => {
        const t = ev.target.closest('[data-test]'); if (t) return testConnection(Number(t.dataset.test), t);
        const s = ev.target.closest('[data-settings]'); if (s) return openSettings(Number(s.dataset.settings));
        const sw = ev.target.closest('[data-sync]'); if (sw && !sw.disabled) return toggleSync(Number(sw.dataset.sync), sw);
    });
    if ($('addIntegrationBtn')) $('addIntegrationBtn').addEventListener('click', openAdd);
    if ($('addRuleBtn')) $('addRuleBtn').addEventListener('click', openRule);
    if ($('syncButton')) $('syncButton').addEventListener('click', () => AD.sync && AD.sync.open());
    if (AD.sync) AD.sync.onChange(loadAll);

    loadAll().then(() => {
        if (AD.params().get('add') && CAPS.manage_integrations) { AD.setParams({ add: null }); openAdd(); }
    });
})();
