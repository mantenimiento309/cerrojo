let state = { token: null, user: null, currentView: null };

const api = async (method, path, body, isForm = false) => {
  const opts = { method, headers: { 'Authorization': `Bearer ${state.token}` } };
  if (body && !isForm) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  if (body && isForm) opts.body = body;
  const res = await fetch(`/api${path}`, opts);
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
};

function toast(msg, type = 'default') {
  const c = document.getElementById('toast-container');
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  const icon = type === 'success' ? 'check' : type === 'error' ? 'xmark' : type === 'warning' ? 'triangle-exclamation' : 'info-circle';
  t.innerHTML = `<i class="fa fa-${icon}"></i> ${msg}`;
  c.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

async function doLogin() {
  const user_id = document.getElementById('login-user').value;
  const password = document.getElementById('login-pass').value;
  const err = document.getElementById('login-error');
  err.style.display = 'none';
  if (!user_id || !password) { err.textContent = 'Complete todos los campos.'; err.style.display = 'block'; return; }
  const res = await fetch('/api/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ user_id, password })
  });
  const data = await res.json();
  if (!res.ok) { err.textContent = data.error === 'INVALID_PASSWORD' ? 'Contraseña incorrecta.' : 'Usuario no encontrado.'; err.style.display = 'block'; return; }
  state.token = data.token;
  state.user = data.user;
  localStorage.setItem('lexvault_token', data.token);
  showApp();
}

function doLogout() {
  state = { token: null, user: null, currentView: null };
  localStorage.removeItem('lexvault_token');
  document.getElementById('login-view').classList.remove('hidden');
  document.getElementById('app-view').classList.add('hidden');
}

async function tryAutoLogin() {
  const saved = localStorage.getItem('lexvault_token');
  if (!saved) return;
  state.token = saved;
  const res = await api('GET', '/auth/me');
  if (res.ok) { state.user = res.data.user; showApp(); }
  else { localStorage.removeItem('lexvault_token'); state.token = null; }
}

function showApp() {
  document.getElementById('login-view').classList.add('hidden');
  document.getElementById('app-view').classList.remove('hidden');
  document.getElementById('nav-name').textContent = state.user.name;
  document.getElementById('nav-role').textContent = state.user.role === 'sender' ? 'Abogado / Remitente' : 'Cliente / Receptor';
  document.getElementById('nav-avatar').textContent = state.user.name[0].toUpperCase();
  buildNav();
  if (state.user.role === 'sender') renderSenderDashboard();
  else renderReceiverDashboard();
}

function buildNav() {
  const nav = document.getElementById('sidebar-nav');
  const isSender = state.user.role === 'sender';
  const items = isSender
    ? [
        { id: 'dashboard', icon: 'fa-house', label: 'Dashboard' },
        { id: 'upload', icon: 'fa-file-arrow-up', label: 'Subir documento' },
        { id: 'files', icon: 'fa-folder-open', label: 'Mis documentos' },
        { id: 'audit', icon: 'fa-clipboard-list', label: 'Bitácora de acceso' }
      ]
    : [{ id: 'receiver', icon: 'fa-inbox', label: 'Documentos recibidos' }];

  nav.innerHTML = items.map(i => `
    <div class="nav-item ${state.currentView === i.id ? 'active' : ''}" onclick="navigate('${i.id}')">
      <i class="fa ${i.icon}"></i> ${i.label}
    </div>`).join('');
}

function navigate(view) {
  state.currentView = view;
  buildNav();
  if (view === 'dashboard') renderSenderDashboard();
  else if (view === 'upload') renderUploadView();
  else if (view === 'files') renderFilesView();
  else if (view === 'audit') renderAuditView();
  else if (view === 'receiver') renderReceiverDashboard();
}

function setContent(html) { document.getElementById('main-content').innerHTML = html; }

// ── SENDER DASHBOARD ──
async function renderSenderDashboard() {
  state.currentView = 'dashboard';
  buildNav();
  const res = await api('GET', '/files/my');
  const files = res.ok ? res.data.files : [];
  const active = files.filter(f => f.policy.active).length;
  const revoked = files.filter(f => !f.policy.active).length;
  const auditRes = await api('GET', '/audit');
  const events = auditRes.ok ? auditRes.data.entries : [];
  const blocked = events.filter(e => e.action === 'FORWARD_BLOCKED').length;

  setContent(`
    <div class="topbar">
      <h2><i class="fa fa-house" style="color:var(--accent);margin-right:8px;"></i>Dashboard</h2>
      <div class="topbar-actions">
        <button class="btn btn-primary btn-sm" onclick="navigate('upload')">
          <i class="fa fa-plus"></i> Subir documento
        </button>
      </div>
    </div>
    <div class="content">
      <div class="stats-row">
        <div class="stat-card accent">
          <div class="label">Total documentos</div>
          <div class="value">${files.length}</div>
          <div class="sub">gestionados por usted</div>
        </div>
        <div class="stat-card green">
          <div class="label">Cerrojo activo</div>
          <div class="value">${active}</div>
          <div class="sub">acceso habilitado</div>
        </div>
        <div class="stat-card red">
          <div class="label">Revocados</div>
          <div class="value">${revoked}</div>
          <div class="sub">acceso bloqueado</div>
        </div>
        <div class="stat-card">
          <div class="label" style="color:var(--yellow);">Reenvíos bloqueados</div>
          <div class="value" style="color:var(--yellow);">${blocked}</div>
          <div class="sub">intentos detectados</div>
        </div>
      </div>
      <div class="card">
        <div class="card-header">
          <h3><i class="fa fa-folder-open"></i> Documentos recientes</h3>
          <button class="btn btn-ghost btn-sm" onclick="navigate('files')">Ver todos</button>
        </div>
        <div class="card-body">
          ${files.length === 0
            ? `<div class="empty"><i class="fa fa-folder-open"></i><p>No ha subido documentos aún.</p></div>`
            : `<div class="file-list">${files.slice(0, 5).map(f => fileItemHTML(f)).join('')}</div>`}
        </div>
      </div>
      <div class="card" style="margin-top:16px;">
        <div class="card-header">
          <h3><i class="fa fa-clock-rotate-left"></i> Actividad reciente</h3>
        </div>
        <div class="card-body" style="padding:0;">
          ${events.length === 0
            ? `<div class="empty"><i class="fa fa-clipboard-list"></i><p>Sin actividad registrada.</p></div>`
            : `<table class="audit-table">
                <thead><tr><th>Acción</th><th>Documento</th><th>Usuario</th><th>Fecha/Hora</th></tr></thead>
                <tbody>${events.slice(0, 8).map(e => auditRowHTML(e)).join('')}</tbody>
              </table>`}
        </div>
      </div>
    </div>`);
}

function docTypeLabel(name) {
  const n = (name || '').toLowerCase();
  if (n.includes('contrat')) return 'Contrato';
  if (n.includes('poder')) return 'Poder notarial';
  if (n.includes('acta')) return 'Acta';
  if (n.includes('escritur')) return 'Escritura';
  if (n.includes('demand')) return 'Demanda';
  if (n.includes('sentenc')) return 'Sentencia';
  return 'Documento legal';
}

function fileItemHTML(f) {
  const active = f.policy.active;
  return `
    <div class="file-item">
      <div class="file-icon ${active ? '' : 'revoked'}">
        <i class="fa fa-file-contract"></i>
      </div>
      <div>
        <div class="file-name">${f.originalName}</div>
        <div class="file-meta">
          <span>${(f.size / 1024).toFixed(1)} KB</span>
          <span>${new Date(f.uploadedAt).toLocaleString('es-SV')}</span>
          <span>${active
            ? `<span class="badge badge-green"><i class="fa fa-lock"></i> Cerrojo activo</span>`
            : `<span class="badge badge-red"><i class="fa fa-lock-open"></i> Revocado</span>`}</span>
          <span class="badge badge-gray">${f.policy.allowlist.length} cliente(s)</span>
          <span class="badge badge-blue">${f.policy.views_count} consulta(s)</span>
        </div>
      </div>
      <div class="file-actions">
        <button class="btn btn-ghost btn-sm" onclick="showFileDetail('${f.file_id}')">
          <i class="fa fa-eye"></i>
        </button>
        ${active
          ? `<button class="btn btn-danger btn-sm" onclick="confirmRevoke('${f.file_id}', '${f.originalName.replace(/'/g, "\\'")}')">
               <i class="fa fa-lock-open"></i> Revocar
             </button>`
          : `<span class="badge badge-red" style="align-self:center;"><i class="fa fa-ban"></i> Bloqueado</span>`}
      </div>
    </div>`;
}

// ── UPLOAD ──
async function renderUploadView() {
  state.currentView = 'upload';
  buildNav();
  const recRes = await api('GET', '/auth/receivers');
  const receivers = recRes.ok ? recRes.data.receivers : [];

  setContent(`
    <div class="topbar">
      <h2><i class="fa fa-file-arrow-up" style="color:var(--accent);margin-right:8px;"></i>Subir documento legal</h2>
    </div>
    <div class="content">
      <div style="display:grid;grid-template-columns:1fr 340px;gap:20px;align-items:start;">
        <div>
          <div class="card" style="margin-bottom:16px;">
            <div class="card-header"><h3><i class="fa fa-file-contract"></i> Documento</h3></div>
            <div class="card-body">
              <div class="form-group" style="margin-bottom:12px;">
                <label>Tipo de documento</label>
                <select id="doc-type">
                  <option value="">Seleccionar tipo...</option>
                  <option>Contrato de servicios</option>
                  <option>Contrato de compraventa</option>
                  <option>Poder notarial</option>
                  <option>Escritura pública</option>
                  <option>Acta constitutiva</option>
                  <option>Demanda civil</option>
                  <option>Sentencia judicial</option>
                  <option>Acuerdo de confidencialidad (NDA)</option>
                  <option>Otro documento legal</option>
                </select>
              </div>
              <div class="upload-zone" id="drop-zone" onclick="document.getElementById('file-input').click()">
                <i class="fa fa-file-arrow-up"></i>
                <p><strong>Haz clic o arrastra</strong> el documento aquí</p>
                <p style="margin-top:4px;">PDF, JPG, PNG — máx. 20MB</p>
              </div>
              <input type="file" id="file-input" accept=".pdf,image/*" style="display:none" onchange="handleFileSelect(this)">
              <div id="file-preview" style="display:none;margin-top:12px;padding:12px;background:var(--bg);border-radius:6px;border:1px solid var(--border2);">
                <div style="display:flex;align-items:center;gap:10px;">
                  <i class="fa fa-file-contract" style="color:var(--accent);font-size:20px;"></i>
                  <div>
                    <div id="preview-name" style="font-weight:600;font-size:13px;"></div>
                    <div id="preview-size" style="font-size:11px;color:var(--muted);"></div>
                  </div>
                </div>
              </div>
            </div>
          </div>
          <div class="card">
            <div class="card-header"><h3><i class="fa fa-shield-halved"></i> Política de acceso (Cerrojo)</h3></div>
            <div class="card-body">
              <div class="form-group">
                <label>Clientes autorizados para consultar <span style="color:var(--red);">*</span></label>
                <div class="receiver-list">
                  ${receivers.map(r => `
                    <div class="receiver-option">
                      <input type="checkbox" id="recv-${r.id}" value="${r.id}">
                      <label for="recv-${r.id}">${r.name} <span style="color:var(--muted);font-size:11px;">(${r.id})</span></label>
                    </div>`).join('')}
                </div>
              </div>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                <div class="form-group">
                  <label>Permitir reenvío del documento</label>
                  <select id="pol-forward">
                    <option value="false">No — bloqueado</option>
                    <option value="true">Sí — permitido</option>
                  </select>
                </div>
                <div class="form-group">
                  <label>Límite de consultas</label>
                  <input type="number" id="pol-views" placeholder="Sin límite" min="1">
                </div>
                <div class="form-group">
                  <label>Permitir descarga</label>
                  <select id="pol-download">
                    <option value="false">No — solo visualización</option>
                    <option value="true">Sí — permitida</option>
                  </select>
                </div>
                <div class="form-group">
                  <label>Fecha de vencimiento del acceso</label>
                  <input type="datetime-local" id="pol-expiry">
                </div>
              </div>
            </div>
          </div>
        </div>
        <div>
          <div class="card" style="position:sticky;top:20px;">
            <div class="card-header"><h3><i class="fa fa-lock"></i> Resumen del cerrojo</h3></div>
            <div class="card-body">
              <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:20px;">
                <div class="lock-indicator locked">
                  <i class="fa fa-lock"></i> Cerrojo activo al subir
                </div>
                <div style="font-size:12px;color:var(--muted);line-height:1.7;">
                  <i class="fa fa-shield-halved" style="color:var(--accent);"></i>
                  El documento se encripta con <strong>AES-256-GCM</strong>. Ningún cliente recibe el archivo directamente.
                </div>
                <div style="font-size:12px;color:var(--muted);line-height:1.7;">
                  <i class="fa fa-clock" style="color:var(--accent);"></i>
                  Los enlaces de consulta expiran en <strong>60 segundos</strong> y se generan por cada apertura.
                </div>
                <div style="font-size:12px;color:var(--muted);line-height:1.7;">
                  <i class="fa fa-ban" style="color:var(--red);"></i>
                  Al revocar, el acceso se bloquea <strong>inmediatamente</strong> para todos los clientes.
                </div>
                <div style="font-size:12px;color:var(--muted);line-height:1.7;">
                  <i class="fa fa-clipboard-list" style="color:var(--accent);"></i>
                  Cada consulta queda registrada en la <strong>bitácora de acceso</strong>.
                </div>
              </div>
              <button class="btn btn-primary" style="width:100%;" onclick="doUpload()" id="upload-btn" disabled>
                <i class="fa fa-file-arrow-up"></i> Subir y activar cerrojo
              </button>
              <div class="progress-bar hidden" id="upload-progress">
                <div class="progress-fill" id="upload-fill" style="width:0%"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>`);
  setupDropZone();
}

let selectedFile = null;
function handleFileSelect(input) {
  const file = input.files[0];
  if (!file) return;
  selectedFile = file;
  document.getElementById('preview-name').textContent = file.name;
  document.getElementById('preview-size').textContent = `${(file.size / 1024).toFixed(1)} KB · ${file.type}`;
  document.getElementById('file-preview').style.display = 'block';
  document.getElementById('upload-btn').disabled = false;
}

function setupDropZone() {
  const zone = document.getElementById('drop-zone');
  if (!zone) return;
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => {
    e.preventDefault(); zone.classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    if (file) { selectedFile = file; document.getElementById('preview-name').textContent = file.name; document.getElementById('preview-size').textContent = `${(file.size / 1024).toFixed(1)} KB`; document.getElementById('file-preview').style.display = 'block'; document.getElementById('upload-btn').disabled = false; }
  });
}

async function doUpload() {
  if (!selectedFile) return toast('Selecciona un documento primero.', 'error');
  const allowlist = [...document.querySelectorAll('.receiver-option input:checked')].map(c => c.value);
  if (allowlist.length === 0) return toast('Selecciona al menos un cliente autorizado.', 'error');

  const policy = {
    allowlist,
    can_forward: document.getElementById('pol-forward').value === 'true',
    can_download: document.getElementById('pol-download').value === 'true',
    ttl_views: document.getElementById('pol-views').value ? parseInt(document.getElementById('pol-views').value) : null,
    expiry: document.getElementById('pol-expiry').value || null,
    alert_on_forward_attempt: true
  };

  const fd = new FormData();
  fd.append('file', selectedFile);
  fd.append('policy', JSON.stringify(policy));

  const btn = document.getElementById('upload-btn');
  btn.disabled = true;
  btn.innerHTML = '<i class="fa fa-spinner fa-spin"></i> Encriptando...';
  document.getElementById('upload-progress').classList.remove('hidden');

  let prog = 0;
  const ticker = setInterval(() => { prog = Math.min(prog + 10, 85); document.getElementById('upload-fill').style.width = prog + '%'; }, 150);

  const res = await api('POST', '/files/upload', fd, true);
  clearInterval(ticker);
  document.getElementById('upload-fill').style.width = '100%';

  if (!res.ok) {
    btn.disabled = false;
    btn.innerHTML = '<i class="fa fa-file-arrow-up"></i> Subir y activar cerrojo';
    return toast(res.data.error || 'Error al subir', 'error');
  }
  toast('Documento encriptado. Cerrojo activo.', 'success');
  setTimeout(() => navigate('files'), 800);
}

// ── FILES ──
async function renderFilesView() {
  state.currentView = 'files';
  buildNav();
  const res = await api('GET', '/files/my');
  const files = res.ok ? res.data.files : [];

  setContent(`
    <div class="topbar">
      <h2><i class="fa fa-folder-open" style="color:var(--accent);margin-right:8px;"></i>Mis documentos</h2>
      <div class="topbar-actions">
        <button class="btn btn-primary btn-sm" onclick="navigate('upload')"><i class="fa fa-plus"></i> Subir</button>
      </div>
    </div>
    <div class="content">
      <div class="card">
        <div class="card-body">
          ${files.length === 0
            ? `<div class="empty"><i class="fa fa-folder-open"></i><p>No ha subido documentos. <a href="#" onclick="navigate('upload')" style="color:var(--accent);">Suba el primero.</a></p></div>`
            : `<div class="file-list">${files.map(f => fileItemHTML(f)).join('')}</div>`}
        </div>
      </div>
    </div>`);
}

async function showFileDetail(file_id) {
  const res = await api('GET', `/files/${file_id}/meta`);
  if (!res.ok) return toast('Error al cargar documento', 'error');
  const f = res.data;
  const p = f.policy;
  const modal = document.createElement('div');
  modal.className = 'modal-overlay';
  modal.innerHTML = `
    <div class="modal" style="max-width:560px;">
      <h3><i class="fa fa-file-contract" style="color:var(--accent);"></i> ${f.originalName}</h3>
      <div class="policy-grid">
        <div class="policy-item"><div class="p-label">Estado del cerrojo</div><div class="p-value">${p.active ? '<span class="badge badge-green"><i class="fa fa-lock"></i> Activo</span>' : '<span class="badge badge-red"><i class="fa fa-lock-open"></i> Revocado</span>'}</div></div>
        <div class="policy-item"><div class="p-label">Consultas</div><div class="p-value">${p.views_count}${p.ttl_views ? ` / ${p.ttl_views}` : ''}</div></div>
        <div class="policy-item"><div class="p-label">Reenvío</div><div class="p-value">${p.can_forward ? 'Permitido' : 'Bloqueado'}</div></div>
        <div class="policy-item"><div class="p-label">Descarga</div><div class="p-value">${p.can_download ? 'Permitida' : 'Bloqueada'}</div></div>
        <div class="policy-item" style="grid-column:1/-1;"><div class="p-label">Clientes autorizados</div><div class="p-value" style="font-size:12px;font-weight:400;">${p.allowlist.join(', ')}</div></div>
        <div class="policy-item"><div class="p-label">Subido</div><div class="p-value" style="font-size:12px;font-weight:400;">${new Date(f.uploadedAt).toLocaleString('es-SV')}</div></div>
        <div class="policy-item"><div class="p-label">Tamaño</div><div class="p-value">${(f.size / 1024).toFixed(1)} KB</div></div>
      </div>
      <div class="modal-actions">
        <button class="btn btn-ghost" onclick="this.closest('.modal-overlay').remove()">Cerrar</button>
        ${p.active ? `<button class="btn btn-danger" onclick="this.closest('.modal-overlay').remove(); confirmRevoke('${file_id}', '${f.originalName}')"><i class="fa fa-lock-open"></i> Revocar acceso</button>` : ''}
      </div>
    </div>`;
  document.body.appendChild(modal);
}

function confirmRevoke(file_id, name) {
  const modal = document.createElement('div');
  modal.className = 'modal-overlay';
  modal.innerHTML = `
    <div class="modal">
      <h3><i class="fa fa-triangle-exclamation" style="color:var(--red);"></i> Revocar acceso al documento</h3>
      <p style="font-size:13px;color:var(--muted);margin-bottom:8px;">¿Confirma que desea revocar el acceso a <strong>${name}</strong>?</p>
      <p style="font-size:12px;color:var(--red);">Esta acción es inmediata e irreversible. El cliente perderá el acceso al instante, incluso si tiene el documento abierto en ese momento.</p>
      <div class="modal-actions">
        <button class="btn btn-ghost" onclick="this.closest('.modal-overlay').remove()">Cancelar</button>
        <button class="btn btn-danger" onclick="doRevoke('${file_id}', this)"><i class="fa fa-lock-open"></i> Confirmar revocación</button>
      </div>
    </div>`;
  document.body.appendChild(modal);
}

async function doRevoke(file_id, btn) {
  btn.disabled = true;
  btn.innerHTML = '<i class="fa fa-spinner fa-spin"></i> Revocando...';
  const res = await api('PATCH', `/files/${file_id}/policy`, { active: false });
  btn.closest('.modal-overlay').remove();
  if (!res.ok) return toast('Error al revocar: ' + res.data.error, 'error');
  toast('Acceso revocado. Cerrojo bloqueado.', 'success');
  renderFilesView();
}

// ── AUDIT ──
async function renderAuditView() {
  state.currentView = 'audit';
  buildNav();
  const res = await api('GET', '/audit');
  const entries = res.ok ? res.data.entries : [];

  const actionLabel = {
    FILE_UPLOADED: ['badge-blue', 'fa-file-arrow-up', 'Documento subido'],
    FILE_ACCESSED: ['badge-green', 'fa-eye', 'Documento consultado'],
    ACCESS_DENIED: ['badge-red', 'fa-ban', 'Acceso denegado'],
    FILE_REVOKED: ['badge-red', 'fa-lock-open', 'Acceso revocado'],
    FORWARD_BLOCKED: ['badge-yellow', 'fa-share-nodes', 'Reenvío bloqueado'],
    FORWARD_ALLOWED: ['badge-green', 'fa-share-nodes', 'Reenvío permitido'],
    ALLOWLIST_UPDATED: ['badge-blue', 'fa-list-check', 'Lista actualizada']
  };

  setContent(`
    <div class="topbar">
      <h2><i class="fa fa-clipboard-list" style="color:var(--accent);margin-right:8px;"></i>Bitácora de acceso</h2>
      <div class="topbar-actions">
        <span style="font-size:12px;color:var(--muted);">${entries.length} eventos registrados</span>
      </div>
    </div>
    <div class="content">
      <div class="card">
        <div class="card-body" style="padding:0;">
          ${entries.length === 0
            ? `<div class="empty"><i class="fa fa-clipboard-list"></i><p>Sin eventos registrados aún.</p></div>`
            : `<table class="audit-table">
                <thead><tr><th>Acción</th><th>Documento</th><th>Cliente / Usuario</th><th>IP</th><th>Detalle</th><th>Fecha/Hora</th></tr></thead>
                <tbody>${entries.map(e => {
                  const [cls, ico, lbl] = actionLabel[e.action] || ['badge-gray', 'fa-circle', e.action];
                  return `<tr>
                    <td><span class="badge ${cls}"><i class="fa ${ico}"></i> ${lbl}</span></td>
                    <td style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;">${e.filename || '—'}</td>
                    <td class="mono">${e.user_id || e.target_id || '—'}</td>
                    <td class="mono">${e.ip || '—'}</td>
                    <td style="font-size:11px;color:var(--muted);">${e.reason || '—'}</td>
                    <td class="mono">${new Date(e.timestamp).toLocaleString('es-SV')}</td>
                  </tr>`;
                }).join('')}</tbody>
              </table>`}
        </div>
      </div>
    </div>`);
}

function auditRowHTML(e) {
  const labels = {
    FILE_UPLOADED: ['badge-blue', 'Subido'],
    FILE_ACCESSED: ['badge-green', 'Consultado'],
    ACCESS_DENIED: ['badge-red', 'Denegado'],
    FILE_REVOKED: ['badge-red', 'Revocado'],
    FORWARD_BLOCKED: ['badge-yellow', 'Reenvío bloqueado'],
    FORWARD_ALLOWED: ['badge-green', 'Reenvío ok']
  };
  const [cls, lbl] = labels[e.action] || ['badge-gray', e.action];
  return `<tr>
    <td><span class="badge ${cls}">${lbl}</span></td>
    <td style="max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;">${e.filename || '—'}</td>
    <td class="mono">${e.user_id || '—'}</td>
    <td class="mono">${new Date(e.timestamp).toLocaleString('es-SV')}</td>
  </tr>`;
}

// ── RECEIVER ──
async function renderReceiverDashboard() {
  state.currentView = 'receiver';
  buildNav();
  setContent(`
    <div class="topbar">
      <h2><i class="fa fa-inbox" style="color:var(--accent);margin-right:8px;"></i>Documentos recibidos</h2>
    </div>
    <div class="content">
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h3><i class="fa fa-key"></i> Consultar documento</h3></div>
        <div class="card-body">
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px;">Ingrese el ID del documento que su abogado le compartió para solicitar acceso de consulta.</p>
          <div style="display:flex;gap:10px;">
            <input type="text" id="file-id-input" placeholder="ID del documento (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)" style="flex:1;border:1px solid var(--border);border-radius:6px;padding:9px 12px;font-size:12px;font-family:monospace;outline:none;">
            <button class="btn btn-primary" onclick="requestAccess()">
              <i class="fa fa-file-contract"></i> Solicitar acceso
            </button>
          </div>
        </div>
      </div>
      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h3><i class="fa fa-share-nodes"></i> Probar reenvío de documento</h3></div>
        <div class="card-body">
          <p style="font-size:12px;color:var(--muted);margin-bottom:12px;">Intente reenviar un documento a otro usuario. Si la política del abogado lo bloquea, el intento quedará registrado en la bitácora.</p>
          <div style="display:grid;grid-template-columns:1fr 1fr auto;gap:10px;align-items:end;">
            <div class="form-group" style="margin:0;">
              <label>ID del documento</label>
              <input type="text" id="fwd-file-id" placeholder="file_id..." style="font-family:monospace;font-size:12px;">
            </div>
            <div class="form-group" style="margin:0;">
              <label>Reenviar a</label>
              <select id="fwd-target">
                <option value="receiver_001">Empresa ABC S.A.</option>
                <option value="receiver_002">Juan Ramírez</option>
                <option value="receiver_003">Notaría Del Valle</option>
              </select>
            </div>
            <button class="btn btn-ghost" onclick="tryForward()">
              <i class="fa fa-share-nodes"></i> Intentar reenvío
            </button>
          </div>
          <div id="fwd-result" style="margin-top:12px;display:none;"></div>
        </div>
      </div>
      <div id="viewer-section"></div>
    </div>`);
}

async function requestAccess() {
  const file_id = document.getElementById('file-id-input').value.trim();
  if (!file_id) return toast('Ingrese el ID del documento.', 'error');

  const res = await api('GET', `/files/${file_id}/access`);

  if (!res.ok) {
    const msgs = {
      FILE_REVOKED: 'El acceso a este documento fue revocado por el abogado remitente.',
      USER_NOT_IN_ALLOWLIST: 'No está autorizado para consultar este documento.',
      VIEW_LIMIT_REACHED: 'Se alcanzó el límite de consultas para este documento.',
      FILE_EXPIRED: 'El acceso a este documento ha expirado.',
      FILE_NOT_FOUND: 'Documento no encontrado.'
    };
    const msg = msgs[res.data.error] || res.data.error;
    document.getElementById('viewer-section').innerHTML = `
      <div class="card">
        <div class="card-body" style="text-align:center;padding:40px;">
          <i class="fa fa-lock" style="font-size:40px;color:var(--red);margin-bottom:12px;display:block;"></i>
          <h3 style="color:var(--red);margin-bottom:8px;">Acceso denegado</h3>
          <p style="font-size:13px;color:var(--muted);">${msg}</p>
        </div>
      </div>`;
    return toast(msg, 'error');
  }

  const { signed_url, expires_at, viewer_config, views_remaining } = res.data;
  const expiresIn = Math.round((new Date(expires_at) - Date.now()) / 1000);

  document.getElementById('viewer-section').innerHTML = `
    <div class="card">
      <div class="card-header">
        <h3><i class="fa fa-file-contract"></i> Visor de documento legal</h3>
        <div style="display:flex;align-items:center;gap:10px;">
          ${views_remaining !== null ? `<span class="badge badge-yellow"><i class="fa fa-eye"></i> ${views_remaining} consultas restantes</span>` : ''}
          <span class="badge badge-green"><i class="fa fa-lock"></i> Acceso verificado</span>
          <span class="badge badge-gray" id="ttl-badge"><i class="fa fa-clock"></i> Expira en ${expiresIn}s</span>
        </div>
      </div>
      <div class="card-body" style="padding:0;">
        <iframe src="${signed_url}" sandbox="allow-same-origin allow-scripts" style="width:100%;height:600px;border:none;border-radius:0 0 8px 8px;" ${viewer_config.download ? '' : 'oncontextmenu="return false;"'}></iframe>
      </div>
      <div style="padding:10px 16px;background:var(--bg);border-top:1px solid var(--border2);border-radius:0 0 8px 8px;display:flex;align-items:center;gap:8px;">
        <i class="fa fa-shield-halved" style="color:var(--accent);"></i>
        <span style="font-size:11px;color:var(--muted);">Documento protegido — Descarga: ${viewer_config.download ? 'permitida' : 'bloqueada'} · Impresión: bloqueada · Esta consulta queda registrada en la bitácora</span>
      </div>
    </div>`;

  let secs = expiresIn;
  const badge = document.getElementById('ttl-badge');
  const timer = setInterval(() => {
    secs--;
    if (badge) badge.innerHTML = `<i class="fa fa-clock"></i> Expira en ${secs}s`;
    if (secs <= 0) { clearInterval(timer); if (badge) badge.innerHTML = `<i class="fa fa-clock"></i> Enlace expirado`; }
  }, 1000);

  toast('Acceso concedido. El enlace expira en 60 segundos.', 'success');
}

async function tryForward() {
  const file_id = document.getElementById('fwd-file-id').value.trim();
  const to = document.getElementById('fwd-target').value;
  if (!file_id) return toast('Ingrese el ID del documento.', 'error');

  const res = await api('POST', '/files/forward', { file_id, to });
  const result = document.getElementById('fwd-result');
  result.style.display = 'block';

  if (!res.ok) {
    result.innerHTML = `
      <div style="background:var(--red-light);border:1px solid #fca5a5;border-radius:6px;padding:12px;display:flex;align-items:start;gap:10px;">
        <i class="fa fa-ban" style="color:var(--red);margin-top:2px;"></i>
        <div>
          <strong style="color:var(--red);font-size:13px;">Reenvío bloqueado por la política del documento</strong>
          <p style="font-size:12px;color:var(--muted);margin-top:3px;">${res.data.message || res.data.error}</p>
          <p style="font-size:11px;color:var(--muted);margin-top:3px;">Este intento quedó registrado en la bitácora de acceso del abogado remitente.</p>
        </div>
      </div>`;
    toast('Reenvío bloqueado. Intento registrado.', 'error');
  } else {
    result.innerHTML = `
      <div style="background:var(--green-light);border:1px solid #86efac;border-radius:6px;padding:12px;">
        <strong style="color:var(--green);font-size:13px;"><i class="fa fa-check"></i> Reenvío permitido por la política del documento.</strong>
      </div>`;
    toast('Reenvío permitido.', 'success');
  }
}

document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && document.getElementById('login-user')?.value) doLogin();
});

tryAutoLogin();
