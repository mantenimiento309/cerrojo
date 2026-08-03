'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = 3300 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'cerrojo-v7-'));
let child;

test.before(async () => {
  child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env: { ...process.env, PORT: String(PORT), DATA_DIR }, stdio: ['ignore', 'pipe', 'pipe'] });
  await waitForServer();
});

test.after(() => {
  if (child) child.kill();
  fs.rmSync(DATA_DIR, { recursive: true, force: true });
});

function waitForServer() {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const res = await fetch(`${BASE}/api/health`);
        if (res.ok) return resolve();
      } catch { /* wait */ }
      if (Date.now() - started > 7000) return reject(new Error('server did not start'));
      setTimeout(tick, 80);
    };
    tick();
  });
}

async function req(pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  if (options.cookie) headers.Cookie = options.cookie;
  const res = await fetch(`${BASE}${pathname}`, { method: options.method || 'GET', headers, body: options.body ? JSON.stringify(options.body) : undefined });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  const cookie = res.headers.get('set-cookie') || '';
  return { res, data, cookie };
}

async function login(section, email, password) {
  const out = await req('/api/auth/login', { method: 'POST', body: { section, email, password } });
  assert.equal(out.res.status, 200, JSON.stringify(out.data));
  return out.cookie.split(';')[0];
}

test('healthcheck proves client-vault relay model', async () => {
  const { res, data } = await req('/api/health');
  assert.equal(res.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.storageModel, 'client-vault-relay');
  assert.equal(data.sourceFileBytesStored, 0);
  assert.equal(data.plaintextMessagesStored, 0);
  assert.equal(data.localOwnerBinaryRequired, true);
  assert.equal(data.version, 7);
  assert.equal(data.architecture.signalingModel.includes('señalización'), true);
});

test('public login is segmented; operator cannot enter as candidate', async () => {
  const bad = await req('/api/auth/login', { method: 'POST', body: { section: 'candidate', email: 'operador@demo.com', password: 'Admin12345!' } });
  assert.equal(bad.res.status, 401);
  const candidateCookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const me = await req('/api/me', { cookie: candidateCookie });
  assert.equal(me.data.user.role, 'candidate');
});

test('share metadata is accepted but raw source payload is rejected', async () => {
  const cookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const raw = await req('/api/shares', { method: 'POST', cookie, body: { title: 'CV', fileName: 'cv.pdf', fileSize: 1000, sha256: 'abc', keyFingerprint: 'fp', file: 'RAW_BYTES' } });
  assert.equal(raw.res.status, 400);
  const ok = await req('/api/shares', { method: 'POST', cookie, body: { title: 'CV local', fileName: 'cv.pdf', mimeType: 'application/pdf', fileSize: 1000, sha256: 'abc123', keyFingerprint: 'fp123', expiresMinutes: 60 } });
  assert.equal(ok.res.status, 201, JSON.stringify(ok.data));
  assert.equal(ok.data.share.serverStoredSourceBytes, 0);
  assert.equal(ok.data.proof.sourceFileBytesStored, 0);
});

test('encrypted capsule relay stores only ciphertext temporarily', async () => {
  const cookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const shareOut = await req('/api/shares', { method: 'POST', cookie, body: { title: 'Imagen local', fileName: 'doc.png', mimeType: 'image/png', fileSize: 2048, sha256: 'sha-image', keyFingerprint: 'fp-image', expiresMinutes: 60 } });
  const shareId = shareOut.data.share.id;
  const viewReq = await req(`/api/shares/${shareId}/requests`, { method: 'POST', body: { viewerName: 'Banco', viewerEmail: 'banco@example.com', purpose: 'revisión temporal' } });
  assert.equal(viewReq.res.status, 201);
  const requestId = viewReq.data.request.id;
  const env = await req(`/api/shares/${shareId}/envelopes`, { method: 'POST', cookie, body: { requestId, alg: 'AES-GCM-256', iv: 'iv-cifrado', ciphertext: 'ciphertext-solamente', keyFingerprint: 'fp-image', ttlMinutes: 10 } });
  assert.equal(env.res.status, 201, JSON.stringify(env.data));
  assert.equal(env.data.envelope.sourceFileBytesStored, 0);
  assert.equal(env.data.proof.activeEncryptedEnvelopes > 0, true);
  const delivered = await req(`/api/shares/${shareId}/envelopes/${requestId}`);
  assert.equal(delivered.res.status, 200);
  assert.equal(delivered.data.envelope.ciphertext, 'ciphertext-solamente');
  assert.equal(delivered.data.envelope.sourceFileBytesStored, 0);
});

test('chat rejects plaintext and accepts only encrypted payload', async () => {
  const cookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const roomOut = await req('/api/rooms', { method: 'POST', cookie, body: { title: 'Sala test', keyFingerprint: 'fp-chat', expiresMinutes: 60 } });
  assert.equal(roomOut.res.status, 201);
  const roomId = roomOut.data.room.id;
  const bad = await req(`/api/rooms/${roomId}/messages`, { method: 'POST', cookie, body: { text: 'hola en plano' } });
  assert.equal(bad.res.status, 400);
  const ok = await req(`/api/rooms/${roomId}/messages`, { method: 'POST', cookie, body: { alg: 'AES-GCM-256', iv: 'iv', ciphertext: 'cipher', keyFingerprint: 'fp-chat' } });
  assert.equal(ok.res.status, 201);
  assert.equal(ok.data.message.serverPayload.plaintextStored, false);
});

test('hiring follows applied -> review -> interview -> approved CV -> hired history', async () => {
  const candidateCookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const companyCookie = await login('company', 'empresa@demo.com', 'Demo12345!');

  const cv = await req('/api/shares', { method: 'POST', cookie: candidateCookie, body: {
    title: 'CV para flujo completo', fileName: 'cv-flujo.pdf', mimeType: 'application/pdf', fileSize: 4096,
    sha256: 'sha-cv-flow', keyFingerprint: 'fp-cv-flow', expiresMinutes: 60
  } });
  assert.equal(cv.res.status, 201, JSON.stringify(cv.data));

  const apply = await req('/api/applications', { method: 'POST', cookie: candidateCookie, body: { jobId: 'job_cajero' } });
  assert.equal(apply.res.status, 201, JSON.stringify(apply.data));
  const appId = apply.data.application.id;
  assert.equal(apply.data.application.status, 'applied');
  assert.equal(apply.data.application.roomId, null);
  assert.equal(apply.data.room, null);

  const skipReview = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'interview' } });
  assert.equal(skipReview.res.status, 409);

  const review = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'review' } });
  assert.equal(review.res.status, 200, JSON.stringify(review.data));
  assert.equal(review.data.application.roomId, null);
  assert.equal(Object.prototype.hasOwnProperty.call(review.data.application.candidate, 'phone'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(review.data.application.candidate, 'salaryExpectation'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(review.data.application.candidate, 'availability'), false);

  const interview = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: {
    status: 'interview',
    keyFingerprint: 'fp-interview',
    wrappedSessionKey: { iv: 'wrapped-iv', ciphertext: 'wrapped-room-key' }
  } });
  assert.equal(interview.res.status, 200);
  assert.equal(interview.data.application.status, 'interview');
  assert.equal(Boolean(interview.data.application.roomId), true);
  assert.equal(interview.data.application.cvAccess.status, 'requested');
  const roomOut = await req(`/api/rooms/${interview.data.application.roomId}`, { cookie: companyCookie });
  assert.equal(roomOut.res.status, 200);
  const roomMinutes = (new Date(roomOut.data.room.expiresAt) - Date.now()) / 60000;
  assert.equal(roomMinutes > 58 && roomMinutes <= 60.5, true);

  const accepted = await req(`/api/applications/${appId}/cv-access`, { method: 'PATCH', cookie: candidateCookie, body: {
    decision: 'accept', wrappedCvKey: { iv: 'cv-key-iv', ciphertext: 'wrapped-cv-key' }
  } });
  assert.equal(accepted.res.status, 200, JSON.stringify(accepted.data));
  assert.equal(accepted.data.application.cvAccess.status, 'accepted');
  const accessHours = (new Date(accepted.data.application.cvAccess.expiresAt) - Date.now()) / 3600000;
  assert.equal(accessHours > 71 && accessHours <= 72.1, true);

  const hireBeforeView = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'hired' } });
  assert.equal(hireBeforeView.res.status, 409);

  const envelope = await req(`/api/shares/${cv.data.share.id}/envelopes`, { method: 'POST', cookie: candidateCookie, body: {
    requestId: accepted.data.application.cvAccess.requestId,
    alg: 'AES-GCM-256', iv: 'cv-iv', ciphertext: 'encrypted-cv-bytes', keyFingerprint: 'fp-cv-flow',
    contentType: 'application/pdf', ttlMinutes: 60 * 24 * 3
  } });
  assert.equal(envelope.res.status, 201, JSON.stringify(envelope.data));
  const envelopeHours = (new Date(envelope.data.envelope.expiresAt) - Date.now()) / 3600000;
  assert.equal(envelopeHours > 71 && envelopeHours <= 72.1, true);

  const view = await req(`/api/applications/${appId}/cv-view`, { method: 'POST', cookie: companyCookie, body: {} });
  assert.equal(view.res.status, 200, JSON.stringify(view.data));

  const hired = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'hired' } });
  assert.equal(hired.res.status, 200);
  assert.equal(hired.data.application.inHistory, true);
  assert.equal(Boolean(hired.data.application.completedAt), true);
  assert.deepEqual(hired.data.application.statusHistory.map((item) => item.status), ['applied', 'review', 'interview', 'hired']);

  const closedRoom = await req(`/api/rooms/${interview.data.application.roomId}`, { cookie: companyCookie });
  assert.equal(closedRoom.data.room.status, 'closed');

  const candidateHistory = await req('/api/applications', { cookie: candidateCookie });
  const historical = candidateHistory.data.applications.find((item) => item.id === appId);
  assert.equal(historical.status, 'hired');
  assert.equal(historical.inHistory, true);

  const reject = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'rejected' } });
  assert.equal(reject.res.status, 409);
});

test('company can publish opportunity, operator cannot apply', async () => {
  const companyCookie = await login('company', 'empresa@demo.com', 'Demo12345!');
  const published = await req('/api/company/jobs', { method: 'POST', cookie: companyCookie, body: { title: 'Oficial de cumplimiento', area: 'Banca | Servicios Financieros', department: 'San Salvador', municipality: 'San Salvador', modality: 'Híbrido', salaryMin: 1500, salaryMax: 2200, description: 'Proceso privado con chat cifrado.', requirements: 'AML\nKYC' } });
  assert.equal(published.res.status, 201, JSON.stringify(published.data));
  const op = await req('/api/auth/operator-login', { method: 'POST', body: { email: 'operador@demo.com', password: 'Admin12345!' } });
  const opCookie = op.cookie.split(';')[0];
  const apply = await req('/api/applications', { method: 'POST', cookie: opCookie, body: { jobId: published.data.job.id } });
  assert.equal(apply.res.status, 403);
});


test('job search is private and has advanced filters after login', async () => {
  const publicJobs = await req('/api/jobs?seniority=Senior&privacyLevel=Cr%C3%ADtica');
  assert.equal(publicJobs.res.status, 401);

  const candidateCookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const filtered = await req('/api/jobs?seniority=Senior&privacyLevel=Cr%C3%ADtica', { cookie: candidateCookie });
  assert.equal(filtered.res.status, 200);
  assert.equal(filtered.data.jobs.length >= 1, true);
  assert.equal(filtered.data.jobs.every((j) => j.seniority === 'Senior' && j.privacyLevel === 'Crítica'), true);
  const matched = await req('/api/jobs?sort=match', { cookie: candidateCookie });
  assert.equal(matched.res.status, 200);
  assert.equal(typeof matched.data.jobs[0].match.score, 'number');
  assert.equal(Array.isArray(matched.data.jobs[0].match.reasons), true);
});


test('public landing does not expose job search before login', async () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const homeStart = html.indexOf('function renderHome');
  const accessStart = html.indexOf('function landingStep', homeStart);
  const renderHome = html.slice(homeStart, accessStart);
  assert.equal(renderHome.includes('searchForm('), false);
  assert.equal(renderHome.includes('Búsqueda laboral privada'), false);
  assert.equal(renderHome.includes('Las oportunidades y filtros aparecen después de iniciar sesión.'), true);
});

test('CV modal remains scrollable and closing it cannot block the page', () => {
  const appSource = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const cssSource = fs.readFileSync(path.join(ROOT, 'public', 'styles.css'), 'utf8');
  const closeStart = appSource.indexOf('function closeModal');
  const closeEnd = appSource.indexOf('async function showApplicationPreview', closeStart);
  const closeModalSource = appSource.slice(closeStart, closeEnd);

  assert.equal(closeModalSource.includes('root.remove()'), true);
  // Regex tolerantes al formato del CSS (con o sin espacios/newlines) — el
  // contrato es la regla en sí, no el whitespace exacto en que se escribe.
  assert.match(cssSource, /#modal-root:empty\s*\{[^}]*display:\s*none[^}]*pointer-events:\s*none[^}]*\}/);
  assert.match(cssSource, /#app-secure-view\s+iframe\s*\{[^}]*pointer-events:\s*auto[^}]*touch-action:\s*auto/);
  // Guardia crítica: nunca debe existir una regla que apague pointer-events
  // sobre el iframe del visor (bloquearía el scroll del PDF).
  assert.doesNotMatch(cssSource, /#app-secure-view\s+iframe\s*\{[^}]*pointer-events:\s*none/);
  assert.equal(appSource.includes('usingEmbeddedViewer'), true);
});

test('operator overview is audit/proof, not approval workflow', async () => {
  const op = await req('/api/auth/operator-login', { method: 'POST', body: { email: 'operador@demo.com', password: 'Admin12345!' } });
  assert.equal(op.res.status, 200);
  const overview = await req('/api/operator/overview', { cookie: op.cookie.split(';')[0] });
  assert.equal(overview.res.status, 200);
  assert.equal(overview.data.proof.sourceFileBytesStored, 0);
  assert.equal(typeof overview.data.counters.users, 'number');
  assert.equal(Object.prototype.hasOwnProperty.call(overview.data, 'approvalQueue'), false);
});

// Helper para los tests de bugs: crea candidato + empresa + share + application
// llevada hasta 'interview' (que dispara triggerCvAccessRequest automático).
// Publica un job propio en cada llamada para evitar chocar con estado dejado
// por otros tests que corrieron antes en la misma instancia del servidor.
async function setupInterviewScenario(label = 'bugfix') {
  const stamp = `${label}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
  const candidateCookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
  const companyCookie = await login('company', 'empresa@demo.com', 'Demo12345!');
  const jobOut = await req('/api/company/jobs', { method: 'POST', cookie: companyCookie, body: {
    title: `Repro ${stamp}`, area: 'Banca | Servicios Financieros', department: 'San Salvador', municipality: 'San Salvador',
    modality: 'Híbrido', salaryMin: 900, salaryMax: 1500, description: 'Job de repro.', requirements: 'x'
  } });
  assert.equal(jobOut.res.status, 201, JSON.stringify(jobOut.data));
  const jobId = jobOut.data.job.id;
  const cv = await req('/api/shares', { method: 'POST', cookie: candidateCookie, body: {
    title: `CV ${stamp}`, fileName: 'cv-bug.pdf', mimeType: 'application/pdf', fileSize: 4096,
    sha256: 'sha-' + stamp, keyFingerprint: 'fp-' + stamp, expiresMinutes: 120
  } });
  assert.equal(cv.res.status, 201);
  const apply = await req('/api/applications', { method: 'POST', cookie: candidateCookie, body: { jobId, shareId: cv.data.share.id } });
  assert.ok([200, 201].includes(apply.res.status), JSON.stringify(apply.data));
  const appId = apply.data.application.id;
  await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'review' } });
  const interview = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: {
    status: 'interview', keyFingerprint: 'fp-int-' + stamp,
    wrappedSessionKey: { iv: 'wrapped-iv', ciphertext: 'wrapped-room-key' }
  } });
  assert.equal(interview.res.status, 200, JSON.stringify(interview.data));
  assert.equal(interview.data.application.cvAccess.status, 'requested');
  return { candidateCookie, companyCookie, appId, shareId: cv.data.share.id, cvAccess: interview.data.application.cvAccess };
}

test('BUGFIX: share link público queda bloqueado mientras haya una entrevista activa', async () => {
  // Reproducción del "verdadero bug" reportado: durante una entrevista, un
  // tercero (o la propia empresa) abre /share/<id>#key=... y mandaría el
  // formulario mínimo para pedir la vista. Antes se creaba un shareRequest
  // sin applicationId y el candidato podía aprobarlo sin darse cuenta de
  // que ya existía una entrevista formal con ese mismo CV.
  const { shareId } = await setupInterviewScenario();
  const attempt = await req(`/api/shares/${shareId}/requests`, { method: 'POST', body: {
    viewerName: 'Reclutador externo', viewerEmail: 'externo@example.com', purpose: 'quiero ver el CV'
  } });
  assert.equal(attempt.res.status, 409);
  assert.match(attempt.data.error, /entrevista activo/i);
});

test('BUGFIX: GET envelope requiere sesión válida cuando la solicitud es formal', async () => {
  // El envelope generado durante una entrevista antes se podía bajar por
  // cualquiera que conociera shareId + requestId (ambos accesibles vía API
  // de aplicaciones). Ahora exige sesión de candidato dueño o empresa
  // autorizada.
  const { candidateCookie, companyCookie, appId, shareId, cvAccess } = await setupInterviewScenario();
  const accepted = await req(`/api/applications/${appId}/cv-access`, { method: 'PATCH', cookie: candidateCookie, body: {
    decision: 'accept', wrappedCvKey: { iv: 'cv-key-iv', ciphertext: 'wrapped-cv-key' }
  } });
  assert.equal(accepted.res.status, 200);
  const envelope = await req(`/api/shares/${shareId}/envelopes`, { method: 'POST', cookie: candidateCookie, body: {
    requestId: accepted.data.application.cvAccess.requestId,
    alg: 'AES-GCM-256', iv: 'cv-iv', ciphertext: 'encrypted-cv-bytes', keyFingerprint: 'fp-cv',
    contentType: 'application/pdf', ttlMinutes: 60 * 24
  } });
  assert.equal(envelope.res.status, 201);

  // Sin sesión: rechazado
  const anon = await req(`/api/shares/${shareId}/envelopes/${accepted.data.application.cvAccess.requestId}`);
  assert.equal(anon.res.status, 403);

  // Con sesión de la empresa dueña de la application: permitido
  const asCompany = await req(`/api/shares/${shareId}/envelopes/${accepted.data.application.cvAccess.requestId}`, { cookie: companyCookie });
  assert.equal(asCompany.res.status, 200);
  assert.equal(asCompany.data.envelope.ciphertext, 'encrypted-cv-bytes');

  // Con sesión del candidato dueño: permitido
  const asCandidate = await req(`/api/shares/${shareId}/envelopes/${accepted.data.application.cvAccess.requestId}`, { cookie: candidateCookie });
  assert.equal(asCandidate.res.status, 200);
});

test('BUGFIX: enrichApplication expone envelopeReady para distinguir accepted-con-cápsula', async () => {
  // Antes el badge "Autorizado hasta ..." aparecía apenas cvAccess.status
  // pasaba a 'accepted', aunque la entrega automática de la cápsula hubiera
  // fallado y la empresa no pudiera ver nada. Este flag permite al frontend
  // decir "Autorizado · esperando cápsula" hasta que llegue el envelope.
  const { candidateCookie, companyCookie, appId, shareId, cvAccess } = await setupInterviewScenario();
  const accepted = await req(`/api/applications/${appId}/cv-access`, { method: 'PATCH', cookie: candidateCookie, body: {
    decision: 'accept', wrappedCvKey: { iv: 'cv-key-iv', ciphertext: 'wrapped-cv-key' }
  } });
  assert.equal(accepted.data.application.cvAccess.status, 'accepted');
  assert.equal(accepted.data.application.cvAccess.envelopeReady, false, 'sin envelope, envelopeReady debe ser false');

  await req(`/api/shares/${shareId}/envelopes`, { method: 'POST', cookie: candidateCookie, body: {
    requestId: accepted.data.application.cvAccess.requestId,
    alg: 'AES-GCM-256', iv: 'cv-iv', ciphertext: 'encrypted-cv-bytes', keyFingerprint: 'fp-cv',
    contentType: 'application/pdf', ttlMinutes: 60 * 24
  } });

  const refreshed = await req('/api/applications', { cookie: companyCookie });
  const enriched = refreshed.data.applications.find((a) => a.id === appId);
  assert.equal(enriched.cvAccess.envelopeReady, true, 'con envelope activo, envelopeReady debe ser true');
});
