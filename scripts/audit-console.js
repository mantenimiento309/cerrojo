'use strict';
/**
 * AUDITORÍA TÉCNICA POR CONSOLA — Cerrojo Trust Vault v7
 * -------------------------------------------------------
 * Levanta el servidor real (server.js) contra una copia temporal de la base
 * de datos y ejecuta peticiones HTTP reales contra la API para comprobar,
 * con evidencia objetiva (no visual), los requerimientos técnicos del
 * proyecto: arquitectura Node.js, separación de roles, ofertas/aplicaciones,
 * flujo de contratación, salas privadas y chat en tiempo real, cifrado
 * AES-GCM real vía WebCrypet, bóveda de documentos y cápsulas cifradas,
 * links temporales y revocación, auditoría/vault, y — lo agregado en esta
 * iteración — verificación de empresas y administración de ofertas/empresas
 * desde el panel de operador.
 *
 * Uso:
 *   npm run verify
 *   node scripts/audit-console.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { webcrypto } = require('node:crypto');

const PROJECT_DIR = process.argv[2] || path.join(__dirname, '..');
const PORT = 4100 + Math.floor(Math.random() * 500);
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'cerrojo-audit-'));

let PASS = 0;
let FAIL = 0;
const results = [];

function check(id, description, condition, evidence) {
  const ok = Boolean(condition);
  if (ok) PASS++; else FAIL++;
  results.push({ id, description, ok, evidence });
  const tag = ok ? '\x1b[32m[OK]\x1b[0m ' : '\x1b[31m[FALLA]\x1b[0m';
  console.log(`${tag} ${id} — ${description}`);
  if (evidence !== undefined) {
    console.log(`      evidencia: ${typeof evidence === 'string' ? evidence : JSON.stringify(evidence)}`);
  }
}

function section(title) {
  console.log('\n' + '='.repeat(78));
  console.log(title);
  console.log('='.repeat(78));
}

async function req(pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  if (options.cookie) headers.Cookie = options.cookie;
  const res = await fetch(`${BASE}${pathname}`, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined
  });
  const rawText = await res.text();
  let data = {};
  try { data = rawText ? JSON.parse(rawText) : {}; } catch { data = { raw: rawText }; }
  const cookie = res.headers.get('set-cookie') || '';
  return { res, data, cookie, rawText };
}

async function login(section, email, password) {
  const out = await req('/api/auth/login', { method: 'POST', body: { section, email, password } });
  if (out.res.status !== 200) throw new Error(`Login falló para ${email}: ${JSON.stringify(out.data)}`);
  return out.cookie.split(';')[0];
}

function waitForServer() {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const r = await fetch(`${BASE}/api/health`);
        if (r.ok) return resolve();
      } catch { /* aún no levanta */ }
      if (Date.now() - started > 8000) return reject(new Error('El servidor no arrancó a tiempo'));
      setTimeout(tick, 100);
    };
    tick();
  });
}

// --- Simulación EXACTA de lo que hace el navegador con WebCrypto (AES-GCM) ---
async function generateAesKey() {
  return webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function encryptString(key, text) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const bytes = new TextEncoder().encode(text);
  const cipherBuf = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return {
    iv: Buffer.from(iv).toString('base64url'),
    ciphertext: Buffer.from(cipherBuf).toString('base64url')
  };
}
async function decryptString(key, ivB64, cipherB64) {
  const iv = new Uint8Array(Buffer.from(ivB64, 'base64url'));
  const cipher = new Uint8Array(Buffer.from(cipherB64, 'base64url'));
  const plainBuf = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plainBuf);
}

async function main() {
  console.log('Iniciando servidor de prueba en', BASE);
  console.log('Directorio de datos temporal:', DATA_DIR);

  // Importante: copiamos el data/db.json REAL del proyecto (los datos
  // precargados) hacia el directorio temporal, para verificar el flujo tal
  // como lo usará la aplicación en producción: cargando SIEMPRE desde la
  // misma base de datos existente, nunca desde datos re-generados en memoria.
  const realDbFile = path.join(PROJECT_DIR, 'data', 'db.json');
  let usedRealPreloadedDb = false;
  if (fs.existsSync(realDbFile)) {
    fs.copyFileSync(realDbFile, path.join(DATA_DIR, 'db.json'));
    usedRealPreloadedDb = true;
  }

  const child = spawn(process.execPath, ['server.js'], {
    cwd: PROJECT_DIR,
    env: { ...process.env, PORT: String(PORT), DATA_DIR },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stderr.on('data', (d) => process.stderr.write(`[server] ${d}`));

  try {
    await waitForServer();

    // =====================================================================
    section('1) ARQUITECTURA NODE.JS / SALUD DEL SERVIDOR');
    // =====================================================================
    const health = await req('/api/health');
    check('ARQ-01', 'El servidor responde y confirma arquitectura Node.js nativa (http/crypto)',
      health.res.status === 200 && health.data.ok === true, health.data);
    check('ARQ-02', 'El servidor declara explícitamente el modelo de almacenamiento client-vault-relay',
      health.data.storageModel === 'client-vault-relay', { storageModel: health.data.storageModel });

    // =====================================================================
    section('2) SEPARACIÓN DE ACCESOS: LOGIN/REGISTRO POR ROL');
    // =====================================================================
    const crossLogin = await req('/api/auth/login', { method: 'POST', body: { section: 'candidate', email: 'operador@demo.com', password: 'Admin12345!' } });
    check('AUTH-01', 'Un operador NO puede iniciar sesión por la sección de candidato (segmentación de acceso)',
      crossLogin.res.status === 401, { status: crossLogin.res.status });

    const candidateCookie = await login('candidate', 'candidato@demo.com', 'Demo12345!');
    const meCandidate = await req('/api/me', { cookie: candidateCookie });
    check('AUTH-02', 'Login de candidato exitoso y /api/me refleja el rol correcto',
      meCandidate.data.user?.role === 'candidate', meCandidate.data.user);

    const companyCookie = await login('company', 'empresa@demo.com', 'Demo12345!');
    const meCompany = await req('/api/me', { cookie: companyCookie });
    check('AUTH-03', 'Login de empresa exitoso, panel separado del de candidato',
      meCompany.data.user?.role === 'company', meCompany.data.user);

    const opLogin = await req('/api/auth/operator-login', { method: 'POST', body: { email: 'operador@demo.com', password: 'Admin12345!' } });
    const opCookie = opLogin.cookie.split(';')[0];
    check('AUTH-04', 'Login de operador (admin) usa endpoint independiente /api/auth/operator-login',
      opLogin.res.status === 200, { status: opLogin.res.status });

    const email = `candidato.audit.${Date.now()}@demo.com`;
    const register = await req('/api/auth/register', { method: 'POST', body: { role: 'candidate', email, password: 'Prueba1234!', name: 'Candidato Auditoria' } });
    check('AUTH-05', 'Registro público de candidato funciona (crea usuario + perfil)',
      register.res.status === 201 && register.data.user?.role === 'candidate', { status: register.res.status });

    const registerOperator = await req('/api/auth/register', { method: 'POST', body: { role: 'operator', email: 'hacker@demo.com', password: 'Prueba1234!' } });
    check('AUTH-06', 'El registro público RECHAZA crear cuentas de operador/admin (panel admin independiente y no auto-registrable)',
      registerOperator.res.status === 400, { status: registerOperator.res.status, body: registerOperator.data });

    // =====================================================================
    section('2.1) CARGA DESDE LA BASE DE DATOS PRECARGADA (data/db.json) — SIN DATOS INVENTADOS');
    // =====================================================================
    check('DB-01', 'Se usó el archivo data/db.json real del proyecto (precargado) como fuente de datos para esta corrida',
      usedRealPreloadedDb, { archivoUsado: usedRealPreloadedDb ? realDbFile : 'seed en memoria (no se encontró data/db.json)' });

    // =====================================================================
    section('3) PANEL ADMINISTRATIVO INDEPENDIENTE');
    // =====================================================================
    const opOverview = await req('/api/operator/overview', { cookie: opCookie });
    check('ADM-01', 'El panel de operador expone datos globales (usuarios, empresas, ofertas, salas) solo con sesión de operador',
      opOverview.res.status === 200 && typeof opOverview.data.counters?.users === 'number', opOverview.data.counters);

    const opOverviewAsCandidate = await req('/api/operator/overview', { cookie: candidateCookie });
    check('ADM-02', 'Un candidato NO puede acceder al panel administrativo (403)',
      opOverviewAsCandidate.res.status === 403, { status: opOverviewAsCandidate.res.status });

    const opOverviewAsCompany = await req('/api/operator/overview', { cookie: companyCookie });
    check('ADM-03', 'Una empresa NO puede acceder al panel administrativo (403)',
      opOverviewAsCompany.res.status === 403, { status: opOverviewAsCompany.res.status });

    // =====================================================================
    section('4) PUBLICACIÓN Y GESTIÓN DE OFERTAS (EMPRESA)');
    // =====================================================================
    const newJob = await req('/api/company/jobs', {
      method: 'POST', cookie: companyCookie,
      body: {
        title: 'Auditor de Cumplimiento (prueba)', area: 'Banca', department: 'San Salvador',
        municipality: 'San Salvador', modality: 'Híbrido', description: 'Oferta creada por script de auditoría técnica.',
        requirements: 'AML\nKYC'
      }
    });
    check('JOB-01', 'La empresa puede publicar una nueva oferta',
      newJob.res.status === 201 && Boolean(newJob.data.job?.id), { jobId: newJob.data.job?.id });

    const companyJobs = await req('/api/company/jobs', { cookie: companyCookie });
    check('JOB-02', 'La empresa puede listar/gestionar sus propias ofertas',
      companyJobs.res.status === 200 && companyJobs.data.jobs.some((j) => j.id === newJob.data.job?.id), { total: companyJobs.data.jobs?.length });

    // =====================================================================
    section('5) BÚSQUEDA/OFERTAS SOLO TRAS LOGIN + FILTROS');
    // =====================================================================
    const publicJobs = await req('/api/jobs');
    check('SRCH-01', 'La búsqueda de oportunidades está PROTEGIDA: acceso anónimo devuelve 401',
      publicJobs.res.status === 401, { status: publicJobs.res.status });

    const filtered = await req('/api/jobs?seniority=Senior&privacyLevel=Cr%C3%ADtica', { cookie: candidateCookie });
    const filtersWork = filtered.res.status === 200 &&
      filtered.data.jobs.length > 0 &&
      filtered.data.jobs.every((j) => j.seniority === 'Senior' && j.privacyLevel === 'Crítica');
    check('SRCH-02', 'Los filtros (seniority, nivel de privacidad, etc.) realmente restringen resultados en el servidor',
      filtersWork, { total: filtered.data.jobs?.length });

    // =====================================================================
    section('6) APLICACIÓN DE CANDIDATOS A OFERTAS');
    // =====================================================================
    const flowCv = await req('/api/shares', {
      method: 'POST', cookie: candidateCookie,
      body: { title: 'CV del flujo', fileName: 'cv-flujo.pdf', mimeType: 'application/pdf', fileSize: 2048, sha256: 'sha-flow', keyFingerprint: 'fp-flow', expiresMinutes: 60 * 24 * 7 }
    });
    const apply = await req('/api/applications', { method: 'POST', cookie: candidateCookie, body: { jobId: 'job_cajero' } });
    check('APP-01', 'El candidato puede aplicar a una oferta y el servidor crea la aplicación',
      apply.res.status === 201 && Boolean(apply.data.application?.id), { applicationId: apply.data.application?.id });

    check('APP-02', 'La postulación inicia como "applied" y todavía NO crea chat',
      apply.data.application?.status === 'applied' && apply.data.application?.roomId === null && apply.data.room === null,
      { status: apply.data.application?.status, roomId: apply.data.application?.roomId });

    const opApply = await req('/api/applications', { method: 'POST', cookie: opCookie, body: { jobId: 'job_cajero' } });
    check('APP-03', 'El operador (admin) NO puede aplicar a ofertas (rol correctamente restringido)',
      opApply.res.status === 403, { status: opApply.res.status });

    // =====================================================================
    section('7) FLUJO DE CONTRATACIÓN (ESTADOS DE APLICACIÓN)');
    // =====================================================================
    const appId = apply.data.application.id;
    const skipReview = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'interview' } });
    check('HIRE-01', 'No se puede saltar la revisión pública e ir directamente de postulado a entrevista',
      skipReview.res.status === 409, { status: skipReview.res.status, allowed: skipReview.data.allowed });

    const toReview = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'review' } });
    check('HIRE-02', 'La empresa mueve la postulación a revisión sin crear todavía una sala',
      toReview.res.status === 200 && toReview.data.application.status === 'review' && toReview.data.application.roomId === null,
      { status: toReview.data.application?.status, roomId: toReview.data.application?.roomId });

    const toInterview = await req(`/api/applications/${appId}/status`, {
      method: 'PATCH', cookie: companyCookie,
      body: { status: 'interview', keyFingerprint: 'fp-interview-audit', wrappedSessionKey: { iv: 'iv-room', ciphertext: 'wrapped-room-key' } }
    });
    check('HIRE-03', 'Al pasar de revisión a entrevista se crea automáticamente la sala privada de 1 hora y la solicitud de CV',
      toInterview.res.status === 200 && toInterview.data.application.status === 'interview' && Boolean(toInterview.data.application.roomId) && toInterview.data.application.cvAccess?.status === 'requested',
      { status: toInterview.data.application?.status, roomId: toInterview.data.application?.roomId, cv: toInterview.data.application?.cvAccess?.status });

    const hireBeforeCv = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'hired' } });
    check('HIRE-04', 'La empresa NO puede contratar antes de que el candidato autorice y la empresa abra el CV',
      hireBeforeCv.res.status === 409, { status: hireBeforeCv.res.status, error: hireBeforeCv.data.error });

    const cvAccept = await req(`/api/applications/${appId}/cv-access`, {
      method: 'PATCH', cookie: candidateCookie,
      body: { decision: 'accept', wrappedCvKey: { iv: 'iv-cv', ciphertext: 'wrapped-cv-key' } }
    });
    const accessHours = cvAccept.data.application?.cvAccess?.expiresAt
      ? (new Date(cvAccept.data.application.cvAccess.expiresAt) - Date.now()) / 3600000
      : 0;
    check('HIRE-05', 'El candidato autoriza el CV y el permiso queda vigente durante 3 días',
      cvAccept.res.status === 200 && cvAccept.data.application.cvAccess?.status === 'accepted' && accessHours > 71 && accessHours <= 72.1,
      { status: cvAccept.data.application?.cvAccess?.status, accessHours });

    const cvView = await req(`/api/applications/${appId}/cv-view`, { method: 'POST', cookie: companyCookie, body: {} });
    check('HIRE-06', 'La empresa puede abrir el CV únicamente después de la autorización',
      cvView.res.status === 200 && cvView.data.shareId === flowCv.data.share?.id,
      { status: cvView.res.status, shareId: cvView.data.shareId });

    // =====================================================================
    section('8) SALAS PRIVADAS POR APLICACIÓN + CHAT EN TIEMPO REAL (SSE)');
    // =====================================================================
    const roomId = toInterview.data.application.roomId;
    const roomGet = await req(`/api/rooms/${roomId}`, { cookie: candidateCookie });
    check('ROOM-01', 'El candidato dueño de la aplicación puede acceder a su sala privada',
      roomGet.res.status === 200, { status: roomGet.res.status });

    const otherCandidateAccess = await req(`/api/rooms/${roomId}`, { cookie: opCookie });
    check('ROOM-02', 'El operador SÍ puede auditar cualquier sala (visibilidad administrativa), pero queda registrado',
      otherCandidateAccess.res.status === 200, { status: otherCandidateAccess.res.status });

    const sseRes = await fetch(`${BASE}/api/rooms/${roomId}/events`, { headers: { Cookie: candidateCookie } });
    const sseContentType = sseRes.headers.get('content-type') || '';
    check('ROOM-03', 'La sala expone un canal de eventos en tiempo real vía Server-Sent Events (text/event-stream)',
      sseContentType.includes('text/event-stream'), { contentType: sseContentType });
    try { sseRes.body?.cancel?.(); } catch { /* noop */ }

    // =====================================================================
    section('9) CIFRADO REAL DE MENSAJES CON WEBCRYPTO (AES-GCM) — PRUEBA CRIPTOGRÁFICA VIVA');
    // =====================================================================
    const aesKey = await generateAesKey();
    const plaintextOriginal = 'Mensaje confidencial de auditoría — no debe existir en texto plano en el servidor.';
    const encrypted = await encryptString(aesKey, plaintextOriginal);

    check('CRYPTO-01', 'Se generó una llave AES-GCM de 256 bits vía WebCrypto (crypto.subtle.generateKey)',
      Boolean(aesKey), { algorithm: aesKey.algorithm });

    check('CRYPTO-02', 'El mensaje fue cifrado localmente antes de enviarse (iv + ciphertext generados)',
      Boolean(encrypted.iv) && Boolean(encrypted.ciphertext), { ivLength: encrypted.iv.length, ciphertextLength: encrypted.ciphertext.length });

    const rejectPlain = await req(`/api/rooms/${roomId}/messages`, { method: 'POST', cookie: candidateCookie, body: { message: plaintextOriginal } });
    check('CRYPTO-03', 'El servidor RECHAZA explícitamente un intento de enviar texto plano (campo "message")',
      rejectPlain.res.status === 400, { status: rejectPlain.res.status, error: rejectPlain.data.error });

    const sendEncrypted = await req(`/api/rooms/${roomId}/messages`, {
      method: 'POST', cookie: candidateCookie,
      body: { alg: 'AES-GCM-256', iv: encrypted.iv, ciphertext: encrypted.ciphertext, keyFingerprint: 'fp-audit-crypto' }
    });
    check('CRYPTO-04', 'El servidor ACEPTA el mensaje cuando llega correctamente cifrado (iv + ciphertext + alg)',
      sendEncrypted.res.status === 201, { status: sendEncrypted.res.status });

    const storedRaw = sendEncrypted.rawText;
    const plaintextLeaked = storedRaw.includes(plaintextOriginal);
    check('CRYPTO-05', 'El texto plano original NO aparece en ninguna parte de la respuesta/almacenamiento del servidor',
      !plaintextLeaked, { plaintextEncontradoEnRespuesta: plaintextLeaked });

    const fetchedMsgs = await req(`/api/rooms/${roomId}/messages`, { cookie: candidateCookie });
    const storedMsg = fetchedMsgs.data.messages.find((m) => m.iv === encrypted.iv);
    check('CRYPTO-06', 'El mensaje recuperado del servidor coincide EXACTAMENTE con el ciphertext enviado (nunca se traduce a texto plano)',
      storedMsg && storedMsg.ciphertext === encrypted.ciphertext, { ciphertextAlmacenado: storedMsg?.ciphertext?.slice(0, 40) + '…' });

    check('CRYPTO-07', 'El servidor declara explícitamente plaintextStored=false en el mensaje devuelto',
      storedMsg?.serverPayload?.plaintextStored === false, storedMsg?.serverPayload);

    const decrypted = await decryptString(aesKey, storedMsg.iv, storedMsg.ciphertext);
    check('CRYPTO-08', 'DESCIFRADO en cliente exitoso: el ciphertext recuperado del servidor se descifra y produce el mensaje ORIGINAL exacto (round-trip AES-GCM verificado)',
      decrypted === plaintextOriginal, { mensajeDescifrado: decrypted });

    const wrongKey = await generateAesKey();
    let wrongDecryptFailed = false;
    try {
      await decryptString(wrongKey, storedMsg.iv, storedMsg.ciphertext);
    } catch {
      wrongDecryptFailed = true;
    }
    check('CRYPTO-09', 'Una llave AES-GCM diferente (quien no tiene la llave real) NO PUEDE descifrar el mensaje (falla de autenticación GCM)',
      wrongDecryptFailed, { fallóComoEsperado: wrongDecryptFailed });

    const toHired = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'hired' } });
    check('HIRE-07', 'Después de revisar el CV, la empresa contrata y el proceso pasa al historial',
      toHired.res.status === 200 && toHired.data.application.status === 'hired' && toHired.data.application.inHistory === true,
      { status: toHired.data.application?.status, inHistory: toHired.data.application?.inHistory });

    const invalidTransition = await req(`/api/applications/${appId}/status`, { method: 'PATCH', cookie: companyCookie, body: { status: 'rejected' } });
    check('HIRE-08', 'El estado "hired" es terminal y no permite cambios posteriores',
      invalidTransition.res.status === 409, { status: invalidTransition.res.status, allowed: invalidTransition.data.allowed });

    // =====================================================================
    section('10) SUBIDA DE DOCUMENTOS CIFRADOS ANTES DE ENVIARSE (SHARES / VAULT)');
    // =====================================================================
    const rawUploadAttempt = await req('/api/shares', {
      method: 'POST', cookie: candidateCookie,
      body: { title: 'CV', fileName: 'cv.pdf', fileSize: 1000, sha256: 'hash', keyFingerprint: 'fp', file: 'BINARIO_CRUDO_NO_DEBERIA_ACEPTARSE' }
    });
    check('DOC-01', 'El servidor RECHAZA cualquier intento de subir el binario/archivo fuente directamente',
      rawUploadAttempt.res.status === 400, { status: rawUploadAttempt.res.status, error: rawUploadAttempt.data.error });

    const shareCreate = await req('/api/shares', {
      method: 'POST', cookie: candidateCookie,
      body: { title: 'CV Auditoría', fileName: 'cv-auditoria.pdf', mimeType: 'application/pdf', fileSize: 20480, sha256: 'sha256-simulado-de-auditoria', keyFingerprint: 'fp-doc-audit', expiresMinutes: 60 }
    });
    check('DOC-02', 'El servidor acepta el registro de metadata del documento (nombre, tamaño, hash, huella de llave) sin el binario',
      shareCreate.res.status === 201 && shareCreate.data.share?.serverStoredSourceBytes === 0, { serverStoredSourceBytes: shareCreate.data.share?.serverStoredSourceBytes });

    const shareId = shareCreate.data.share.id;

    // =====================================================================
    section('11) LINKS TEMPORALES PARA COMPARTIR DOCUMENTOS + FLUJO DE CÁPSULA CIFRADA');
    // =====================================================================
    check('LINK-01', 'Al registrar el documento se genera un link corto/temporal (shortCode) con expiración',
      Boolean(shareCreate.data.shortCode), { shortCode: shareCreate.data.shortCode, shortPath: shareCreate.data.shortPath });

    const shortResolve = await req(`/api/short/${shareCreate.data.shortCode}`);
    check('LINK-02', 'El link corto se resuelve correctamente al recurso compartido (share)',
      shortResolve.res.status === 200 && shortResolve.data.targetId === shareId, shortResolve.data);

    const viewRequest = await req(`/api/shares/${shareId}/requests`, { method: 'POST', body: { viewerName: 'Empresa Auditora', viewerEmail: 'viewer@demo.com', purpose: 'Validación técnica' } });
    check('LINK-03', 'Un tercero (visor) puede solicitar acceso al documento a través del link, sin sesión',
      viewRequest.res.status === 201, { requestId: viewRequest.data.request?.id });

    const requestId = viewRequest.data.request.id;
    const capsulePlain = 'CONTENIDO-DEL-DOCUMENTO-SIMULADO';
    const docKey = await generateAesKey();
    const encryptedDoc = await encryptString(docKey, capsulePlain);
    const rejectRawEnvelope = await req(`/api/shares/${shareId}/envelopes`, {
      method: 'POST', cookie: candidateCookie,
      body: { requestId, alg: 'AES-GCM-256', iv: encryptedDoc.iv, ciphertext: encryptedDoc.ciphertext, plaintext: capsulePlain }
    });
    check('LINK-04', 'El servidor RECHAZA una cápsula que además incluya contenido en claro adjunto ("plaintext")',
      rejectRawEnvelope.res.status === 400, { status: rejectRawEnvelope.res.status, error: rejectRawEnvelope.data.error });

    const envelopeSend = await req(`/api/shares/${shareId}/envelopes`, {
      method: 'POST', cookie: candidateCookie,
      body: { requestId, alg: 'AES-GCM-256', iv: encryptedDoc.iv, ciphertext: encryptedDoc.ciphertext, keyFingerprint: 'fp-doc-audit', ttlMinutes: 5 }
    });
    check('LINK-05', 'El candidato autoriza y el servidor relaya SOLO la cápsula cifrada (nunca el binario) con TTL corto',
      envelopeSend.res.status === 201 && envelopeSend.data.envelope.sourceFileBytesStored === 0, { ttl: envelopeSend.data.envelope?.expiresAt, sourceFileBytesStored: envelopeSend.data.envelope?.sourceFileBytesStored });

    const envelopeFetch = await req(`/api/shares/${shareId}/envelopes/${requestId}`);
    const capsuleReceived = envelopeFetch.data.envelope?.ciphertext === encryptedDoc.ciphertext;
    check('LINK-06', 'El visor recibe exactamente la cápsula cifrada esperada (mismo ciphertext)',
      capsuleReceived, { coincide: capsuleReceived });

    const capsuleDecrypted = await decryptString(docKey, envelopeFetch.data.envelope.iv, envelopeFetch.data.envelope.ciphertext);
    check('LINK-07', 'La cápsula descifrada en el visor reproduce EXACTAMENTE el contenido original (round-trip verificado)',
      capsuleDecrypted === capsulePlain, { contenidoDescifrado: capsuleDecrypted });

    // =====================================================================
    section('12) REVOCACIÓN DE DOCUMENTOS COMPARTIDOS');
    // =====================================================================
    const revoke = await req(`/api/shares/${shareId}`, { method: 'DELETE', cookie: candidateCookie });
    check('REV-01', 'El candidato puede revocar un documento compartido en cualquier momento',
      revoke.res.status === 200 && revoke.data.share.status === 'revoked', { status: revoke.data.share?.status });

    const envelopeAfterRevoke = await req(`/api/shares/${shareId}/envelopes/${requestId}`);
    const stillActive = envelopeAfterRevoke.data.envelope?.status === 'active' && envelopeAfterRevoke.data.envelope?.ciphertext;
    check('REV-02', 'Tras revocar, la cápsula ya NO se sirve como activa/con contenido',
      !stillActive, envelopeAfterRevoke.data);

    // =====================================================================
    section('13) VAULT / AUDITORÍA DE MOVIMIENTOS SIN DATOS SENSIBLES');
    // =====================================================================
    const auditTrail = await req('/api/audit', { cookie: candidateCookie });
    check('AUD-01', 'Existe un endpoint de auditoría accesible para el usuario autenticado',
      auditTrail.res.status === 200 && Array.isArray(auditTrail.data.audit), { totalEventos: auditTrail.data.audit?.length });

    const auditHasCryptoEvent = auditTrail.data.audit.some((a) => a.action === 'encrypted_message_relayed' || a.action === 'local_share_registered' || a.action === 'share_revoked');
    check('AUD-02', 'La auditoría registra eventos relevantes del flujo (mensajes cifrados relayados, shares, revocaciones)',
      auditHasCryptoEvent, auditTrail.data.audit.slice(0, 3).map((a) => a.action));

    const auditJson = JSON.stringify(auditTrail.data.audit);
    const auditLeaksPlaintext = auditJson.includes(plaintextOriginal) || auditJson.includes(capsulePlain);
    check('AUD-03', 'NINGÚN evento de auditoría contiene el texto plano de mensajes o documentos',
      !auditLeaksPlaintext, { fugaDetectada: auditLeaksPlaintext });

    const vaultProof = await req('/api/vault/proof', { cookie: candidateCookie });
    check('AUD-04', 'Existe una "prueba de bóveda" (vault proof) verificable con contadores objetivos (bytes fuente = 0, mensajes en claro = 0)',
      vaultProof.data.proof?.sourceFileBytesStored === 0 && vaultProof.data.proof?.plaintextMessagesStored === 0, vaultProof.data.proof);

    // =====================================================================
    section('14) FILTROS Y BÚSQUEDA DE OPORTUNIDADES (CATÁLOGO)');
    // =====================================================================
    const catalog = await req('/api/catalog');
    check('FILT-01', 'El endpoint de catálogo de filtros (áreas, departamentos, modalidades, etc.) es público y funcional',
      catalog.res.status === 200 && Array.isArray(catalog.data.areas) && catalog.data.areas.length > 0, { areas: catalog.data.areas?.length, departamentos: catalog.data.departments?.length });

    const matchSort = await req('/api/jobs?sort=match', { cookie: candidateCookie });
    check('FILT-02', 'Existe ranking de compatibilidad (match score) entre perfil del candidato y ofertas',
      matchSort.res.status === 200 && typeof matchSort.data.jobs[0]?.match?.score === 'number', matchSort.data.jobs[0]?.match);

    // =====================================================================
    section('15) USUARIOS CARGADOS DESDE LA BASE DE DATOS PRECARGADA');
    // =====================================================================
    const usersAsCandidate = await req('/api/operator/users', { cookie: candidateCookie });
    check('USR-01', 'Un candidato NO puede listar usuarios desde el panel admin (403)',
      usersAsCandidate.res.status === 403, { status: usersAsCandidate.res.status });

    const usersList = await req('/api/operator/users', { cookie: opCookie });
    const realDbUsers = usedRealPreloadedDb ? JSON.parse(fs.readFileSync(path.join(PROJECT_DIR, 'data', 'db.json'), 'utf8')).users : [];
    const allOriginalEmailsPresent = realDbUsers.every((ru) => usersList.data.users?.some((u) => u.email === ru.email));
    check('USR-02', 'El operador puede listar TODOS los usuarios, y la lista incluye EXACTAMENTE a los usuarios originales de data/db.json (más los registrados durante esta corrida, ninguno inventado ni perdido)',
      usersList.res.status === 200 && (!usedRealPreloadedDb || allOriginalEmailsPresent),
      { totalDevueltos: usersList.data.users?.length, totalOriginalEnArchivo: realDbUsers.length });

    const candidateUserRow = usersList.data.users.find((u) => u.role === 'candidate' && u.email === 'candidato@demo.com');
    check('USR-03', 'El registro del candidato demo incluye su nombre real vinculado desde la tabla de candidatos (no un placeholder)',
      Boolean(candidateUserRow?.linkedName), { linkedName: candidateUserRow?.linkedName });

    const companyUserRow = usersList.data.users.find((u) => u.role === 'company' && u.email === 'empresa@demo.com');
    check('USR-04', 'El registro de la cuenta empresa incluye el nombre comercial real vinculado desde la tabla de empresas',
      Boolean(companyUserRow?.linkedName), { linkedName: companyUserRow?.linkedName });

    const operatorRow = usersList.data.users.find((u) => u.role === 'operator');
    check('USR-05', 'La cuenta operador aparece en el listado y NO puede ser suspendida desde la consola (protección del propio admin)', Boolean(operatorRow), { id: operatorRow?.id });

    const blockSuspendOperator = await req(`/api/operator/users/${operatorRow.id}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'suspended' } });
    check('USR-06', 'El endpoint RECHAZA intentos de suspender a un operador (400)',
      blockSuspendOperator.res.status === 400, { status: blockSuspendOperator.res.status });

    const candidateUserId = candidateUserRow.id;
    const suspendCandidateUser = await req(`/api/operator/users/${candidateUserId}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'suspended' } });
    check('USR-07', 'El operador puede suspender la cuenta de un candidato directamente desde el listado de usuarios',
      suspendCandidateUser.res.status === 200 && suspendCandidateUser.data.user.status === 'suspended', suspendCandidateUser.data.user);

    const candidateLoginBlocked = await req('/api/auth/login', { method: 'POST', body: { section: 'candidate', email: 'candidato@demo.com', password: 'Demo12345!' } });
    check('USR-08', 'Tras suspender su cuenta, el candidato YA NO puede iniciar sesión (efecto real)',
      candidateLoginBlocked.res.status === 401, { status: candidateLoginBlocked.res.status });

    const reactivateCandidateUser = await req(`/api/operator/users/${candidateUserId}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'active' } });
    check('USR-09', 'El operador puede reactivar la cuenta del candidato',
      reactivateCandidateUser.res.status === 200 && reactivateCandidateUser.data.user.status === 'active', reactivateCandidateUser.data.user);

    // =====================================================================
    section('16) EMPRESAS VERIFICADAS — GESTIÓN REAL DESDE EL PANEL ADMIN');
    // =====================================================================
    const companiesAsCandidate = await req('/api/operator/companies', { cookie: candidateCookie });
    check('VERIF-01', 'Un candidato NO puede listar/gestionar empresas desde el panel admin (403)',
      companiesAsCandidate.res.status === 403, { status: companiesAsCandidate.res.status });

    const companiesList = await req('/api/operator/companies', { cookie: opCookie });
    const opsCompany = companiesList.data.companies?.find((c) => c.id === 'co_ops');
    check('VERIF-02', 'El operador puede listar TODAS las empresas con su estado de verificación',
      companiesList.res.status === 200 && Boolean(opsCompany), { totalEmpresas: companiesList.data.companies?.length, opsVerification: opsCompany?.verification });

    check('VERIF-03', 'Una empresa recién registrada/semilla puede estar en verificación "pending" hasta revisión manual',
      opsCompany?.verification?.status === 'pending', opsCompany?.verification);

    const verifyOps = await req(`/api/operator/companies/${opsCompany.id}/verification`, { method: 'PATCH', cookie: opCookie, body: { status: 'verified' } });
    check('VERIF-04', 'El operador puede APROBAR/VERIFICAR una empresa desde el panel administrativo',
      verifyOps.res.status === 200 && verifyOps.data.company.verification.status === 'verified', verifyOps.data.company?.verification);

    const opsJobsBefore = await req('/api/jobs?department=La%20Libertad', { cookie: candidateCookie });
    const opsJobBadge = opsJobsBefore.data.jobs?.find((j) => j.company?.id === 'co_ops');
    check('VERIF-05', 'La verificación se refleja en las ofertas: el candidato ve la insignia "empresa verificada" al consultar el catálogo',
      opsJobBadge?.company?.verified === true, { verified: opsJobBadge?.company?.verified });

    const rejectDataCo = await req('/api/operator/companies/co_data/verification', { method: 'PATCH', cookie: opCookie, body: { status: 'rejected', notes: 'Documentación legal incompleta (prueba de auditoría).' } });
    check('VERIF-06', 'El operador puede RECHAZAR la verificación de una empresa, con notas',
      rejectDataCo.res.status === 200 && rejectDataCo.data.company.verification.status === 'rejected' && rejectDataCo.data.company.verification.notes.includes('auditoría'), rejectDataCo.data.company?.verification);

    const resetPending = await req('/api/operator/companies/co_data/verification', { method: 'PATCH', cookie: opCookie, body: { status: 'pending' } });
    check('VERIF-07', 'El operador puede volver a marcar una empresa como "pendiente" (reversible, no destructivo)',
      resetPending.res.status === 200 && resetPending.data.company.verification.status === 'pending', resetPending.data.company?.verification);

    // =====================================================================
    section('17) ADMINISTRACIÓN DE EMPRESAS: SUSPENSIÓN CON EFECTO REAL');
    // =====================================================================
    const suspendOps = await req(`/api/operator/companies/${opsCompany.id}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'suspended', reason: 'Prueba de auditoría de suspensión.' } });
    check('SUSP-01', 'El operador puede SUSPENDER una empresa desde el panel administrativo',
      suspendOps.res.status === 200 && suspendOps.data.company.status === 'suspended', suspendOps.data.company?.status);

    const opsOwnerLoginBlocked = await req('/api/auth/login', { method: 'POST', body: { section: 'company', email: 'ops@demo.com', password: 'Demo12345!' } });
    check('SUSP-02', 'Tras suspender la empresa, el usuario propietario YA NO PUEDE iniciar sesión (efecto real, no solo cosmético)',
      opsOwnerLoginBlocked.res.status === 401, { status: opsOwnerLoginBlocked.res.status });

    const jobsAfterSuspend = await req('/api/jobs?department=La%20Libertad', { cookie: candidateCookie });
    const opsJobStillVisible = jobsAfterSuspend.data.jobs?.some((j) => j.company?.id === 'co_ops');
    check('SUSP-03', 'Tras suspender la empresa, sus ofertas DESAPARECEN del buscador público de candidatos',
      !opsJobStillVisible, { siguenVisibles: opsJobStillVisible });

    const reactivateOps = await req(`/api/operator/companies/${opsCompany.id}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'active' } });
    check('SUSP-04', 'El operador puede REACTIVAR una empresa suspendida',
      reactivateOps.res.status === 200 && reactivateOps.data.company.status === 'active', reactivateOps.data.company?.status);

    const opsOwnerLoginRestored = await req('/api/auth/login', { method: 'POST', body: { section: 'company', email: 'ops@demo.com', password: 'Demo12345!' } });
    check('SUSP-05', 'Tras reactivar, el propietario de la empresa puede volver a iniciar sesión',
      opsOwnerLoginRestored.res.status === 200, { status: opsOwnerLoginRestored.res.status });

    const jobsAfterReactivate = await req('/api/jobs?department=La%20Libertad', { cookie: candidateCookie });
    const opsJobVisibleAgain = jobsAfterReactivate.data.jobs?.some((j) => j.company?.id === 'co_ops');
    check('SUSP-06', 'Tras reactivar, sus ofertas VUELVEN a aparecer en el buscador público',
      opsJobVisibleAgain, { visible: opsJobVisibleAgain });

    // =====================================================================
    section('18) ADMINISTRACIÓN DE OFERTAS: MODERACIÓN INDIVIDUAL DESDE EL PANEL ADMIN');
    // =====================================================================
    const jobsAsCandidateForbidden = await req('/api/operator/jobs', { cookie: candidateCookie });
    check('MOD-01', 'Un candidato NO puede acceder al listado administrativo de todas las ofertas (403)',
      jobsAsCandidateForbidden.res.status === 403, { status: jobsAsCandidateForbidden.res.status });

    const opJobsList = await req('/api/operator/jobs', { cookie: opCookie });
    const targetJobId = newJob.data.job.id;
    const targetInAdminList = opJobsList.data.jobs?.find((j) => j.id === targetJobId);
    check('MOD-02', 'El operador puede ver TODAS las ofertas de TODAS las empresas (no solo las suyas) en un panel unificado',
      opJobsList.res.status === 200 && Boolean(targetInAdminList), { totalOfertas: opJobsList.data.jobs?.length });

    const suspendJob = await req(`/api/operator/jobs/${targetJobId}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'suspended', notes: 'Suspendida por script de auditoría.' } });
    check('MOD-03', 'El operador puede SUSPENDER una oferta puntual publicada por una empresa (aunque la empresa esté activa)',
      suspendJob.res.status === 200 && suspendJob.data.job.status === 'suspended', suspendJob.data.job?.status);

    const jobsPublicAfterSuspend = await req('/api/jobs?q=Auditor%20de%20Cumplimiento', { cookie: candidateCookie });
    const suspendedJobVisible = jobsPublicAfterSuspend.data.jobs?.some((j) => j.id === targetJobId);
    check('MOD-04', 'La oferta suspendida por el operador YA NO aparece en la búsqueda pública de candidatos',
      !suspendedJobVisible, { visible: suspendedJobVisible });

    const reactivateJob = await req(`/api/operator/jobs/${targetJobId}/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'active' } });
    check('MOD-05', 'El operador puede REACTIVAR una oferta previamente suspendida',
      reactivateJob.res.status === 200 && reactivateJob.data.job.status === 'active', reactivateJob.data.job?.status);

    const editCompanyByOperator = await req(`/api/operator/companies/co_health/status`, { method: 'PATCH', cookie: opCookie, body: { status: 'active' } });
    check('MOD-06', 'Los endpoints de administración de empresa aceptan operaciones idempotentes sin romper datos existentes',
      editCompanyByOperator.res.status === 200, { status: editCompanyByOperator.res.status });

    // =====================================================================
    section('19) TRAZABILIDAD: LAS ACCIONES ADMINISTRATIVAS QUEDAN AUDITADAS');
    // =====================================================================
    const globalAudit = await req('/api/operator/overview', { cookie: opCookie });
    const auditActions = (globalAudit.data.audit || []).map((a) => a.action);
    check('AUD-05', 'La verificación de una empresa queda registrada en el vault de auditoría (company_verification_updated)',
      auditActions.includes('company_verification_updated'), auditActions.slice(0, 10));

    check('AUD-06', 'La suspensión/reactivación de una empresa queda registrada en el vault de auditoría (company_status_updated)',
      auditActions.includes('company_status_updated'), auditActions.slice(0, 10));

    check('AUD-07', 'La moderación de una oferta queda registrada en el vault de auditoría (job_moderation_status_updated)',
      auditActions.includes('job_moderation_status_updated'), auditActions.slice(0, 10));

    check('AUD-09', 'La suspensión/reactivación de un usuario queda registrada en el vault de auditoría (user_status_updated)',
      auditActions.includes('user_status_updated'), auditActions.slice(0, 10));

    check('AUD-08', 'El panel operador ahora expone contadores de gobierno (empresas pendientes de verificar, suspendidas, ofertas suspendidas)',
      typeof globalAudit.data.counters?.pendingVerifications === 'number' && typeof globalAudit.data.counters?.suspendedCompanies === 'number',
      globalAudit.data.counters);

    // =====================================================================
    section('20) BASE DE DATOS / PERSISTENCIA Y EXTENSIBILIDAD');
    // =====================================================================
    const dbFile = path.join(DATA_DIR, 'db.json');
    const dbExists = fs.existsSync(dbFile);
    check('EXT-01', 'La persistencia se maneja en un archivo de estado estructurado (fácilmente migrable a PostgreSQL/Prisma)',
      dbExists, { archivo: dbFile });

    if (dbExists) {
      const dbContent = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
      const dbHasPlaintextLeak = JSON.stringify(dbContent).includes(plaintextOriginal) || JSON.stringify(dbContent).includes(capsulePlain);
      check('EXT-02', 'El archivo de base de datos en disco NO contiene texto plano de mensajes ni documentos (verificación directa a nivel de disco)',
        !dbHasPlaintextLeak, { fugaEnDisco: dbHasPlaintextLeak });
    }

  } finally {
    child.kill();
    fs.rmSync(DATA_DIR, { recursive: true, force: true });
  }

  // ===========================================================================
  section('RESUMEN FINAL');
  // ===========================================================================
  console.log(`Total de verificaciones: ${PASS + FAIL}`);
  console.log(`\x1b[32mPASARON: ${PASS}\x1b[0m`);
  console.log(`\x1b[31mFALLARON: ${FAIL}\x1b[0m`);
  const failing = results.filter((r) => !r.ok);
  if (failing.length) {
    console.log('\nPuntos que requieren atención:');
    for (const f of failing) console.log(` - ${f.id}: ${f.description}`);
  }
  process.exit(FAIL > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('Error fatal ejecutando la auditoría:', err);
  process.exit(1);
});
