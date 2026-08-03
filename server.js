'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const SESSION_COOKIE = 'cv_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12;
const MAX_BODY_BYTES = 20 * 1024 * 1024;
const MAX_ENVELOPE_BYTES = 18 * 1024 * 1024;
const DEFAULT_SHARE_TTL_MINUTES = 60;
const DEFAULT_ENVELOPE_TTL_MINUTES = 10;
const INTERVIEW_ROOM_TTL_MINUTES = 60;
const CV_ACCESS_TTL_MINUTES = 60 * 24 * 3;
const HIRING_PROCESS = [
  'Postulación',
  'Revisión del perfil público',
  'Entrevista y chat privado (1 hora)',
  'Autorización del CV (3 días)',
  'Contratación'
];

fs.mkdirSync(DATA_DIR, { recursive: true });

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.pdf': 'application/pdf'
};

const sseClients = new Map();
let db = readState();
purgeExpired();

function iso(date = new Date()) {
  return date.toISOString();
}

function addMinutes(minutes) {
  const d = new Date();
  d.setMinutes(d.getMinutes() + Number(minutes || 0));
  return d.toISOString();
}

function addDays(days) {
  const d = new Date();
  d.setDate(d.getDate() + Number(days || 0));
  return d.toISOString();
}

function uid(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(9).toString('base64url')}`;
}

function shortCode(len = 8) {
  return crypto.randomBytes(9).toString('base64url').replace(/[-_]/g, '').slice(0, len).toLowerCase();
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('base64url')) {
  const hash = crypto.scryptSync(String(password), salt, 32).toString('base64url');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 32);
  const original = Buffer.from(hash, 'base64url');
  return original.length === derived.length && crypto.timingSafeEqual(original, derived);
}

function initials(text) {
  return String(text || 'CV')
    .split(/\s+/)
    .map((part) => part[0])
    .filter(Boolean)
    .slice(0, 2)
    .join('')
    .toUpperCase() || 'CV';
}

function readState() {
  if (fs.existsSync(DB_FILE)) {
    const loaded = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const migrated = migrateState(loaded);
    return migrated;
  }
  const seeded = seedState();
  fs.writeFileSync(DB_FILE, JSON.stringify(seeded, null, 2));
  return seeded;
}

// Los datos reales de la plataforma viven en data/db.json (precargados).
// Esta función NO reemplaza esos datos: solo completa, en el propio archivo,
// los campos nuevos (verificación de empresa, estado de cuenta) que no
// existían en versiones previas del proyecto, para que el panel admin
// trabaje siempre contra la misma base de datos precargada, nunca contra
// datos inventados en memoria.

function migrateState(loaded) {
  const KNOWN_DEMO_VERIFICATION = {
    co_banco: { status: 'verified', notes: 'Documentación legal validada por operador técnico.' },
    co_ops: { status: 'pending', notes: '' },
    co_health: { status: 'verified', notes: 'Verificación demostrativa desde consola de operador.' },
    co_data: { status: 'rejected', notes: 'Falta documentación legal vigente; pendiente de reenvío.' }
  };
  let changed = false;
  const nowIso = new Date().toISOString();

  (loaded.companies || []).forEach((company) => {
    if (!company.status) {
      company.status = 'active';
      changed = true;
    }
    if (!company.verification || !['pending', 'verified', 'rejected'].includes(company.verification.status)) {
      const preset = KNOWN_DEMO_VERIFICATION[company.id] || { status: 'pending', notes: '' };
      company.verification = {
        status: preset.status,
        notes: preset.notes,
        verifiedAt: preset.status === 'pending' ? null : nowIso,
        verifiedBy: preset.status === 'pending' ? null : 'user_operator'
      };
      changed = true;
    }
  });

  (loaded.jobs || []).forEach((jobRecord) => {
    if (!jobRecord.moderation) {
      jobRecord.moderation = { status: jobRecord.status || 'active', notes: '', moderatedAt: null, moderatedBy: null };
      changed = true;
    }
    const legacyProcess = Array.isArray(jobRecord.hiringProcess)
      && jobRecord.hiringProcess.join('|') === ['Aplicación privada', 'Chat cifrado', 'Revisión de CV local', 'Entrevista'].join('|');
    if (!Array.isArray(jobRecord.hiringProcess) || legacyProcess) {
      jobRecord.hiringProcess = [...HIRING_PROCESS];
      changed = true;
    }
  });

  (loaded.users || []).forEach((u) => {
    if (!u.status) {
      u.status = 'active';
      changed = true;
    }
  });

  (loaded.rooms || []).forEach((room) => {
    if (!Array.isArray(room.epochs)) {
      room.currentEpoch = 1;
      room.epochs = [{
        epoch: 1,
        keyFingerprint: room.keyFingerprint || 'legacy',
        wrappedKey: null,
        wrappedKeyAlg: null,
        wrappedBy: room.createdBy || null,
        createdAt: room.createdAt || iso(),
        expiresAt: iso() // force rotation on next access for legacy rooms
      }];
      changed = true;
    }
  });

  (loaded.applications || []).forEach((appRecord) => {
    if (!appRecord.cvAccess) {
      appRecord.cvAccess = emptyCvAccess();
      changed = true;
    } else if (!('wrappedCvKey' in appRecord.cvAccess)) {
      appRecord.cvAccess.wrappedCvKey = null;
      appRecord.cvAccess.wrappedCvKeyAlg = null;
      changed = true;
    }
    if (!('viewedAt' in appRecord.cvAccess)) {
      appRecord.cvAccess.viewedAt = null;
      changed = true;
    }
    if ('wrappedForKeyFingerprint' in appRecord.cvAccess && !('wrappedForCompanyKeyFingerprint' in appRecord.cvAccess)) {
      appRecord.cvAccess.wrappedForCompanyKeyFingerprint = appRecord.cvAccess.wrappedForKeyFingerprint;
      delete appRecord.cvAccess.wrappedForKeyFingerprint;
      changed = true;
    }
    if (!('wrappedForCompanyKeyFingerprint' in appRecord.cvAccess)) {
      appRecord.cvAccess.wrappedForCompanyKeyFingerprint = null;
      changed = true;
    }
    if (!('wrappedForCandidateKeyFingerprint' in appRecord.cvAccess)) {
      appRecord.cvAccess.wrappedForCandidateKeyFingerprint = null;
      changed = true;
    }
    if (!Array.isArray(appRecord.statusHistory)) {
      appRecord.statusHistory = [{ status: appRecord.status || 'applied', at: appRecord.updatedAt || appRecord.createdAt || nowIso }];
      changed = true;
    }
    if (!('completedAt' in appRecord)) {
      appRecord.completedAt = ['hired', 'rejected'].includes(appRecord.status) ? (appRecord.updatedAt || nowIso) : null;
      changed = true;
    }
    if (['applied', 'review'].includes(appRecord.status) && appRecord.roomId) {
      const legacyRoom = (loaded.rooms || []).find((room) => room.id === appRecord.roomId && room.applicationId === appRecord.id);
      if (legacyRoom && legacyRoom.kind === 'application') {
        if (legacyRoom.status === 'active') legacyRoom.status = 'closed';
        legacyRoom.closedAt = legacyRoom.closedAt || nowIso;
        appRecord.roomId = null;
        changed = true;
      }
    }
  });

  (loaded.shareRequests || []).forEach((r) => {
    if (!('applicationId' in r)) { r.applicationId = null; changed = true; }
  });

  (loaded.messages || []).forEach((m) => {
    if (!m.kind) { m.kind = 'text'; changed = true; }
    if (!('shareId' in m)) { m.shareId = null; changed = true; }
  });

  if (changed) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(DB_FILE, JSON.stringify(loaded, null, 2));
  }
  return loaded;
}

function saveState() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

function audit(actorUserId, action, entityType, entityId, meta = {}) {
  db.audit.unshift({
    id: uid('audit'),
    actorUserId: actorUserId || null,
    action,
    entityType,
    entityId,
    meta: sanitizeMeta(meta),
    createdAt: iso()
  });
  db.audit = db.audit.slice(0, 900);
}

function sanitizeMeta(meta) {
  const copy = clone(meta || {});
  for (const forbidden of ['password', 'plaintext', 'file', 'content', 'dataUrl', 'base64']) delete copy[forbidden];
  return copy;
}

function seedState() {
  const now = iso();
  const users = [
    {
      id: 'user_candidate',
      role: 'candidate',
      email: 'candidato@demo.com',
      name: 'Andrea Pérez',
      passwordHash: hashPassword('Demo12345!'),
      status: 'active',
      createdAt: now
    },
    {
      id: 'user_company',
      role: 'company',
      email: 'empresa@demo.com',
      name: 'Banco Horizonte',
      passwordHash: hashPassword('Demo12345!'),
      status: 'active',
      createdAt: now
    },
    {
      id: 'user_company_ops',
      role: 'company',
      email: 'ops@demo.com',
      name: 'Innova Shared Services',
      passwordHash: hashPassword('Demo12345!'),
      status: 'active',
      createdAt: now
    },
    {
      id: 'user_operator',
      role: 'operator',
      email: 'operador@demo.com',
      name: 'Operador Técnico',
      passwordHash: hashPassword('Admin12345!'),
      status: 'active',
      createdAt: now
    }
  ];

  const candidates = [
    {
      id: 'cand_andrea',
      userId: 'user_candidate',
      firstName: 'Andrea',
      lastName: 'Pérez',
      headline: 'Analista de datos y operaciones',
      phone: '7000-0000',
      department: 'San Salvador',
      municipality: 'San Salvador',
      salaryExpectation: 1200,
      availability: 'Inmediata',
      summary: 'Perfil inicial con CV cifrado localmente, postulaciones privadas y salas temporales.',
      skills: ['Excel avanzado', 'SQL', 'Atención al cliente', 'Procesos'],
      education: [{ title: 'Licenciatura en Administración', institution: 'Universidad Demo', year: '2022' }],
      experience: [{ role: 'Analista de operaciones', company: 'Empresa Demo', period: '2022-2025' }],
      createdAt: now
    }
  ];

  const companies = [
    {
      id: 'co_banco',
      ownerUserId: 'user_company',
      commercialName: 'Banco Horizonte',
      legalName: 'Banco Horizonte, S.A.',
      sector: 'Banca | Servicios Financieros',
      size: '1001+',
      department: 'San Salvador',
      municipality: 'San Salvador',
      description: 'Institución financiera interesada en reclutamiento privado, control de documentos y trazabilidad sin exponer datos.',
      contactName: 'María López',
      contactRole: 'RRHH',
      phone: '2200-1000',
      website: 'https://banco-horizonte.example',
      riskProfile: 'Alto control de datos',
      status: 'active',
      verification: { status: 'verified', notes: 'Documentación legal validada por operador técnico.', verifiedAt: now, verifiedBy: 'user_operator' },
      createdAt: now
    },
    {
      id: 'co_ops',
      ownerUserId: 'user_company_ops',
      commercialName: 'Innova Shared Services',
      legalName: 'Innova Shared Services, S.A. de C.V.',
      sector: 'Operaciones | BPO',
      size: '501-1000',
      department: 'La Libertad',
      municipality: 'Antiguo Cuscatlán',
      description: 'Operación regional con contratación por perfiles y chats privados temporales.',
      contactName: 'Carlos Mejía',
      contactRole: 'Recruiting Lead',
      phone: '2200-2000',
      website: '',
      riskProfile: 'Medio',
      status: 'active',
      verification: { status: 'pending', notes: '', verifiedAt: null, verifiedBy: null },
      createdAt: now
    },
    {
      id: 'co_health',
      ownerUserId: null,
      commercialName: 'Clínica Nova',
      legalName: 'Clínica Nova, S.A.',
      sector: 'Salud',
      size: '101-500',
      department: 'San Salvador',
      municipality: 'San Salvador',
      description: 'Contratación de personal médico y técnico.',
      contactName: '',
      contactRole: '',
      phone: '',
      website: '',
      riskProfile: 'Medio',
      status: 'active',
      verification: { status: 'verified', notes: 'Verificación demostrativa desde consola de operador.', verifiedAt: now, verifiedBy: 'user_operator' },
      createdAt: now
    },
    {
      id: 'co_data',
      ownerUserId: null,
      commercialName: 'DataBridge SV',
      legalName: 'DataBridge SV, S.A.',
      sector: 'Informática | Internet',
      size: '51-100',
      department: 'San Salvador',
      municipality: 'San Salvador',
      description: 'Equipo de tecnología, datos y soporte.',
      contactName: '',
      contactRole: '',
      phone: '',
      website: '',
      riskProfile: 'Medio',
      status: 'active',
      verification: { status: 'rejected', notes: 'Falta documentación legal vigente; pendiente de reenvío.', verifiedAt: now, verifiedBy: 'user_operator' },
      createdAt: now
    }
  ];

  const jobs = [
    job('job_riesgo', 'co_banco', 'Analista de Riesgo Operativo', 'Banca | Servicios Financieros', 'San Salvador', 'San Salvador', 'Híbrido', 1100, 1600, 'Tiempo completo', 'Control interno, matrices de riesgo, conciliación de hallazgos y documentación de procesos para auditorías internas.', ['Excel avanzado', 'Gestión de riesgo', 'Comunicación clara', 'Controles internos'], 30, { seniority: 'Semi senior', schedule: 'Lunes a viernes', privacyLevel: 'Alta', vacancies: 2, routeHint: 'Metrocentro · Centro financiero', benefits: ['Seguro médico', 'Bonos por desempeño', 'Home office parcial'], tags: ['Riesgo', 'Auditoría', 'Banca'], education: 'Administración, Economía, Ingeniería o carreras afines', languages: ['Español nativo'] }),
    job('job_cajero', 'co_banco', 'Ejecutivo de Servicio Bancario', 'Banca | Servicios Financieros', 'San Salvador', 'San Salvador', 'Presencial', 650, 900, 'Tiempo completo', 'Atención a clientes, manejo de procesos bancarios, validación documental y apertura de productos financieros.', ['Experiencia en servicio', 'Disponibilidad', 'Buena presentación', 'Manejo de caja'], 28, { seniority: 'Junior', schedule: 'Horario bancario', privacyLevel: 'Media', vacancies: 4, routeHint: 'Agencias San Salvador', benefits: ['Prestaciones de ley', 'Capacitación pagada', 'Crecimiento interno'], tags: ['Servicio al cliente', 'Caja', 'Banco'], education: 'Bachillerato o estudios universitarios', languages: ['Español nativo'] }),
    job('job_cumplimiento', 'co_banco', 'Oficial de Cumplimiento KYC', 'Banca | Servicios Financieros', 'San Salvador', 'San Salvador', 'Híbrido', 1500, 2200, 'Tiempo completo', 'Debida diligencia, revisión KYC/AML, matrices de riesgo cliente y documentación para entes reguladores.', ['KYC', 'AML', 'Excel avanzado', 'Redacción ejecutiva'], 42, { seniority: 'Senior', schedule: 'Lunes a viernes', privacyLevel: 'Crítica', vacancies: 1, routeHint: 'Torre financiera · rutas 30B / 52', benefits: ['Seguro privado', 'Estabilidad bancaria', 'Certificaciones'], tags: ['AML', 'KYC', 'Regulatorio'], education: 'Derecho, Finanzas, Auditoría o carreras afines', languages: ['Inglés intermedio'] }),
    job('job_soporte', 'co_data', 'Soporte Técnico N2', 'Informática | Internet', 'San Salvador', 'San Salvador', 'Híbrido', 850, 1200, 'Tiempo completo', 'Soporte técnico remoto, documentación de incidentes, escalamiento a infraestructura y atención bajo SLA.', ['Windows/Linux', 'Redes básicas', 'Inglés intermedio', 'Ticketing'], 40, { seniority: 'Semi senior', schedule: 'Rotativo con guardias', privacyLevel: 'Media', vacancies: 3, routeHint: 'Zona Escalón · híbrido 3/2', benefits: ['Equipo corporativo', 'Certificaciones', 'Seguro'], tags: ['Helpdesk', 'Infraestructura', 'SLA'], education: 'Técnico en sistemas o ingeniería', languages: ['Inglés intermedio'] }),
    job('job_data', 'co_data', 'Data Analyst Junior', 'Informática | Internet', 'San Salvador', 'San Salvador', 'Remoto', 900, 1300, 'Tiempo completo', 'Reportería, SQL básico, limpieza de datos, dashboards y análisis operativo para equipos regionales.', ['SQL', 'Power BI', 'Excel', 'Pensamiento analítico'], 45, { seniority: 'Junior', schedule: 'Flexible', privacyLevel: 'Alta', vacancies: 2, routeHint: 'Remoto con reuniones quincenales', benefits: ['Trabajo remoto', 'Mentoría', 'Bonos por proyecto'], tags: ['Data', 'BI', 'SQL'], education: 'Estudios en informática, estadística o administración', languages: ['Inglés intermedio'] }),
    job('job_sec', 'co_data', 'Analista de Seguridad de Información', 'Informática | Internet', 'San Salvador', 'San Salvador', 'Híbrido', 1600, 2400, 'Tiempo completo', 'Monitoreo de controles, revisión de accesos, evidencias ISO 27001 y coordinación de respuesta ante incidentes.', ['ISO 27001', 'Gestión de accesos', 'SIEM', 'Análisis de incidentes'], 50, { seniority: 'Senior', schedule: 'Lunes a viernes', privacyLevel: 'Crítica', vacancies: 1, routeHint: 'Híbrido · centro corporativo', benefits: ['Seguro privado', 'Formación internacional', 'Bono anual'], tags: ['Ciberseguridad', 'ISO', 'Riesgo tecnológico'], education: 'Ingeniería en sistemas o experiencia equivalente', languages: ['Inglés avanzado'] }),
    job('job_bpo', 'co_ops', 'Agente de Operaciones Bilingüe', 'Call Center | BPO', 'La Libertad', 'Antiguo Cuscatlán', 'Presencial', 700, 1000, 'Turnos rotativos', 'Gestión de casos, comunicación con clientes, control de métricas de calidad y documentación de tickets.', ['Inglés avanzado', 'Computación básica', 'Orientación al cliente', 'Digitación'], 25, { seniority: 'Junior', schedule: 'Turnos rotativos', privacyLevel: 'Media', vacancies: 12, routeHint: 'Santa Elena · rutas 42 / 101D', benefits: ['Bonos por idioma', 'Transporte nocturno', 'Capacitación'], tags: ['Bilingüe', 'Operaciones', 'BPO'], education: 'Bachillerato completo', languages: ['Inglés avanzado'] }),
    job('job_opslead', 'co_ops', 'Supervisor de Operaciones Regionales', 'Operaciones | Logística', 'La Libertad', 'Antiguo Cuscatlán', 'Presencial', 1200, 1800, 'Tiempo completo', 'Gestión de equipo, seguimiento de KPIs, planes de mejora y coordinación con clientes regionales.', ['Liderazgo', 'Excel avanzado', 'Métricas operativas', 'Inglés intermedio'], 33, { seniority: 'Semi senior', schedule: 'Lunes a viernes + cierres', privacyLevel: 'Alta', vacancies: 1, routeHint: 'Santa Elena · parqueo disponible', benefits: ['Bono por KPIs', 'Seguro', 'Plan carrera'], tags: ['Supervisión', 'KPIs', 'Operaciones'], education: 'Administración, Ingeniería Industrial o afines', languages: ['Inglés intermedio'] }),
    job('job_med', 'co_health', 'Técnico de Emergencias Médicas', 'Salud', 'San Salvador', 'San Salvador', 'Presencial', 500, 700, 'Turnos', 'Atención inicial, traslado seguro, coordinación con equipo médico y control de inventario de ambulancia.', ['Credenciales vigentes', 'Disponibilidad de turnos', 'Primeros auxilios'], 36, { seniority: 'Junior', schedule: 'Turnos 24/48', privacyLevel: 'Media', vacancies: 5, routeHint: 'Base médica San Salvador', benefits: ['Uniformes', 'Seguro de vida', 'Horas extra'], tags: ['Emergencias', 'Salud', 'Turnos'], education: 'Técnico en emergencias médicas', languages: ['Español nativo'] }),
    job('job_medico', 'co_health', 'Médico General para Teleorientación', 'Salud', 'San Salvador', 'San Salvador', 'Remoto', 1100, 1600, 'Servicios profesionales', 'Atención de teleorientación, criterio clínico inicial y derivación a red de centros autorizados.', ['JVPM vigente', 'Telemedicina', 'Comunicación empática'], 38, { seniority: 'Semi senior', schedule: 'Turnos flexibles', privacyLevel: 'Alta', vacancies: 3, routeHint: 'Remoto', benefits: ['Flexibilidad', 'Pago por bloque', 'Plataforma clínica'], tags: ['Telemedicina', 'Salud', 'Remoto'], education: 'Doctorado en Medicina', languages: ['Español nativo'] }),
    job('job_lab', 'co_health', 'Coordinador de Laboratorio Clínico', 'Salud', 'San Salvador', 'San Salvador', 'Presencial', 950, 1400, 'Tiempo completo', 'Coordinación de procesos de laboratorio, control de calidad y seguimiento a muestras críticas.', ['Laboratorio clínico', 'Control de calidad', 'Liderazgo'], 44, { seniority: 'Semi senior', schedule: 'Lunes a sábado', privacyLevel: 'Alta', vacancies: 1, routeHint: 'Colonia Médica', benefits: ['Seguro', 'Capacitación técnica', 'Uniformes'], tags: ['Laboratorio', 'Calidad', 'Salud'], education: 'Licenciatura en Laboratorio Clínico', languages: ['Español nativo'] })
  ];

  const app = {
    id: 'app_demo',
    jobId: 'job_riesgo',
    candidateId: 'cand_andrea',
    companyId: 'co_banco',
    status: 'interview',
    note: 'Aplicación inicial con sala privada.',
    createdAt: now,
    updatedAt: now,
    roomId: 'room_demo',
    completedAt: null,
    statusHistory: [{ status: 'interview', at: now }],
    cvAccess: emptyCvAccess()
  };

  const room = {
    id: 'room_demo',
    title: 'Sala privada · Andrea Pérez / Banco Horizonte',
    kind: 'application',
    candidateId: 'cand_andrea',
    companyId: 'co_banco',
    applicationId: 'app_demo',
    createdBy: 'user_company',
    currentEpoch: 1,
    epochs: [{
      epoch: 1,
      keyFingerprint: 'local-demo-key',
      wrappedKey: null,
      wrappedKeyAlg: null,
      wrappedBy: 'user_company',
      createdAt: now,
      expiresAt: now // demo room starts "expired" so it self-heals via rotation on first real visit
    }],
    expiresAt: addMinutes(INTERVIEW_ROOM_TTL_MINUTES),
    status: 'active',
    createdAt: now
  };

  return {
    version: 7,
    users,
    sessions: [],
    candidates,
    companies,
    jobs,
    applications: [app],
    rooms: [room],
    messages: [],
    shares: [],
    shareRequests: [],
    envelopes: [],
    shortLinks: [],
    audit: [
      { id: uid('audit'), actorUserId: null, action: 'system_seeded', entityType: 'system', entityId: 'seed', meta: { mode: 'client-vault-relay' }, createdAt: now }
    ]
  };
}

function job(id, companyId, title, area, department, municipality, modality, salaryMin, salaryMax, contractType, description, requirements, expiresDays, extras = {}) {
  return {
    id,
    companyId,
    title,
    area,
    department,
    municipality,
    modality,
    salaryMin,
    salaryMax,
    contractType,
    description,
    requirements,
    seniority: extras.seniority || 'Junior',
    schedule: extras.schedule || 'Lunes a viernes',
    privacyLevel: extras.privacyLevel || 'Media',
    vacancies: Number(extras.vacancies || 1),
    routeHint: extras.routeHint || '',
    benefits: Array.isArray(extras.benefits) ? extras.benefits : [],
    tags: Array.isArray(extras.tags) ? extras.tags : [],
    education: extras.education || '',
    languages: Array.isArray(extras.languages) ? extras.languages : [],
    hiringProcess: extras.hiringProcess || [...HIRING_PROCESS],
    status: 'active',
    expiresAt: addDays(expiresDays),
    createdAt: iso()
  };
}

function publicUser(user) {
  if (!user) return null;
  const out = {
    id: user.id,
    role: user.role,
    email: user.email,
    name: user.name,
    status: user.status,
    createdAt: user.createdAt
  };
  if (user.role === 'candidate') {
    const candidate = db.candidates.find((c) => c.userId === user.id);
    out.candidateId = candidate?.id || null;
    out.profile = candidate ? candidateSummary(candidate) : null;
  }
  if (user.role === 'company') {
    const company = db.companies.find((c) => c.ownerUserId === user.id);
    out.companyId = company?.id || null;
    out.company = company ? companySummary(company) : null;
  }
  return out;
}

function candidateSummary(candidate) {
  return {
    id: candidate.id,
    fullName: `${candidate.firstName || ''} ${candidate.lastName || ''}`.trim() || 'Candidato',
    firstName: candidate.firstName,
    lastName: candidate.lastName,
    headline: candidate.headline,
    department: candidate.department,
    municipality: candidate.municipality,
    phone: candidate.phone,
    salaryExpectation: candidate.salaryExpectation,
    availability: candidate.availability,
    skills: candidate.skills || [],
    completeness: candidateCompleteness(candidate),
    publicKey: userPublicKeyFor(candidate.userId)
  };
}

function candidatePublicSummary(candidate) {
  return {
    id: candidate.id,
    fullName: `${candidate.firstName || ''} ${candidate.lastName || ''}`.trim() || 'Candidato',
    headline: candidate.headline,
    department: candidate.department,
    municipality: candidate.municipality,
    skills: candidate.skills || [],
    completeness: candidateCompleteness(candidate),
    publicKey: userPublicKeyFor(candidate.userId)
  };
}

function companySummary(company) {
  return {
    id: company.id,
    commercialName: company.commercialName,
    legalName: company.legalName,
    sector: company.sector,
    department: company.department,
    municipality: company.municipality,
    description: company.description,
    logoText: initials(company.commercialName),
    riskProfile: company.riskProfile,
    completeness: companyCompleteness(company),
    status: company.status || 'active',
    verification: normalizeVerification(company.verification),
    verified: normalizeVerification(company.verification).status === 'verified',
    publicKey: userPublicKeyFor(company.ownerUserId)
  };
}

function userPublicKeyFor(userId) {
  if (!userId) return null;
  const user = db.users.find((u) => u.id === userId);
  return user?.publicKey || null;
}

// Huella corta y estable de una llave pública ECDH, para poder comparar "es
// la misma llave" sin comparar objetos completos. Se usa para detectar
// cuando la llave con la que se envolvió el CV de un candidato ya no
// coincide con la llave pública ACTUAL de la empresa — típicamente porque
// la empresa entró desde otro navegador/dispositivo, o se le borraron los
// datos del sitio, lo cual genera una identidad ECDH nueva en silencio.
function publicKeyFingerprint(pk) {
  if (!pk || !pk.x || !pk.y) return null;
  return crypto.createHash('sha256').update(`${pk.x}.${pk.y}`).digest('hex').slice(0, 24);
}

function normalizeVerification(verification) {
  const v = verification || {};
  return {
    status: ['pending', 'verified', 'rejected'].includes(v.status) ? v.status : 'pending',
    notes: v.notes || '',
    verifiedAt: v.verifiedAt || null,
    verifiedBy: v.verifiedBy || null
  };
}

function companyIsOperable(company) {
  return Boolean(company) && (company.status || 'active') === 'active';
}

function adminCompanyView(company) {
  const owner = db.users.find((u) => u.id === company.ownerUserId);
  const jobs = db.jobs.filter((j) => j.companyId === company.id);
  return {
    ...companySummary(company),
    ownerEmail: owner?.email || null,
    ownerStatus: owner?.status || null,
    jobsTotal: jobs.length,
    jobsActive: jobs.filter((j) => j.status === 'active').length,
    applicationsTotal: db.applications.filter((a) => a.companyId === company.id).length,
    createdAt: company.createdAt
  };
}

function adminJobView(jobRecord) {
  const company = db.companies.find((c) => c.id === jobRecord.companyId);
  return {
    ...clone(jobRecord),
    company: company ? companySummary(company) : null,
    applicationsTotal: db.applications.filter((a) => a.jobId === jobRecord.id).length
  };
}

function adminUserView(u) {
  let linkedName = null;
  if (u.role === 'candidate') {
    const cand = db.candidates.find((c) => c.userId === u.id);
    linkedName = cand ? `${cand.firstName || ''} ${cand.lastName || ''}`.trim() || null : null;
  } else if (u.role === 'company') {
    linkedName = db.companies.find((c) => c.ownerUserId === u.id)?.commercialName || null;
  }
  return {
    id: u.id,
    email: u.email,
    role: u.role,
    status: u.status || 'active',
    linkedName,
    createdAt: u.createdAt || null
  };
}

function candidateCompleteness(c) {
  const base = ['firstName', 'lastName', 'headline', 'phone', 'department', 'municipality', 'salaryExpectation', 'availability', 'summary'];
  let done = base.filter((k) => filled(c[k])).length;
  if (c.skills?.length) done++;
  if (c.education?.length) done++;
  if (c.experience?.length) done++;
  return Math.round((done / (base.length + 3)) * 100);
}

function companyCompleteness(c) {
  const base = ['commercialName', 'legalName', 'sector', 'size', 'department', 'municipality', 'description', 'contactName', 'contactRole', 'phone'];
  let done = base.filter((k) => filled(c[k])).length;
  if (c.website) done++;
  if (c.riskProfile) done++;
  return Math.round((done / (base.length + 2)) * 100);
}

function filled(v) {
  return Array.isArray(v) ? v.length > 0 : v !== undefined && v !== null && String(v).trim() !== '';
}

function enrichJob(job, viewerUser = null) {
  const company = db.companies.find((c) => c.id === job.companyId);
  const viewer = viewerUser && viewerUser.role ? viewerUser : null;
  return {
    ...clone(job),
    company: company ? companySummary(company) : null,
    match: calculateJobMatch(job, viewer)
  };
}

function calculateJobMatch(job, viewerUser = null) {
  if (!viewerUser || viewerUser.role !== 'candidate') return null;
  const candidate = candidateForUser(viewerUser);
  if (!candidate) return null;
  let score = 48;
  const reasons = [];
  const skills = (candidate.skills || []).map((s) => String(s).toLowerCase());
  const haystack = [job.title, job.area, job.description, ...(job.requirements || []), ...(job.tags || [])].join(' ').toLowerCase();
  const hits = skills.filter((skill) => skill && haystack.includes(skill));
  if (hits.length) { score += Math.min(28, hits.length * 9); reasons.push(`${hits.length} habilidad(es) coinciden`); }
  if (candidate.department && candidate.department === job.department) { score += 10; reasons.push('Mismo departamento'); }
  if (candidate.salaryExpectation && job.salaryMax && Number(job.salaryMax) >= Number(candidate.salaryExpectation)) { score += 8; reasons.push('Rango salarial compatible'); }
  if (job.modality === 'Remoto') { score += 4; reasons.push('Modalidad flexible'); }
  score = Math.max(35, Math.min(98, score));
  return { score, label: score >= 82 ? 'Alta compatibilidad' : score >= 65 ? 'Buena compatibilidad' : 'Compatibilidad base', reasons };
}

function enrichApplication(app) {
  const job = db.jobs.find((j) => j.id === app.jobId);
  const company = db.companies.find((c) => c.id === app.companyId);
  const candidate = db.candidates.find((c) => c.id === app.candidateId);
  const cvAccess = clone(app.cvAccess || {});
  if (cvAccess.wrappedCvKey) {
    const currentCompanyKeyFp = publicKeyFingerprint(company ? userPublicKeyFor(company.ownerUserId) : null);
    const currentCandidateKeyFp = publicKeyFingerprint(candidate ? userPublicKeyFor(candidate.userId) : null);
    const companyKeyChanged = Boolean(cvAccess.wrappedForCompanyKeyFingerprint) && Boolean(currentCompanyKeyFp) && currentCompanyKeyFp !== cvAccess.wrappedForCompanyKeyFingerprint;
    const candidateKeyChanged = Boolean(cvAccess.wrappedForCandidateKeyFingerprint) && Boolean(currentCandidateKeyFp) && currentCandidateKeyFp !== cvAccess.wrappedForCandidateKeyFingerprint;
    cvAccess.keyMismatch = companyKeyChanged || candidateKeyChanged;
    cvAccess.keyMismatchSide = companyKeyChanged ? 'company' : (candidateKeyChanged ? 'candidate' : null);
  } else {
    cvAccess.keyMismatch = false;
    cvAccess.keyMismatchSide = null;
  }
  // Bugfix (badge que miente): la empresa antes veía "Autorizado hasta ..."
  // apenas cvAccess.status pasaba a 'accepted', aunque la entrega de la
  // cápsula hubiera fallado (por ejemplo, el candidato aceptó desde un
  // navegador que no tenía el archivo o la llave local). Este flag distingue
  // "aceptado formalmente" de "aceptado + hay cápsula descifrable esperando".
  cvAccess.envelopeReady = Boolean(
    cvAccess.requestId &&
    db.envelopes.some((e) =>
      e.requestId === cvAccess.requestId &&
      e.status === 'active' &&
      new Date(e.expiresAt) > new Date()
    )
  );
  return {
    ...clone(app),
    cvAccess,
    job: job ? enrichJob(job) : null,
    company: company ? companySummary(company) : null,
    candidate: candidate ? candidatePublicSummary(candidate) : null,
    terminal: ['hired', 'rejected'].includes(app.status),
    inHistory: ['hired', 'rejected'].includes(app.status),
    allowedNext: allowedApplicationTransitions(app.status)
  };
}

function getCookie(req, name) {
  const header = req.headers.cookie || '';
  const parts = header.split(';').map((p) => p.trim());
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq) === name) return decodeURIComponent(part.slice(eq + 1));
  }
  return null;
}

function setSessionCookie(res, sessionId) {
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(sessionId)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0`);
}

function currentUser(req) {
  const token = getCookie(req, SESSION_COOKIE);
  if (!token) return null;
  const session = db.sessions.find((s) => s.id === token && new Date(s.expiresAt) > new Date());
  if (!session) return null;
  return db.users.find((u) => u.id === session.userId && u.status === 'active') || null;
}

function createSession(user, req) {
  const session = {
    id: uid('sess'),
    userId: user.id,
    ipHash: crypto.createHash('sha256').update(String(req.socket.remoteAddress || '')).digest('hex').slice(0, 16),
    createdAt: iso(),
    expiresAt: addMinutes(SESSION_TTL_MS / 60000)
  };
  db.sessions.push(session);
  db.sessions = db.sessions.filter((s) => new Date(s.expiresAt) > new Date()).slice(-300);
  return session;
}

function json(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function text(res, status, body, contentType = 'text/plain; charset=utf-8') {
  res.writeHead(status, { 'Content-Type': contentType, 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function fail(res, status, message, extra = {}) {
  return json(res, status, { error: message, ...extra });
}

function notFound(res) {
  return fail(res, 404, 'Recurso no encontrado');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload demasiado grande'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('JSON inválido'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function requireUser(req, res, roles = []) {
  const user = currentUser(req);
  if (!user) {
    fail(res, 401, 'Sesión requerida');
    return null;
  }
  if (roles.length && !roles.includes(user.role)) {
    fail(res, 403, 'Acceso no permitido para este rol');
    return null;
  }
  return user;
}

function candidateForUser(user) {
  return db.candidates.find((c) => c.userId === user.id) || null;
}

function companyForUser(user) {
  return db.companies.find((c) => c.ownerUserId === user.id) || null;
}

function rejectRawUploadPayload(body) {
  const keys = Object.keys(body || {});
  const forbidden = ['file', 'content', 'data', 'dataUrl', 'base64', 'blob', 'raw', 'bytes', 'plain', 'plaintext', 'documentBinary'];
  return keys.find((k) => forbidden.includes(k));
}

function isBase64Like(value) {
  return typeof value === 'string' && value.length > 200 && /^[A-Za-z0-9+/=_-]+$/.test(value);
}

function assertNoPlaintextMessage(body) {
  if ('message' in body || 'text' in body || 'plaintext' in body || 'plain' in body) return false;
  return Boolean(body && body.iv && body.ciphertext && body.alg);
}

function envelopeBytes(envelope) {
  return Buffer.byteLength(String(envelope?.ciphertext || ''), 'utf8') + Buffer.byteLength(String(envelope?.iv || ''), 'utf8');
}

function vaultProof() {
  const activeEnvelopes = db.envelopes.filter((e) => e.status === 'active' && new Date(e.expiresAt) > new Date());
  return {
    storageModel: 'client-vault-relay',
    serverRole: 'intermediario ciego: sesiones, metadata, mensajes cifrados y cápsulas cifradas con TTL',
    sourceFileBytesStored: 0,
    plaintextMessagesStored: 0,
    plaintextDocumentsStored: 0,
    localOwnerBinaryRequired: true,
    activeEncryptedEnvelopes: activeEnvelopes.length,
    activeEnvelopeBytesApprox: activeEnvelopes.reduce((sum, e) => sum + envelopeBytes(e), 0),
    shareMetadataRecords: db.shares.length,
    activeRooms: db.rooms.filter((r) => r.status === 'active' && new Date(r.expiresAt) > new Date()).length,
    purgePolicy: 'TTL por sala, link, mensaje y cápsula. El binario fuente no se persiste en servidor.',
    architecture: {
      dataRoomModel: 'Papermark-style: links, permisos, eventos y analítica sin almacenar el documento fuente plano',
      signalingModel: 'Syncthing-style: servidor central como señalización/descubrimiento; propietario conserva el binario',
      graphModel: 'GUN-style: eventos de solicitud, autorización, entrega cifrada, revocación y expiración como grafo auditable',
      productionPath: ['PostgreSQL + Prisma para metadata', 'S3 privado opcional solo para cápsulas cifradas temporales', 'Tinybird o cola analítica para eventos sin contenido', 'Keychain/Keystore en móvil para llaves y binarios']
    }
  };
}

function purgeExpired() {
  const now = new Date();
  let changed = false;
  const beforeMessages = db.messages.length;
  db.messages = db.messages.filter((m) => !m.expiresAt || new Date(m.expiresAt) > now);
  if (db.messages.length !== beforeMessages) changed = true;

  for (const room of db.rooms) {
    if (room.status === 'active' && room.expiresAt && new Date(room.expiresAt) <= now) {
      room.status = 'expired';
      changed = true;
    }
  }
  for (const share of db.shares) {
    if (share.status === 'active' && share.expiresAt && new Date(share.expiresAt) <= now) {
      share.status = 'expired';
      changed = true;
    }
  }
  for (const envelope of db.envelopes) {
    if (envelope.status === 'active' && new Date(envelope.expiresAt) <= now) {
      envelope.status = 'expired';
      envelope.ciphertext = '';
      envelope.iv = '';
      changed = true;
    }
  }
  for (const request of db.shareRequests) {
    if (['pending', 'accepted'].includes(request.status) && request.expiresAt && new Date(request.expiresAt) <= now) {
      request.status = 'expired';
      const app = request.applicationId ? db.applications.find((a) => a.id === request.applicationId) : null;
      if (app && app.cvAccess?.requestId === request.id && ['requested', 'accepted'].includes(app.cvAccess.status)) {
        app.cvAccess.status = 'expired';
      }
      changed = true;
    }
  }
  for (const app of db.applications) {
    if (app.cvAccess && app.cvAccess.status === 'accepted' && app.cvAccess.expiresAt && new Date(app.cvAccess.expiresAt) <= now) {
      app.cvAccess.status = 'expired';
      for (const env of db.envelopes.filter((e) => e.shareId === app.cvAccess.shareId && e.status === 'active')) {
        const relatedRequest = db.shareRequests.find((r) => r.id === env.requestId && r.applicationId === app.id);
        if (relatedRequest) { env.status = 'expired'; env.ciphertext = ''; env.iv = ''; }
      }
      changed = true;
    }
  }
  db.sessions = db.sessions.filter((s) => new Date(s.expiresAt) > now);
  if (changed) saveState();
}

setInterval(purgeExpired, 60_000).unref();

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function serveStatic(req, res, url) {
  let pathname = decodeURIComponent(url.pathname);
  if (pathname === '/') pathname = '/index.html';
  const safePath = path.normalize(path.join(PUBLIC_DIR, pathname));
  if (!safePath.startsWith(PUBLIC_DIR)) return notFound(res);

  fs.stat(safePath, (err, stat) => {
    if (!err && stat.isFile()) {
      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=300'
      });
      fs.createReadStream(safePath).pipe(res);
      return;
    }
    const fallback = path.join(PUBLIC_DIR, 'index.html');
    fs.readFile(fallback, (fallbackErr, data) => {
      if (fallbackErr) return notFound(res);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(data);
    });
  });
}

async function handleApi(req, res, url) {
  purgeExpired();
  const user = currentUser(req);
  const method = req.method;
  const pathName = url.pathname;

  try {
    if (method === 'GET' && pathName === '/api/health') {
      return json(res, 200, { ok: true, product: 'Cerrojo Trust Vault', version: 7, ...vaultProof() });
    }

    // Vista previa pública de la plataforma real (beta), sin exigir cuenta.
    // Los 3 procesos de muestra son ilustrativos (no ofertas reales de
    // empresas, que siguen privadas hasta iniciar sesión); los contadores sí
    // vienen de datos reales, pero solo como actividad agregada, sin contenido.
    if (method === 'GET' && pathName === '/api/demo/preview') {
      const activeJobs = db.jobs.filter((j) => j.status === 'active' && new Date(j.expiresAt) > new Date());
      const verifiedCompanies = db.companies.filter((c) => normalizeVerification(c.verification).status === 'verified');
      return json(res, 200, {
        note: 'Vista previa de la plataforma real Cerrojo Trust Vault (beta). Los procesos, empresas y candidatos reales solo se ven dentro del workspace autenticado.',
        stats: {
          activeProcesses: activeJobs.length,
          verifiedCompanies: verifiedCompanies.length,
          capsuleTtlMinutes: 60
        },
        jobs: [
          { id: 'demo-1', title: 'Oficial de cumplimiento AML', area: 'Banca', department: 'San Salvador', modality: 'Híbrido', seniority: 'Senior', privacyLevel: 'Crítica', teaser: 'Proceso privado para banca regulada. Requiere manejo de KYC/AML y evidencia auditable de cada etapa.' },
          { id: 'demo-2', title: 'Analista de riesgo crediticio', area: 'Finanzas', department: 'La Libertad', modality: 'Presencial', seniority: 'Semi-senior', privacyLevel: 'Alta', teaser: 'Evaluación de carteras y modelos de score. El CV se revisa solo tras autorización explícita del candidato.' },
          { id: 'demo-3', title: 'Médico ocupacional', area: 'Salud', department: 'San Salvador', modality: 'Remoto', seniority: 'Senior', privacyLevel: 'Alta', teaser: 'Consulta y certificaciones para personal corporativo. Historial clínico nunca sale del dispositivo del candidato.' }
        ]
      });
    }

    if (method === 'GET' && pathName === '/api/me') {
      return json(res, 200, { user: publicUser(user) });
    }

    if (method === 'POST' && pathName === '/api/auth/register') {
      const body = await readBody(req);
      const role = String(body.role || '').trim();
      if (!['candidate', 'company'].includes(role)) return fail(res, 400, 'El registro público solo acepta candidato o empresa');
      const email = normalizeEmail(body.email);
      const password = String(body.password || '');
      const name = String(body.name || '').trim();
      if (!email || !email.includes('@')) return fail(res, 400, 'Correo inválido');
      if (password.length < 8) return fail(res, 400, 'La contraseña debe tener al menos 8 caracteres');
      if (db.users.some((u) => u.email === email)) return fail(res, 409, 'Ya existe una cuenta con ese correo');
      const newUser = { id: uid('user'), role, email, name: name || email, passwordHash: hashPassword(password), status: 'active', createdAt: iso() };
      db.users.push(newUser);
      if (role === 'candidate') {
        const candidate = {
          id: uid('cand'),
          userId: newUser.id,
          firstName: String(body.firstName || name || '').trim(),
          lastName: String(body.lastName || '').trim(),
          headline: String(body.headline || '').trim(),
          phone: String(body.phone || '').trim(),
          department: String(body.department || '').trim(),
          municipality: String(body.municipality || '').trim(),
          salaryExpectation: Number(body.salaryExpectation || 0),
          availability: String(body.availability || '').trim(),
          summary: '',
          skills: [],
          education: [],
          experience: [],
          createdAt: iso()
        };
        db.candidates.push(candidate);
      } else {
        const company = {
          id: uid('co'),
          ownerUserId: newUser.id,
          commercialName: String(body.commercialName || name || '').trim() || 'Empresa',
          legalName: String(body.legalName || '').trim(),
          sector: String(body.sector || '').trim(),
          size: String(body.size || '').trim(),
          department: String(body.department || '').trim(),
          municipality: String(body.municipality || '').trim(),
          description: String(body.description || '').trim(),
          contactName: String(body.contactName || '').trim(),
          contactRole: String(body.contactRole || '').trim(),
          phone: String(body.phone || '').trim(),
          website: String(body.website || '').trim(),
          riskProfile: 'Pendiente de clasificación',
          status: 'active',
          verification: { status: 'pending', notes: '', verifiedAt: null, verifiedBy: null },
          createdAt: iso()
        };
        db.companies.push(company);
      }
      const session = createSession(newUser, req);
      setSessionCookie(res, session.id);
      audit(newUser.id, 'account_registered', role, newUser.id, { role });
      saveState();
      return json(res, 201, { user: publicUser(newUser) });
    }

    if (method === 'POST' && pathName === '/api/auth/login') {
      const body = await readBody(req);
      const section = String(body.section || '').trim();
      if (!['candidate', 'company'].includes(section)) return fail(res, 400, 'Sección inválida');
      const email = normalizeEmail(body.email);
      const found = db.users.find((u) => u.email === email && u.role === section);
      if (!found || !verifyPassword(body.password || '', found.passwordHash)) {
        return fail(res, 401, 'Credenciales inválidas para esta sección');
      }
      if ((found.status || 'active') === 'suspended') {
        return fail(res, 401, 'Esta cuenta fue suspendida por el administrador. Contacta soporte.');
      }
      const session = createSession(found, req);
      setSessionCookie(res, session.id);
      audit(found.id, 'session_started', 'user', found.id, { section });
      saveState();
      return json(res, 200, { user: publicUser(found) });
    }

    if (method === 'POST' && pathName === '/api/auth/operator-login') {
      const body = await readBody(req);
      const email = normalizeEmail(body.email);
      const found = db.users.find((u) => u.email === email && u.role === 'operator');
      if (!found || !verifyPassword(body.password || '', found.passwordHash)) return fail(res, 401, 'Credenciales técnicas inválidas');
      const session = createSession(found, req);
      setSessionCookie(res, session.id);
      audit(found.id, 'operator_session_started', 'user', found.id, {});
      saveState();
      return json(res, 200, { user: publicUser(found) });
    }

    if (method === 'POST' && pathName === '/api/auth/logout') {
      const token = getCookie(req, SESSION_COOKIE);
      if (token) db.sessions = db.sessions.filter((s) => s.id !== token);
      clearSessionCookie(res);
      if (user) audit(user.id, 'session_closed', 'user', user.id, {});
      saveState();
      return json(res, 200, { ok: true });
    }

    if (method === 'GET' && pathName === '/api/catalog') {
      const areas = [...new Set(db.jobs.map((j) => j.area).filter(Boolean))].sort();
      const departments = [...new Set(db.jobs.map((j) => j.department).filter(Boolean))].sort();
      const modalities = [...new Set(db.jobs.map((j) => j.modality).filter(Boolean))].sort();
      const contractTypes = [...new Set(db.jobs.map((j) => j.contractType).filter(Boolean))].sort();
      const seniorities = [...new Set(db.jobs.map((j) => j.seniority).filter(Boolean))].sort();
      const privacyLevels = [...new Set(db.jobs.map((j) => j.privacyLevel).filter(Boolean))].sort();
      return json(res, 200, { areas, departments, modalities, contractTypes, seniorities, privacyLevels });
    }

    if (method === 'GET' && pathName === '/api/jobs') {
      const meForJobs = requireUser(req, res, ['candidate', 'company']);
      if (!meForJobs) return;
      const q = String(url.searchParams.get('q') || '').trim().toLowerCase();
      const area = String(url.searchParams.get('area') || '').trim();
      const department = String(url.searchParams.get('department') || '').trim();
      const modality = String(url.searchParams.get('modality') || '').trim();
      const contractType = String(url.searchParams.get('contractType') || '').trim();
      const seniority = String(url.searchParams.get('seniority') || '').trim();
      const privacyLevel = String(url.searchParams.get('privacyLevel') || '').trim();
      const salaryMin = Number(url.searchParams.get('salaryMin') || 0);
      const sort = String(url.searchParams.get('sort') || 'recent');
      let jobs = db.jobs.filter((j) => {
        if (j.status !== 'active') return false;
        if (new Date(j.expiresAt) <= new Date()) return false;
        const jobCompany = db.companies.find((c) => c.id === j.companyId);
        return companyIsOperable(jobCompany);
      });
      if (q) {
        jobs = jobs.filter((j) => {
          const company = db.companies.find((c) => c.id === j.companyId);
          return [j.title, j.area, j.department, j.description, j.seniority, j.schedule, j.contractType, j.routeHint, ...(j.requirements || []), ...(j.tags || []), ...(j.benefits || []), company?.commercialName].some((x) => String(x || '').toLowerCase().includes(q));
        });
      }
      if (area) jobs = jobs.filter((j) => j.area === area);
      if (department) jobs = jobs.filter((j) => j.department === department);
      if (modality) jobs = jobs.filter((j) => j.modality === modality);
      if (contractType) jobs = jobs.filter((j) => j.contractType === contractType);
      if (seniority) jobs = jobs.filter((j) => j.seniority === seniority);
      if (privacyLevel) jobs = jobs.filter((j) => j.privacyLevel === privacyLevel);
      if (salaryMin) jobs = jobs.filter((j) => Number(j.salaryMax || 0) >= salaryMin);
      if (sort === 'salary') jobs.sort((a, b) => Number(b.salaryMax || 0) - Number(a.salaryMax || 0));
      else if (sort === 'expires') jobs.sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));
      else if (sort === 'match') jobs.sort((a, b) => (calculateJobMatch(b, meForJobs)?.score || 0) - (calculateJobMatch(a, meForJobs)?.score || 0));
      else jobs.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
      const activeFilters = { q, area, department, modality, contractType, seniority, privacyLevel, salaryMin };
      return json(res, 200, { jobs: jobs.map((j) => enrichJob(j, meForJobs)), total: jobs.length, activeFilters });
    }

    const jobMatch = pathName.match(/^\/api\/jobs\/([^/]+)$/);
    if (method === 'GET' && jobMatch) {
      const meForJob = requireUser(req, res, ['candidate', 'company']);
      if (!meForJob) return;
      const job = db.jobs.find((j) => j.id === jobMatch[1] && j.status === 'active');
      if (!job || !companyIsOperable(db.companies.find((c) => c.id === job.companyId))) return notFound(res);
      return json(res, 200, { job: enrichJob(job, meForJob) });
    }

    if (method === 'GET' && pathName === '/api/profile') {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      if (me.role === 'candidate') return json(res, 200, { candidate: candidateSummary(candidateForUser(me)) });
      if (me.role === 'company') return json(res, 200, { company: companySummary(companyForUser(me)) });
      return json(res, 200, { operator: publicUser(me) });
    }

    if (method === 'PATCH' && pathName === '/api/profile/candidate') {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const body = await readBody(req);
      const c = candidateForUser(me);
      if (!c) return fail(res, 404, 'Perfil no encontrado');
      const allowed = ['firstName', 'lastName', 'headline', 'phone', 'department', 'municipality', 'availability', 'summary'];
      for (const key of allowed) if (key in body) c[key] = String(body[key] || '').trim();
      if ('salaryExpectation' in body) c.salaryExpectation = Number(body.salaryExpectation || 0);
      if (Array.isArray(body.skills)) c.skills = body.skills.map(String).map((x) => x.trim()).filter(Boolean).slice(0, 30);
      audit(me.id, 'candidate_profile_updated', 'candidate', c.id, {});
      saveState();
      return json(res, 200, { candidate: candidateSummary(c) });
    }

    if (method === 'PATCH' && pathName === '/api/profile/company') {
      const me = requireUser(req, res, ['company']);
      if (!me) return;
      const body = await readBody(req);
      const c = companyForUser(me);
      if (!c) return fail(res, 404, 'Empresa no encontrada');
      const allowed = ['commercialName', 'legalName', 'sector', 'size', 'department', 'municipality', 'description', 'contactName', 'contactRole', 'phone', 'website', 'riskProfile'];
      for (const key of allowed) if (key in body) c[key] = String(body[key] || '').trim();
      audit(me.id, 'company_profile_updated', 'company', c.id, {});
      saveState();
      return json(res, 200, { company: companySummary(c) });
    }

    if (method === 'PATCH' && pathName === '/api/profile/public-key') {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      const body = await readBody(req);
      const jwk = body.publicKeyJwk;
      if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) return fail(res, 400, 'Llave pública inválida (se espera JWK EC P-256)');
      const user = db.users.find((u) => u.id === me.id);
      user.publicKey = { kty: jwk.kty, crv: jwk.crv, x: String(jwk.x).slice(0, 200), y: String(jwk.y).slice(0, 200) };
      audit(me.id, 'public_key_registered', 'user', me.id, {});
      saveState();
      return json(res, 200, { publicKey: user.publicKey });
    }

    if (method === 'GET' && pathName === '/api/company/jobs') {
      const me = requireUser(req, res, ['company']);
      if (!me) return;
      const company = companyForUser(me);
      const jobs = db.jobs.filter((j) => j.companyId === company?.id).map(enrichJob);
      return json(res, 200, { jobs });
    }

    if (method === 'POST' && pathName === '/api/company/jobs') {
      const me = requireUser(req, res, ['company']);
      if (!me) return;
      const company = companyForUser(me);
      if (!company) return fail(res, 404, 'Empresa no encontrada');
      if (!companyIsOperable(company)) return fail(res, 403, 'La empresa está suspendida por el administrador y no puede publicar ofertas');
      const body = await readBody(req);
      const required = ['title', 'area', 'department', 'municipality', 'modality', 'description'];
      for (const key of required) if (!filled(body[key])) return fail(res, 400, `Campo requerido: ${key}`);
      const newJob = {
        id: uid('job'),
        companyId: company.id,
        title: String(body.title).trim().slice(0, 140),
        area: String(body.area).trim().slice(0, 100),
        department: String(body.department).trim().slice(0, 80),
        municipality: String(body.municipality).trim().slice(0, 80),
        modality: String(body.modality).trim().slice(0, 60),
        salaryMin: Number(body.salaryMin || 0),
        salaryMax: Number(body.salaryMax || 0),
        contractType: String(body.contractType || 'Tiempo completo').trim().slice(0, 80),
        description: String(body.description).trim().slice(0, 4000),
        requirements: String(body.requirements || '').split(/\n+/).map((x) => x.trim()).filter(Boolean).slice(0, 20),
        seniority: String(body.seniority || 'Junior').trim().slice(0, 80),
        schedule: String(body.schedule || 'Lunes a viernes').trim().slice(0, 120),
        privacyLevel: String(body.privacyLevel || 'Alta').trim().slice(0, 60),
        vacancies: Number(body.vacancies || 1),
        routeHint: String(body.routeHint || '').trim().slice(0, 180),
        benefits: String(body.benefits || '').split(/\n+|,/).map((x) => x.trim()).filter(Boolean).slice(0, 16),
        tags: String(body.tags || '').split(/\n+|,/).map((x) => x.trim()).filter(Boolean).slice(0, 12),
        education: String(body.education || '').trim().slice(0, 180),
        languages: String(body.languages || '').split(/\n+|,/).map((x) => x.trim()).filter(Boolean).slice(0, 8),
        hiringProcess: [...HIRING_PROCESS],
        status: 'active',
        expiresAt: addDays(Math.min(Number(body.expiresDays || 30), 90)),
        createdAt: iso()
      };
      db.jobs.push(newJob);
      audit(me.id, 'job_published_by_company', 'job', newJob.id, { companyId: company.id });
      saveState();
      return json(res, 201, { job: enrichJob(newJob) });
    }

    if (method === 'POST' && pathName === '/api/applications') {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const body = await readBody(req);
      const candidate = candidateForUser(me);
      const job = db.jobs.find((j) => j.id === body.jobId && j.status === 'active');
      if (!job) return fail(res, 404, 'Oferta no disponible');
      const company = db.companies.find((c) => c.id === job.companyId);
      if (!companyIsOperable(company)) return fail(res, 403, 'La empresa está suspendida por el administrador; no se aceptan nuevas aplicaciones');
      const existing = db.applications.find((a) => a.jobId === job.id && a.candidateId === candidate.id);
      if (existing) return json(res, 200, { application: enrichApplication(existing), alreadyExisted: true });
      const app = {
        id: uid('app'),
        jobId: job.id,
        candidateId: candidate.id,
        companyId: company.id,
        status: 'applied',
        note: String(body.note || '').trim(),
        shareId: body.shareId || null,
        createdAt: iso(),
        updatedAt: iso(),
        completedAt: null,
        statusHistory: [{ status: 'applied', at: iso() }],
        roomId: null,
        cvAccess: emptyCvAccess()
      };
      db.applications.push(app);
      audit(me.id, 'application_created', 'application', app.id, { jobId: job.id, roomId: null, hasShare: Boolean(app.shareId), status: app.status });
      saveState();
      return json(res, 201, { application: enrichApplication(app), room: null });
    }

    if (method === 'GET' && pathName === '/api/applications') {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      let apps = [];
      if (me.role === 'candidate') {
        const candidate = candidateForUser(me);
        apps = db.applications.filter((a) => a.candidateId === candidate?.id);
      } else {
        const company = companyForUser(me);
        apps = db.applications.filter((a) => a.companyId === company?.id);
      }
      return json(res, 200, { applications: apps.map(enrichApplication) });
    }

    const statusMatch = pathName.match(/^\/api\/applications\/([^/]+)\/status$/);
    if (method === 'PATCH' && statusMatch) {
      const me = requireUser(req, res, ['company']);
      if (!me) return;
      const company = companyForUser(me);
      const app = db.applications.find((a) => a.id === statusMatch[1] && a.companyId === company?.id);
      if (!app) return fail(res, 404, 'Aplicación no encontrada');
      const body = await readBody(req);
      const nextStatus = String(body.status || '').trim();
      const allowed = allowedApplicationTransitions(app.status);
      if (!allowed.includes(nextStatus)) {
        return fail(res, 409, `Cambio de estado inválido: ${app.status} -> ${nextStatus}`, { allowed });
      }
      if (nextStatus === 'hired') {
        const cv = app.cvAccess || emptyCvAccess();
        const accessIsCurrent = cv.status === 'accepted' && cv.expiresAt && new Date(cv.expiresAt) > new Date();
        if (!accessIsCurrent) return fail(res, 409, 'No puedes contratar hasta que el candidato autorice el CV por 3 días');
        if (!cv.viewedAt) return fail(res, 409, 'Abre el CV autorizado antes de finalizar la contratación');
      }
      const previousStatus = app.status;
      app.status = nextStatus;
      app.updatedAt = iso();
      app.statusHistory = Array.isArray(app.statusHistory) ? app.statusHistory : [];
      app.statusHistory.push({ status: nextStatus, at: app.updatedAt, actorRole: 'company' });
      if (nextStatus === 'interview' && previousStatus !== 'interview') {
        const room = createInterviewRoom(app, company, me, body);
        app.roomId = room.id;
        triggerCvAccessRequest(app, company);
        broadcastRoom(room.id, 'room_updated', { room: publicRoom(room) });
      }
      if (['hired', 'rejected'].includes(nextStatus)) {
        app.completedAt = app.updatedAt;
        revokeCvAccess(app);
        closeApplicationRoom(app);
      }
      audit(me.id, 'application_status_changed', 'application', app.id, { previousStatus, status: nextStatus, roomId: app.roomId, cvAccess: app.cvAccess.status });
      saveState();
      return json(res, 200, { application: enrichApplication(app), allowedNext: allowedApplicationTransitions(app.status) });
    }

    if (method === 'PATCH' && pathName.match(/^\/api\/applications\/([^/]+)\/cv-access$/)) {
      const cvMatch = pathName.match(/^\/api\/applications\/([^/]+)\/cv-access$/);
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const candidate = candidateForUser(me);
      const app = db.applications.find((a) => a.id === cvMatch[1] && a.candidateId === candidate?.id);
      if (!app) return fail(res, 404, 'Aplicación no encontrada');
      if (app.status !== 'interview') return fail(res, 409, 'La solicitud de CV solo puede responderse durante la entrevista');
      if (app.cvAccess.status !== 'requested') return fail(res, 409, 'No hay una solicitud de CV pendiente para esta aplicación');
      const body = await readBody(req);
      const decision = String(body.decision || '').trim();
      if (!['accept', 'decline'].includes(decision)) return fail(res, 400, 'decision debe ser accept o decline');
      const request = db.shareRequests.find((r) => r.id === app.cvAccess.requestId);
      if (decision === 'accept') {
        if (!request || (request.expiresAt && new Date(request.expiresAt) <= new Date())) return fail(res, 409, 'La solicitud de CV ya venció; la empresa debe solicitarla de nuevo');
        const share = db.shares.find((s) => s.id === app.cvAccess.shareId && s.ownerUserId === me.id);
        if (!share || share.status === 'revoked') return fail(res, 409, 'El CV ya no está disponible en tu bóveda');
        const wrapped = normalizeWrappedKey(body.wrappedCvKey);
        if (!wrapped) return fail(res, 409, 'No se pudo preparar la llave cifrada del CV para esta empresa; vuelve a intentarlo desde el navegador que guarda tu CV');
        const requestingCompany = db.companies.find((c) => c.id === app.companyId);
        const companyOwnerKeyAtAccept = requestingCompany ? userPublicKeyFor(requestingCompany.ownerUserId) : null;
        app.cvAccess.status = 'accepted';
        app.cvAccess.respondedAt = iso();
        app.cvAccess.expiresAt = addMinutes(CV_ACCESS_TTL_MINUTES);
        app.cvAccess.wrappedCvKey = wrapped;
        app.cvAccess.wrappedCvKeyAlg = 'ECDH-P256+AES-GCM-256';
        app.cvAccess.wrappedForCompanyKeyFingerprint = publicKeyFingerprint(companyOwnerKeyAtAccept);
        app.cvAccess.wrappedForCandidateKeyFingerprint = publicKeyFingerprint(userPublicKeyFor(me.id));
        app.cvAccess.viewedAt = null;
        request.status = 'accepted';
        request.respondedAt = app.cvAccess.respondedAt;
        request.expiresAt = app.cvAccess.expiresAt;
        share.status = 'active';
        if (!share.expiresAt || new Date(share.expiresAt) < new Date(app.cvAccess.expiresAt)) share.expiresAt = app.cvAccess.expiresAt;
        const short = db.shortLinks.find((l) => l.targetType === 'share' && l.targetId === share.id);
        if (short && new Date(short.expiresAt) < new Date(app.cvAccess.expiresAt)) short.expiresAt = app.cvAccess.expiresAt;
        audit(me.id, 'cv_access_accepted', 'application', app.id, { shareId: app.cvAccess.shareId, expiresAt: app.cvAccess.expiresAt, keyDelivered: Boolean(wrapped) });
      } else {
        app.cvAccess.status = 'declined';
        app.cvAccess.respondedAt = iso();
        if (request) request.status = 'declined';
        audit(me.id, 'cv_access_declined', 'application', app.id, {});
      }
      saveState();
      return json(res, 200, { application: enrichApplication(app) });
    }

    if (method === 'PATCH' && pathName.match(/^\/api\/applications\/([^/]+)\/cv-key-wrap$/)) {
      const wrapMatch = pathName.match(/^\/api\/applications\/([^/]+)\/cv-key-wrap$/);
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const candidate = candidateForUser(me);
      const app = db.applications.find((a) => a.id === wrapMatch[1] && a.candidateId === candidate?.id);
      if (!app) return fail(res, 404, 'Aplicación no encontrada');
      if (app.status !== 'interview') return fail(res, 409, 'El CV solo puede compartirse durante la entrevista');
      if (app.cvAccess.status !== 'accepted') return fail(res, 409, 'No hay un acceso a CV aceptado para esta aplicación');
      if (!app.cvAccess.expiresAt || new Date(app.cvAccess.expiresAt) <= new Date()) return fail(res, 409, 'La autorización de 3 días ya venció');
      const body = await readBody(req);
      const wrapped = normalizeWrappedKey(body.wrappedCvKey);
      if (!wrapped) return fail(res, 400, 'wrappedCvKey inválido');
      const requestingCompany = db.companies.find((c) => c.id === app.companyId);
      const companyOwnerKeyAtRewrap = requestingCompany ? userPublicKeyFor(requestingCompany.ownerUserId) : null;
      app.cvAccess.wrappedCvKey = wrapped;
      app.cvAccess.wrappedCvKeyAlg = 'ECDH-P256+AES-GCM-256';
      app.cvAccess.wrappedForCompanyKeyFingerprint = publicKeyFingerprint(companyOwnerKeyAtRewrap);
      app.cvAccess.wrappedForCandidateKeyFingerprint = publicKeyFingerprint(userPublicKeyFor(me.id));
      saveState();
      return json(res, 200, { application: enrichApplication(app) });
    }

    if (method === 'POST' && pathName.match(/^\/api\/applications\/([^/]+)\/cv-view$/)) {
      const cvViewMatch = pathName.match(/^\/api\/applications\/([^/]+)\/cv-view$/);
      const me = requireUser(req, res, ['company']);
      if (!me) return;
      const company = companyForUser(me);
      const app = db.applications.find((a) => a.id === cvViewMatch[1] && a.companyId === company?.id);
      if (!app) return fail(res, 404, 'Aplicación no encontrada');
      if (app.status !== 'interview') return fail(res, 409, 'El CV solo puede verse durante la entrevista');
      if (app.cvAccess.status !== 'accepted') return fail(res, 409, 'El candidato no ha autorizado el acceso al CV para esta aplicación');
      if (!app.cvAccess.expiresAt || new Date(app.cvAccess.expiresAt) <= new Date()) return fail(res, 409, 'La vigencia de acceso al CV venció (3 días); solicita una nueva entrevista para reactivar');
      if (!app.cvAccess.wrappedCvKey) return fail(res, 409, 'El candidato aceptó, pero su navegador todavía no entregó la llave cifrada; pídele que vuelva a abrir su panel un momento');
      const candidate = db.candidates.find((c) => c.id === app.candidateId);
      const currentCompanyKeyFp = publicKeyFingerprint(userPublicKeyFor(company.ownerUserId));
      const currentCandidateKeyFp = publicKeyFingerprint(candidate ? userPublicKeyFor(candidate.userId) : null);
      const companyKeyChanged = app.cvAccess.wrappedForCompanyKeyFingerprint && currentCompanyKeyFp && currentCompanyKeyFp !== app.cvAccess.wrappedForCompanyKeyFingerprint;
      const candidateKeyChanged = app.cvAccess.wrappedForCandidateKeyFingerprint && currentCandidateKeyFp && currentCandidateKeyFp !== app.cvAccess.wrappedForCandidateKeyFingerprint;
      if (companyKeyChanged) {
        return fail(res, 409, 'La llave de cifrado de este navegador cambió desde que se autorizó el CV (por ejemplo, si entraste desde otro navegador o dispositivo, o se borraron los datos del sitio). Pedile al candidato que toque "Reenviar CV" para renovar la cápsula con tu llave actual.');
      }
      if (candidateKeyChanged) {
        return fail(res, 409, 'La llave del candidato cambió desde que autorizó el CV (por ejemplo, si entró desde otro navegador o dispositivo distinto al que usó para aceptar). Pedile que vuelva a abrir su panel y toque "Reenviar CV" para renovar la cápsula con su llave actual.');
      }
      const share = db.shares.find((s) => s.id === app.cvAccess.shareId && s.status === 'active');
      if (!share) return fail(res, 404, 'El candidato ya no tiene este documento disponible');
      // Reutilizamos la MISMA solicitud creada automáticamente al pasar a
      // "entrevista" (app.cvAccess.requestId). Antes acá se creaba una
      // solicitud nueva cada vez que la empresa pedía ver el CV, pero esa
      // solicitud nueva nunca llegaba a ojos del candidato para que la
      // sirviera — quedaba huérfana y la vista se congelaba esperando para
      // siempre. Con la solicitud original, el candidato ya sabe que existe
      // (la vio al aceptar) y puede reenviar la cápsula con un solo botón.
      const reqRecord = db.shareRequests.find((r) => r.id === app.cvAccess.requestId);
      if (!reqRecord) return fail(res, 404, 'La solicitud original de esta entrevista ya no existe');
      app.cvAccess.viewedAt = iso();
      audit(me.id, 'cv_view_requested', 'application', app.id, { requestId: reqRecord.id, shareId: share.id });
      saveState();
      return json(res, 200, { request: publicShareRequest(reqRecord), shareId: share.id, wrappedCvKey: app.cvAccess.wrappedCvKey, wrappedCvKeyAlg: app.cvAccess.wrappedCvKeyAlg, candidatePublicKey: candidate ? userPublicKeyFor(candidate.userId) : null });
    }

    if (method === 'POST' && pathName === '/api/rooms') {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      const body = await readBody(req);
      let candidateId = null;
      let companyId = null;
      let applicationId = body.applicationId || null;
      if (applicationId) {
        const app = db.applications.find((a) => a.id === applicationId);
        if (!app) return fail(res, 404, 'Aplicación no encontrada');
        if (me.role === 'candidate' && app.candidateId !== candidateForUser(me)?.id) return fail(res, 403, 'No puedes abrir esta aplicación');
        if (me.role === 'company' && app.companyId !== companyForUser(me)?.id) return fail(res, 403, 'No puedes abrir esta aplicación');
        candidateId = app.candidateId;
        companyId = app.companyId;
      } else if (me.role === 'candidate') {
        candidateId = candidateForUser(me)?.id;
        companyId = body.companyId || null;
      } else {
        companyId = companyForUser(me)?.id;
        candidateId = body.candidateId || null;
      }
      const room = createRoom({
        title: String(body.title || 'Sala privada temporal').trim(),
        kind: String(body.kind || 'manual').trim(),
        candidateId,
        companyId,
        applicationId,
        createdBy: me.id,
        keyFingerprint: String(body.keyFingerprint || 'local-key').trim(),
        wrappedSessionKey: body.wrappedSessionKey,
        expiresMinutes: Math.min(Number(body.expiresMinutes || 60 * 24 * 7), 60 * 24 * 30)
      });
      audit(me.id, 'room_created', 'room', room.id, { keyFingerprint: room.keyFingerprint, expiresAt: room.expiresAt });
      saveState();
      return json(res, 201, { room: publicRoom(room) });
    }

    if (method === 'GET' && pathName === '/api/rooms') {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      let rooms = [];
      if (me.role === 'candidate') rooms = db.rooms.filter((r) => r.candidateId === candidateForUser(me)?.id);
      else if (me.role === 'company') rooms = db.rooms.filter((r) => r.companyId === companyForUser(me)?.id);
      else rooms = db.rooms;
      return json(res, 200, { rooms: rooms.map(publicRoom) });
    }

    const rotateMatch = pathName.match(/^\/api\/rooms\/([^/]+)\/rotate-key$/);
    if (method === 'POST' && rotateMatch) {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === rotateMatch[1] && r.status === 'active');
      if (!room) return fail(res, 404, 'Sala no disponible');
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      const epoch = currentRoomEpoch(room);
      const body = await readBody(req);
      const force = body.force === true;
      if (!force && new Date(epoch.expiresAt) > new Date()) {
        return json(res, 200, { room: publicRoom(room), rotated: false, reason: 'la llave actual todavía es válida' });
      }
      if (!body.keyFingerprint) return fail(res, 400, 'Falta keyFingerprint de la nueva llave');
      room.currentEpoch += 1;
      room.epochs.push({
        epoch: room.currentEpoch,
        keyFingerprint: String(body.keyFingerprint).slice(0, 96),
        wrappedKey: normalizeWrappedKey(body.wrappedSessionKey),
        wrappedKeyAlg: body.wrappedSessionKey ? 'ECDH-P256+AES-GCM-256' : null,
        wrappedBy: me.id,
        createdAt: iso(),
        expiresAt: addMinutes(SESSION_KEY_TTL_MINUTES)
      });
      audit(me.id, 'room_key_rotated', 'room', room.id, { epoch: room.currentEpoch });
      saveState();
      broadcastRoom(room.id, 'room_updated', { room: publicRoom(room) });
      return json(res, 201, { room: publicRoom(room), rotated: true });
    }

    const epochWrapMatch = pathName.match(/^\/api\/rooms\/([^/]+)\/epoch-wrap$/);
    if (method === 'PATCH' && epochWrapMatch) {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === epochWrapMatch[1] && r.status === 'active');
      if (!room) return fail(res, 404, 'Sala no disponible');
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      const body = await readBody(req);
      const epoch = room.epochs.find((e) => e.epoch === Number(body.epoch));
      if (!epoch) return fail(res, 404, 'Epoch no encontrado');
      const wrapped = normalizeWrappedKey(body.wrappedSessionKey);
      if (!wrapped) return fail(res, 400, 'wrappedSessionKey inválido');
      epoch.wrappedKey = wrapped;
      epoch.wrappedKeyAlg = 'ECDH-P256+AES-GCM-256';
      epoch.wrappedBy = me.id;
      saveState();
      broadcastRoom(room.id, 'room_updated', { room: publicRoom(room) });
      return json(res, 200, { room: publicRoom(room) });
    }

    const roomMatch = pathName.match(/^\/api\/rooms\/([^/]+)$/);
    if (method === 'GET' && roomMatch) {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === roomMatch[1]);
      if (!room) return notFound(res);
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      return json(res, 200, { room: publicRoom(room), messages: messagesForRoom(room.id) });
    }

    const messageMatch = pathName.match(/^\/api\/rooms\/([^/]+)\/messages$/);
    if (method === 'GET' && messageMatch) {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === messageMatch[1]);
      if (!room) return notFound(res);
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      return json(res, 200, { messages: messagesForRoom(room.id) });
    }

    if (method === 'POST' && messageMatch) {
      const me = requireUser(req, res, ['candidate', 'company']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === messageMatch[1] && r.status === 'active');
      if (!room) return fail(res, 404, 'Sala no disponible');
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      const body = await readBody(req);
      if (!assertNoPlaintextMessage(body)) return fail(res, 400, 'El servidor solo acepta mensajes cifrados: iv + ciphertext + alg');
      if (String(body.ciphertext).length > 120_000) return fail(res, 413, 'Mensaje cifrado demasiado grande');
      const msg = {
        id: uid('msg'),
        roomId: room.id,
        senderUserId: me.id,
        senderRole: me.role,
        alg: String(body.alg || 'AES-GCM-256'),
        iv: String(body.iv),
        ciphertext: String(body.ciphertext),
        keyFingerprint: String(body.keyFingerprint || room.keyFingerprint || 'local'),
        kind: body.kind === 'cv-key-delivery' ? 'cv-key-delivery' : 'text',
        shareId: body.kind === 'cv-key-delivery' ? String(body.shareId || '').slice(0, 64) : null,
        proof: String(body.proof || '').slice(0, 180),
        createdAt: iso(),
        expiresAt: addMinutes(Number(body.ttlMinutes || 60 * 24 * 7))
      };
      db.messages.push(msg);
      audit(me.id, 'encrypted_message_relayed', 'room', room.id, { messageId: msg.id, alg: msg.alg, cipherChars: msg.ciphertext.length });
      saveState();
      const payload = publicMessage(msg);
      broadcastRoom(room.id, 'message', { message: payload });
      return json(res, 201, { message: payload });
    }

    const streamMatch = pathName.match(/^\/api\/rooms\/([^/]+)\/events$/);
    if (method === 'GET' && streamMatch) {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      const room = db.rooms.find((r) => r.id === streamMatch[1]);
      if (!room) return notFound(res);
      if (!canAccessRoom(me, room)) return fail(res, 403, 'No tienes acceso a esta sala');
      return openRoomStream(req, res, room.id);
    }

    if (method === 'POST' && pathName === '/api/shares') {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const body = await readBody(req);
      const forbidden = rejectRawUploadPayload(body);
      if (forbidden) return fail(res, 400, `No subas binario fuente al servidor. Campo rechazado: ${forbidden}`);
      const candidate = candidateForUser(me);
      const title = String(body.title || body.fileName || 'Documento local').trim().slice(0, 120);
      const fileName = String(body.fileName || 'documento').trim().slice(0, 180);
      const fileSize = Number(body.fileSize || 0);
      if (!title || !fileName || !fileSize) return fail(res, 400, 'Falta metadata local del documento');
      if (!body.sha256 || !body.keyFingerprint) return fail(res, 400, 'Falta huella SHA-256 o huella de llave local');
      if (fileSize > 50 * 1024 * 1024) return fail(res, 413, 'El archivo local excede el tamaño permitido para cápsulas temporales');
      const share = {
        id: uid('share'),
        ownerUserId: me.id,
        candidateId: candidate.id,
        title,
        fileName,
        mimeType: String(body.mimeType || 'application/octet-stream').slice(0, 100),
        fileSize,
        sha256: String(body.sha256).slice(0, 128),
        keyFingerprint: String(body.keyFingerprint).slice(0, 96),
        mode: 'client-local-binary',
        serverStoredSourceBytes: 0,
        status: 'active',
        policy: {
          requireOwnerOnline: body.requireOwnerOnline !== false,
          envelopeTtlMinutes: Math.min(Number(body.envelopeTtlMinutes || DEFAULT_ENVELOPE_TTL_MINUTES), 60),
          watermark: String(body.watermark || '').trim().slice(0, 120),
          allowDownload: Boolean(body.allowDownload)
        },
        createdAt: iso(),
        expiresAt: addMinutes(Math.min(Number(body.expiresMinutes || DEFAULT_SHARE_TTL_MINUTES), 60 * 24 * 14))
      };
      const code = shortCode();
      db.shares.push(share);
      db.shortLinks.push({ id: uid('short'), code, targetType: 'share', targetId: share.id, createdBy: me.id, createdAt: iso(), expiresAt: share.expiresAt });
      const waitingInterviews = db.applications.filter((a) => a.candidateId === candidate.id && a.status === 'interview' && a.cvAccess?.status === 'no_share');
      for (const waitingApp of waitingInterviews) {
        const waitingCompany = db.companies.find((c) => c.id === waitingApp.companyId);
        if (waitingCompany) triggerCvAccessRequest(waitingApp, waitingCompany);
      }
      audit(me.id, 'local_share_registered', 'share', share.id, { fileName: share.fileName, fileSize: share.fileSize, sourceBytesStored: 0, shortCode: code });
      saveState();
      return json(res, 201, { share: publicShare(share), shortCode: code, shortPath: `/s/${code}`, proof: vaultProof() });
    }

    if (method === 'GET' && pathName === '/api/shares') {
      const me = requireUser(req, res, ['candidate', 'operator']);
      if (!me) return;
      let shares = [];
      if (me.role === 'candidate') shares = db.shares.filter((s) => s.ownerUserId === me.id);
      else shares = db.shares;
      return json(res, 200, { shares: shares.map(publicShare) });
    }

    const shareMatch = pathName.match(/^\/api\/shares\/([^/]+)$/);
    if (method === 'GET' && shareMatch) {
      const share = db.shares.find((s) => s.id === shareMatch[1]);
      if (!share) return notFound(res);
      return json(res, 200, { share: publicShare(share) });
    }

    if (method === 'DELETE' && shareMatch) {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const share = db.shares.find((s) => s.id === shareMatch[1] && s.ownerUserId === me.id);
      if (!share) return notFound(res);
      share.status = 'revoked';
      share.revokedAt = iso();
      for (const env of db.envelopes.filter((e) => e.shareId === share.id)) {
        env.status = 'revoked';
        env.ciphertext = '';
        env.iv = '';
      }
      audit(me.id, 'share_revoked', 'share', share.id, {});
      saveState();
      return json(res, 200, { share: publicShare(share), proof: vaultProof() });
    }

    const requestMatch = pathName.match(/^\/api\/shares\/([^/]+)\/requests$/);
    if (method === 'POST' && requestMatch) {
      const body = await readBody(req);
      const share = db.shares.find((s) => s.id === requestMatch[1]);
      if (!share || share.status !== 'active' || new Date(share.expiresAt) <= new Date()) return fail(res, 404, 'Link no disponible');
      // Bugfix (link paralelo): si este share ya está atado a una entrevista
      // con cvAccess activo (pendiente o autorizado), el único camino válido
      // es el flujo formal desde /panel/empresa. Cerramos la creación de
      // shareRequests públicos ad-hoc mientras dure esa ventana para que un
      // tercero (o la propia empresa) no pueda saltarse el consentimiento
      // explícito del candidato por la vía del link cifrado. Antes bastaba
      // con abrir /share/<id>#key=<key>, mandar el form mínimo y esperar a
      // que el candidato aprobara la solicitud "genérica" sin saber que ya
      // existía una entrevista con ese mismo CV.
      const lockedByApp = db.applications.some((a) => {
        if (a.cvAccess?.shareId !== share.id) return false;
        if (!['requested', 'accepted'].includes(a.cvAccess.status)) return false;
        if (a.cvAccess.status === 'accepted') {
          return a.cvAccess.expiresAt && new Date(a.cvAccess.expiresAt) > new Date();
        }
        const pending = db.shareRequests.find((r) => r.id === a.cvAccess.requestId);
        return Boolean(pending && pending.status === 'pending' && new Date(pending.expiresAt) > new Date());
      });
      if (lockedByApp) {
        audit(null, 'share_view_blocked_locked', 'share', share.id, { reason: 'application_in_progress', viewer: normalizeEmail(body.viewerEmail || '') || String(body.viewerName || '').slice(0, 100) });
        saveState();
        return fail(res, 409, 'Este CV ya está en un proceso de entrevista activo. La empresa involucrada debe pedirlo desde su panel — el link público queda bloqueado durante la ventana de autorización.');
      }
      const reqRecord = {
        id: uid('rq'),
        shareId: share.id,
        viewerName: String(body.viewerName || 'Visor invitado').trim().slice(0, 100),
        viewerEmail: normalizeEmail(body.viewerEmail || ''),
        purpose: String(body.purpose || '').trim().slice(0, 160),
        status: 'pending',
        createdAt: iso(),
        expiresAt: addMinutes(Math.min(Number(body.expiresMinutes || 60), 60 * 24))
      };
      db.shareRequests.push(reqRecord);
      audit(null, 'share_view_requested', 'share', share.id, { requestId: reqRecord.id, viewer: reqRecord.viewerEmail || reqRecord.viewerName });
      saveState();
      return json(res, 201, { request: publicShareRequest(reqRecord) });
    }

    if (method === 'GET' && requestMatch) {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const share = db.shares.find((s) => s.id === requestMatch[1] && s.ownerUserId === me.id);
      if (!share) return notFound(res);
      const requests = db.shareRequests.filter((r) => r.shareId === share.id).map(publicShareRequest);
      return json(res, 200, { requests });
    }

    const envelopePostMatch = pathName.match(/^\/api\/shares\/([^/]+)\/envelopes$/);
    if (method === 'POST' && envelopePostMatch) {
      const me = requireUser(req, res, ['candidate']);
      if (!me) return;
      const share = db.shares.find((s) => s.id === envelopePostMatch[1] && s.ownerUserId === me.id);
      if (!share || share.status !== 'active') return fail(res, 404, 'Share no disponible');
      const body = await readBody(req);
      const forbidden = rejectRawUploadPayload(body);
      if (forbidden && !['ciphertext', 'iv'].includes(forbidden)) return fail(res, 400, `El relay solo acepta cápsula cifrada. Campo rechazado: ${forbidden}`);
      if (!body.requestId || !body.iv || !body.ciphertext || !body.alg) return fail(res, 400, 'Falta cápsula cifrada: requestId + iv + ciphertext + alg');
      if (body.plaintext || body.file || body.dataUrl || body.base64 || body.content) return fail(res, 400, 'No se acepta contenido fuente ni base64 plano');
      if (isBase64Like(body.previewPlain)) return fail(res, 400, 'No se acepta preview plano');
      const requestRecord = db.shareRequests.find((r) => r.id === body.requestId && r.shareId === share.id);
      if (!requestRecord) return fail(res, 404, 'Solicitud de visor no encontrada');
      if (requestRecord.applicationId && !['accepted', 'served'].includes(requestRecord.status)) {
        return fail(res, 409, 'Primero debes aceptar la solicitud de CV desde la postulación');
      }
      const approx = Buffer.byteLength(String(body.ciphertext), 'utf8');
      if (approx > MAX_ENVELOPE_BYTES) return fail(res, 413, 'Cápsula cifrada demasiado grande para relay temporal');
      for (const old of db.envelopes.filter((e) => e.shareId === share.id && e.requestId === requestRecord.id && e.status === 'active')) {
        old.status = 'replaced';
        old.ciphertext = '';
        old.iv = '';
      }
      const application = requestRecord.applicationId ? db.applications.find((a) => a.id === requestRecord.applicationId) : null;
      const remainingCvMinutes = application?.cvAccess?.expiresAt
        ? Math.max(1, Math.ceil((new Date(application.cvAccess.expiresAt).getTime() - Date.now()) / 60000))
        : 0;
      const maxTtl = application && application.cvAccess?.status === 'accepted'
        ? Math.min(CV_ACCESS_TTL_MINUTES, remainingCvMinutes)
        : 60;
      const ttl = Math.min(Number(body.ttlMinutes || share.policy.envelopeTtlMinutes || DEFAULT_ENVELOPE_TTL_MINUTES), maxTtl);
      const envelope = {
        id: uid('env'),
        shareId: share.id,
        requestId: requestRecord.id,
        ownerUserId: me.id,
        alg: String(body.alg || 'AES-GCM-256'),
        iv: String(body.iv),
        ciphertext: String(body.ciphertext),
        keyFingerprint: String(body.keyFingerprint || share.keyFingerprint).slice(0, 96),
        contentType: String(body.contentType || share.mimeType || 'application/octet-stream').slice(0, 100),
        fileName: share.fileName,
        fileSize: share.fileSize,
        sourceFileBytesStored: 0,
        status: 'active',
        createdAt: iso(),
        expiresAt: addMinutes(ttl)
      };
      requestRecord.status = 'served';
      requestRecord.servedAt = iso();
      db.envelopes.push(envelope);
      audit(me.id, 'encrypted_capsule_relayed', 'share', share.id, { requestId: requestRecord.id, cipherChars: envelope.ciphertext.length, ttlMinutes: ttl, sourceBytesStored: 0 });
      saveState();
      return json(res, 201, { envelope: publicEnvelope(envelope), proof: vaultProof() });
    }

    const envelopeGetMatch = pathName.match(/^\/api\/shares\/([^/]+)\/envelopes\/([^/]+)$/);
    if (method === 'GET' && envelopeGetMatch) {
      const share = db.shares.find((s) => s.id === envelopeGetMatch[1]);
      if (!share || share.status !== 'active') return fail(res, 404, 'Share no disponible');
      const envelope = db.envelopes.find((e) => e.shareId === share.id && e.requestId === envelopeGetMatch[2] && e.status === 'active' && new Date(e.expiresAt) > new Date());
      if (!envelope) return json(res, 202, { pending: true, message: 'La fuente aún no autorizó la cápsula cifrada o ya expiró.' });
      // Bugfix (envelope público): cuando el envelope pertenece a una
      // solicitud formal (shareRequest con applicationId), solo el candidato
      // dueño o la empresa autorizada por él pueden descargarlo. Antes
      // cualquiera con shareId + requestId lo bajaba, así que si un tercero
      // conseguía esos dos IDs (por ejemplo, la empresa mirando su propia
      // API de aplicaciones y luego pasando el requestId a alguien más),
      // podía descifrar la cápsula. Los shareRequests públicos ad-hoc
      // (sin applicationId) siguen siendo abiertos por diseño.
      const reqRecord = db.shareRequests.find((r) => r.id === envelope.requestId);
      if (reqRecord?.applicationId) {
        const user = currentUser(req);
        const app = db.applications.find((a) => a.id === reqRecord.applicationId);
        const candidateId = user ? candidateForUser(user)?.id : null;
        const companyId = user ? companyForUser(user)?.id : null;
        const isOwner = candidateId && app && candidateId === app.candidateId;
        const isCompany = companyId && app && companyId === app.companyId;
        if (!isOwner && !isCompany) {
          audit(user?.id || null, 'encrypted_capsule_denied', 'share', share.id, { requestId: envelope.requestId, reason: user ? 'wrong_scope' : 'no_session' });
          saveState();
          return fail(res, 403, 'Solo la empresa autorizada por el candidato puede descargar esta cápsula');
        }
      }
      audit(null, 'encrypted_capsule_delivered', 'share', share.id, { requestId: envelope.requestId, envelopeId: envelope.id });
      saveState();
      return json(res, 200, { envelope });
    }

    const shortMatch = pathName.match(/^\/api\/short\/([^/]+)$/);
    if (method === 'GET' && shortMatch) {
      const link = db.shortLinks.find((l) => l.code === shortMatch[1] && new Date(l.expiresAt) > new Date());
      if (!link) return notFound(res);
      let target = '/';
      if (link.targetType === 'share') target = `/share/${link.targetId}`;
      if (link.targetType === 'room') target = `/chat/${link.targetId}`;
      return json(res, 200, { target, targetType: link.targetType, targetId: link.targetId });
    }

    if (method === 'GET' && pathName === '/api/vault/proof') {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      return json(res, 200, { proof: vaultProof() });
    }

    if (method === 'GET' && pathName === '/api/audit') {
      const me = requireUser(req, res, ['candidate', 'company', 'operator']);
      if (!me) return;
      let rows = db.audit;
      if (me.role === 'candidate') rows = rows.filter((a) => a.actorUserId === me.id || (a.entityType === 'share' && db.shares.some((s) => s.id === a.entityId && s.ownerUserId === me.id)) || (a.entityType === 'room' && db.rooms.some((r) => r.id === a.entityId && r.candidateId === candidateForUser(me)?.id)));
      if (me.role === 'company') rows = rows.filter((a) => a.actorUserId === me.id || (a.entityType === 'room' && db.rooms.some((r) => r.id === a.entityId && r.companyId === companyForUser(me)?.id)) || (a.entityType === 'application' && db.applications.some((ap) => ap.id === a.entityId && ap.companyId === companyForUser(me)?.id)));
      return json(res, 200, { audit: rows.slice(0, 120) });
    }

    if (method === 'GET' && pathName === '/api/operator/overview') {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      return json(res, 200, {
        proof: vaultProof(),
        counters: {
          users: db.users.length,
          candidates: db.candidates.length,
          companies: db.companies.length,
          jobs: db.jobs.length,
          applications: db.applications.length,
          rooms: db.rooms.length,
          shares: db.shares.length,
          activeEnvelopes: db.envelopes.filter((e) => e.status === 'active').length,
          pendingVerifications: db.companies.filter((c) => normalizeVerification(c.verification).status === 'pending').length,
          suspendedCompanies: db.companies.filter((c) => (c.status || 'active') === 'suspended').length,
          suspendedJobs: db.jobs.filter((j) => j.status === 'suspended').length
        },
        rooms: db.rooms.slice(0, 80).map(publicRoom),
        shares: db.shares.slice(0, 80).map(publicShare),
        audit: db.audit.slice(0, 160)
      });
    }

    // ------------------------------------------------------------------
    // Administración desde el panel operador: empresas (verificación y
    // suspensión) y ofertas (moderación). Todo queda auditado.
    // ------------------------------------------------------------------
    if (method === 'GET' && pathName === '/api/operator/users') {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      // Los usuarios mostrados aquí son EXACTAMENTE los registros existentes
      // en la base de datos precargada (data/db.json), sin datos inventados.
      const users = db.users.map(adminUserView);
      return json(res, 200, { users });
    }

    const opUserStatusMatch = pathName.match(/^\/api\/operator\/users\/([^/]+)\/status$/);
    if (method === 'PATCH' && opUserStatusMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const targetUser = db.users.find((u) => u.id === opUserStatusMatch[1]);
      if (!targetUser) return notFound(res);
      if (targetUser.role === 'operator') return fail(res, 400, 'No se puede suspender a otro operador desde esta consola');
      const body = await readBody(req);
      const nextStatus = String(body.status || '').trim();
      if (!['active', 'suspended'].includes(nextStatus)) {
        return fail(res, 400, 'Estado inválido. Usa active o suspended');
      }
      targetUser.status = nextStatus;
      if (targetUser.role === 'company') {
        const ownedCompany = db.companies.find((c) => c.ownerUserId === targetUser.id);
        if (ownedCompany) ownedCompany.status = nextStatus;
      }
      audit(me.id, 'user_status_updated', 'user', targetUser.id, { status: nextStatus });
      saveState();
      return json(res, 200, { user: adminUserView(targetUser) });
    }

    if (method === 'GET' && pathName === '/api/operator/companies') {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const companies = db.companies.map(adminCompanyView);
      return json(res, 200, { companies });
    }

    const opCompanyVerificationMatch = pathName.match(/^\/api\/operator\/companies\/([^/]+)\/verification$/);
    if (method === 'PATCH' && opCompanyVerificationMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const company = db.companies.find((c) => c.id === opCompanyVerificationMatch[1]);
      if (!company) return notFound(res);
      const body = await readBody(req);
      const nextStatus = String(body.status || '').trim();
      if (!['pending', 'verified', 'rejected'].includes(nextStatus)) {
        return fail(res, 400, 'Estado de verificación inválido. Usa pending, verified o rejected');
      }
      company.verification = {
        status: nextStatus,
        notes: String(body.notes || '').trim().slice(0, 400),
        verifiedAt: nextStatus === 'pending' ? null : iso(),
        verifiedBy: nextStatus === 'pending' ? null : me.id
      };
      audit(me.id, 'company_verification_updated', 'company', company.id, { status: nextStatus });
      saveState();
      return json(res, 200, { company: adminCompanyView(company) });
    }

    const opCompanyStatusMatch = pathName.match(/^\/api\/operator\/companies\/([^/]+)\/status$/);
    if (method === 'PATCH' && opCompanyStatusMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const company = db.companies.find((c) => c.id === opCompanyStatusMatch[1]);
      if (!company) return notFound(res);
      const body = await readBody(req);
      const nextStatus = String(body.status || '').trim();
      if (!['active', 'suspended'].includes(nextStatus)) {
        return fail(res, 400, 'Estado inválido. Usa active o suspended');
      }
      company.status = nextStatus;
      if (company.ownerUserId) {
        const owner = db.users.find((u) => u.id === company.ownerUserId);
        if (owner) owner.status = nextStatus === 'suspended' ? 'suspended' : 'active';
      }
      audit(me.id, 'company_status_updated', 'company', company.id, { status: nextStatus, reason: String(body.reason || '').trim().slice(0, 300) });
      saveState();
      return json(res, 200, { company: adminCompanyView(company) });
    }

    const opCompanyEditMatch = pathName.match(/^\/api\/operator\/companies\/([^/]+)$/);
    if (method === 'PATCH' && opCompanyEditMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const company = db.companies.find((c) => c.id === opCompanyEditMatch[1]);
      if (!company) return notFound(res);
      const body = await readBody(req);
      const allowed = ['commercialName', 'legalName', 'sector', 'size', 'department', 'municipality', 'description', 'contactName', 'contactRole', 'phone', 'website', 'riskProfile'];
      for (const key of allowed) if (key in body) company[key] = String(body[key] || '').trim();
      audit(me.id, 'company_edited_by_operator', 'company', company.id, {});
      saveState();
      return json(res, 200, { company: adminCompanyView(company) });
    }

    if (method === 'GET' && pathName === '/api/operator/jobs') {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const jobs = db.jobs
        .slice()
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .map(adminJobView);
      return json(res, 200, { jobs });
    }

    const opJobStatusMatch = pathName.match(/^\/api\/operator\/jobs\/([^/]+)\/status$/);
    if (method === 'PATCH' && opJobStatusMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const jobRecord = db.jobs.find((j) => j.id === opJobStatusMatch[1]);
      if (!jobRecord) return notFound(res);
      const body = await readBody(req);
      const nextStatus = String(body.status || '').trim();
      if (!['active', 'suspended'].includes(nextStatus)) {
        return fail(res, 400, 'Estado inválido. Usa active o suspended');
      }
      jobRecord.status = nextStatus;
      jobRecord.moderation = {
        status: nextStatus,
        notes: String(body.notes || '').trim().slice(0, 400),
        moderatedAt: iso(),
        moderatedBy: me.id
      };
      audit(me.id, 'job_moderation_status_updated', 'job', jobRecord.id, { status: nextStatus });
      saveState();
      return json(res, 200, { job: adminJobView(jobRecord) });
    }

    const opJobEditMatch = pathName.match(/^\/api\/operator\/jobs\/([^/]+)$/);
    if (method === 'PATCH' && opJobEditMatch) {
      const me = requireUser(req, res, ['operator']);
      if (!me) return;
      const jobRecord = db.jobs.find((j) => j.id === opJobEditMatch[1]);
      if (!jobRecord) return notFound(res);
      const body = await readBody(req);
      const allowed = ['title', 'area', 'department', 'municipality', 'modality', 'description', 'contractType', 'seniority', 'schedule', 'privacyLevel'];
      for (const key of allowed) if (key in body) jobRecord[key] = String(body[key] || '').trim();
      if ('salaryMin' in body) jobRecord.salaryMin = Number(body.salaryMin || 0);
      if ('salaryMax' in body) jobRecord.salaryMax = Number(body.salaryMax || 0);
      audit(me.id, 'job_edited_by_operator', 'job', jobRecord.id, {});
      saveState();
      return json(res, 200, { job: adminJobView(jobRecord) });
    }

    return notFound(res);
  } catch (err) {
    console.error(err.stack || err);
    const status = err.statusCode || 500;
    return fail(res, status, status >= 500 ? 'Error interno' : err.message);
  }
}

function findActiveShareForCandidate(candidateId) {
  return db.shares
    .filter((s) => s.candidateId === candidateId && s.status === 'active')
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))[0] || null;
}

function emptyCvAccess(status = 'none') {
  return {
    status,
    shareId: null,
    requestId: null,
    requestedAt: null,
    respondedAt: null,
    expiresAt: null,
    wrappedCvKey: null,
    wrappedCvKeyAlg: null,
    wrappedForCompanyKeyFingerprint: null,
    wrappedForCandidateKeyFingerprint: null,
    viewedAt: null
  };
}

function createInterviewRoom(app, company, user, body = {}) {
  const candidate = db.candidates.find((c) => c.id === app.candidateId);
  const room = createRoom({
    title: `Entrevista privada · ${candidate ? candidatePublicSummary(candidate).fullName : 'Candidato'} / ${company.commercialName}`,
    kind: 'application-interview',
    candidateId: app.candidateId,
    companyId: app.companyId,
    applicationId: app.id,
    createdBy: user.id,
    keyFingerprint: String(body.keyFingerprint || 'pendiente-entrevista'),
    wrappedSessionKey: body.wrappedSessionKey,
    expiresMinutes: INTERVIEW_ROOM_TTL_MINUTES
  });
  if (!body.wrappedSessionKey) currentRoomEpoch(room).expiresAt = iso();
  return room;
}

function closeApplicationRoom(app) {
  if (!app.roomId) return;
  const room = db.rooms.find((r) => r.id === app.roomId);
  if (!room || room.status !== 'active') return;
  room.status = 'closed';
  room.closedAt = iso();
  broadcastRoom(room.id, 'room_updated', { room: publicRoom(room) });
}

function triggerCvAccessRequest(app, company) {
  const share = findActiveShareForCandidate(app.candidateId);
  if (!share) {
    app.cvAccess = { ...emptyCvAccess('no_share'), requestedAt: iso() };
    return;
  }
  const candidate = db.candidates.find((c) => c.id === app.candidateId);
  const reqRecord = {
    id: uid('rq'),
    shareId: share.id,
    applicationId: app.id,
    viewerName: company.commercialName,
    viewerEmail: '',
    purpose: `Solicitud de CV para entrevista · ${candidate ? candidateSummary(candidate).fullName : ''}`,
    status: 'pending',
    createdAt: iso(),
    expiresAt: addMinutes(CV_ACCESS_TTL_MINUTES)
  };
  db.shareRequests.push(reqRecord);
  app.cvAccess = { ...emptyCvAccess('requested'), shareId: share.id, requestId: reqRecord.id, requestedAt: iso() };
}

function revokeCvAccess(app) {
  if (!app.cvAccess || app.cvAccess.status === 'none') return;
  if (app.cvAccess.requestId) {
    const request = db.shareRequests.find((r) => r.id === app.cvAccess.requestId);
    if (request && request.status === 'pending') request.status = 'declined';
  }
  for (const env of db.envelopes.filter((e) => e.shareId === app.cvAccess.shareId && e.status === 'active')) {
    const relatedRequest = db.shareRequests.find((r) => r.id === env.requestId && r.applicationId === app.id);
    if (relatedRequest) { env.status = 'revoked'; env.ciphertext = ''; env.iv = ''; }
  }
  app.cvAccess.status = 'revoked';
}

function allowedApplicationTransitions(status) {
  const map = {
    applied: ['review', 'rejected'],
    review: ['interview', 'rejected'],
    interview: ['hired', 'rejected'],
    rejected: [],
    hired: []
  };
  return map[status] || [];
}

const SESSION_KEY_TTL_MINUTES = 60;

function createRoom({ title, kind, candidateId, companyId, applicationId, createdBy, keyFingerprint, wrappedSessionKey, expiresMinutes }) {
  const now = iso();
  const room = {
    id: uid('room'),
    title: title || 'Sala privada temporal',
    kind: kind || 'manual',
    candidateId: candidateId || null,
    companyId: companyId || null,
    applicationId: applicationId || null,
    createdBy,
    currentEpoch: 1,
    epochs: [{
      epoch: 1,
      keyFingerprint: keyFingerprint || 'local',
      wrappedKey: normalizeWrappedKey(wrappedSessionKey),
      wrappedKeyAlg: wrappedSessionKey ? 'ECDH-P256+AES-GCM-256' : null,
      wrappedBy: createdBy,
      createdAt: now,
      expiresAt: addMinutes(SESSION_KEY_TTL_MINUTES)
    }],
    expiresAt: addMinutes(expiresMinutes || 60 * 24 * 7),
    status: 'active',
    createdAt: now
  };
  db.rooms.push(room);
  return room;
}

function normalizeWrappedKey(w) {
  if (!w || !w.iv || !w.ciphertext) return null;
  return { iv: String(w.iv).slice(0, 64), ciphertext: String(w.ciphertext).slice(0, 4000) };
}

function currentRoomEpoch(room) {
  return room.epochs[room.epochs.length - 1];
}

function publicRoom(room) {
  const company = db.companies.find((c) => c.id === room.companyId);
  const candidate = db.candidates.find((c) => c.id === room.candidateId);
  const lastMessage = db.messages.filter((m) => m.roomId === room.id).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))[0];
  const epoch = currentRoomEpoch(room);
  return {
    id: room.id,
    title: room.title,
    kind: room.kind,
    status: room.status,
    candidate: candidate ? candidatePublicSummary(candidate) : null,
    company: company ? companySummary(company) : null,
    applicationId: room.applicationId,
    keyFingerprint: epoch.keyFingerprint,
    currentEpoch: room.currentEpoch,
    sessionKeyExpiresAt: epoch.expiresAt,
    sessionKeyTtlMinutes: SESSION_KEY_TTL_MINUTES,
    epochs: room.epochs.map((e) => ({ epoch: e.epoch, keyFingerprint: e.keyFingerprint, wrappedKey: e.wrappedKey, wrappedKeyAlg: e.wrappedKeyAlg, wrappedBy: e.wrappedBy, createdAt: e.createdAt, expiresAt: e.expiresAt })),
    expiresAt: room.expiresAt,
    createdAt: room.createdAt,
    lastMessageAt: lastMessage?.createdAt || null,
    messageCount: db.messages.filter((m) => m.roomId === room.id).length
  };
}

function publicMessage(msg) {
  return {
    id: msg.id,
    roomId: msg.roomId,
    senderUserId: msg.senderUserId,
    senderRole: msg.senderRole,
    alg: msg.alg,
    iv: msg.iv,
    ciphertext: msg.ciphertext,
    keyFingerprint: msg.keyFingerprint,
    kind: msg.kind || 'text',
    shareId: msg.shareId || null,
    proof: msg.proof,
    createdAt: msg.createdAt,
    expiresAt: msg.expiresAt,
    serverPayload: {
      fields: ['iv', 'ciphertext', 'alg', 'keyFingerprint'],
      ciphertextPreview: `${String(msg.ciphertext).slice(0, 48)}${String(msg.ciphertext).length > 48 ? '…' : ''}`,
      plaintextStored: false
    }
  };
}

function messagesForRoom(roomId) {
  return db.messages
    .filter((m) => m.roomId === roomId)
    .sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt))
    .map(publicMessage);
}

function canAccessRoom(user, room) {
  if (!user || !room) return false;
  if (user.role === 'operator') return true;
  if (user.role === 'candidate') return room.candidateId && room.candidateId === candidateForUser(user)?.id;
  if (user.role === 'company') return room.companyId && room.companyId === companyForUser(user)?.id;
  return false;
}

function publicShare(share) {
  const owner = db.candidates.find((c) => c.id === share.candidateId);
  const activeRequests = db.shareRequests.filter((r) => r.shareId === share.id && r.status === 'pending').length;
  const activeEnvelope = db.envelopes.find((e) => e.shareId === share.id && e.status === 'active' && new Date(e.expiresAt) > new Date());
  const short = db.shortLinks.find((l) => l.targetType === 'share' && l.targetId === share.id);
  return {
    id: share.id,
    title: share.title,
    fileName: share.fileName,
    mimeType: share.mimeType,
    fileSize: share.fileSize,
    sha256: share.sha256,
    keyFingerprint: share.keyFingerprint,
    mode: share.mode,
    serverStoredSourceBytes: 0,
    policy: share.policy,
    status: share.status,
    owner: owner ? candidatePublicSummary(owner) : null,
    createdAt: share.createdAt,
    expiresAt: share.expiresAt,
    pendingRequests: activeRequests,
    hasActiveEnvelope: Boolean(activeEnvelope),
    shortCode: short?.code || null,
    shortPath: short ? `/s/${short.code}` : null
  };
}

function publicShareRequest(r) {
  return {
    id: r.id,
    shareId: r.shareId,
    applicationId: r.applicationId || null,
    viewerName: r.viewerName,
    viewerEmail: r.viewerEmail,
    purpose: r.purpose,
    status: r.status,
    createdAt: r.createdAt,
    expiresAt: r.expiresAt,
    servedAt: r.servedAt || null
  };
}

function publicEnvelope(e) {
  return {
    id: e.id,
    shareId: e.shareId,
    requestId: e.requestId,
    alg: e.alg,
    keyFingerprint: e.keyFingerprint,
    contentType: e.contentType,
    fileName: e.fileName,
    fileSize: e.fileSize,
    sourceFileBytesStored: 0,
    ciphertextPreview: `${String(e.ciphertext || '').slice(0, 64)}${String(e.ciphertext || '').length > 64 ? '…' : ''}`,
    cipherChars: String(e.ciphertext || '').length,
    status: e.status,
    createdAt: e.createdAt,
    expiresAt: e.expiresAt
  };
}

function openRoomStream(req, res, roomId) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-store',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  res.write(`event: ready\ndata: ${JSON.stringify({ roomId, at: iso() })}\n\n`);
  const client = { res, id: uid('sse') };
  if (!sseClients.has(roomId)) sseClients.set(roomId, new Set());
  sseClients.get(roomId).add(client);
  const heartbeat = setInterval(() => {
    try { res.write(`event: ping\ndata: ${JSON.stringify({ at: iso() })}\n\n`); } catch { clearInterval(heartbeat); }
  }, 25_000);
  req.on('close', () => {
    clearInterval(heartbeat);
    const set = sseClients.get(roomId);
    if (set) set.delete(client);
  });
}

function broadcastRoom(roomId, event, payload) {
  const set = sseClients.get(roomId);
  if (!set) return;
  const line = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of [...set]) {
    try {
      client.res.write(line);
    } catch {
      set.delete(client);
    }
  }
}

const server = http.createServer(async (req, res) => {
  securityHeaders(res);
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname.startsWith('/api/')) return handleApi(req, res, url);
  return serveStatic(req, res, url);
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`Cerrojo Trust Vault v7 en http://localhost:${PORT}`);
  });
}

module.exports = { server, db, vaultProof };
