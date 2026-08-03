(() => {
  'use strict';

  const app = document.getElementById('app');
  const toastBox = document.getElementById('toast');
  const S = {
    user: null,
    catalog: { areas: [], departments: [], modalities: [], contractTypes: [], seniorities: [], privacyLevels: [] },
    authTab: 'candidate',
    authMode: 'login',
    operatorMode: 'login',
    chatKeys: new Map(),
    shareKeys: new Map(),
    eventSource: null,
    timers: [],
    modalTimers: [],
    appNavCount: 0
  };

  const money = (n) => n ? `$${Number(n).toLocaleString('en-US')}` : 'A convenir';
  const esc = (v) => String(v ?? '').replace(/[&<>'"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[ch]));
  const short = (v, n = 10) => String(v || '').length > n ? `${String(v).slice(0, n)}…` : String(v || '');
  const initials = (v) => String(v || 'CV').split(/\s+/).map((x) => x[0]).filter(Boolean).slice(0, 2).join('').toUpperCase() || 'CV';
  const fmtDate = (v) => v ? new Intl.DateTimeFormat('es-SV', { day: '2-digit', month: '2-digit', year: 'numeric' }).format(new Date(v)) : '—';
  const fmtTime = (v) => v ? new Intl.DateTimeFormat('es-SV', { hour: '2-digit', minute: '2-digit' }).format(new Date(v)) : '—';
  const fmtDateTime = (v) => v ? `${fmtDate(v)} · ${fmtTime(v)}` : '—';
  const statusLabel = (s) => ({ applied: 'Postulado', review: 'En revisión', interview: 'Entrevista', hired: 'Contratado', rejected: 'Descartado', active: 'Activa', closed: 'Finalizada', expired: 'Expirada', revoked: 'Revocada', pending: 'Pendiente', served: 'CV entregado', declined: 'Rechazada', none: 'Sin solicitud', no_share: 'Sin CV registrado', requested: 'Solicitud enviada', accepted: 'CV autorizado' }[s] || s || '—');
  const statusClass = (s) => ({ hired: 'green', active: 'green', served: 'green', accepted: 'green', interview: 'blue', applied: 'blue', review: 'orange', pending: 'orange', requested: 'orange', rejected: 'red', revoked: 'red', expired: 'red', closed: 'red', declined: 'red', no_share: 'red' }[s] || 'blue');
  const verificationLabel = (s) => ({ verified: 'Empresa verificada', pending: 'Verificación pendiente', rejected: 'Verificación rechazada' }[s] || 'Sin verificar');
  const verificationClass = (s) => ({ verified: 'green', pending: 'orange', rejected: 'red' }[s] || 'orange');
  const companyStatusLabel = (s) => (s === 'suspended' ? 'Suspendida' : 'Activa');
  const companyStatusClass = (s) => (s === 'suspended' ? 'red' : 'green');
  const jobStatusLabel = (s) => (s === 'suspended' ? 'Suspendida por admin' : s === 'active' ? 'Activa' : (s || '—'));
  const jobStatusClass = (s) => (s === 'suspended' ? 'red' : s === 'active' ? 'green' : 'blue');

  window.addEventListener('popstate', () => {
    if (S.appNavCount > 0) S.appNavCount -= 1;
    route();
  });
  document.addEventListener('click', onClick);
  document.addEventListener('submit', onSubmit);
  document.addEventListener('change', onChange);

  bootstrap();

  async function bootstrap() {
    warnIfInsecureContext();
    await hydrateSession();
    await loadCatalog();
    route();
  }

  // El cifrado de esta plataforma (AES-GCM, ECDH) depende de crypto.subtle,
  // que el navegador SOLO expone en un "contexto seguro": HTTPS real o
  // localhost. Si alguien entra por http://IP-o-dominio directo (sin TLS
  // delante), crypto.subtle no existe — pero como el estado "autorizado"
  // que se ve en las tablas viene del servidor (texto plano, no requiere
  // cifrado para mostrarse), la interfaz puede parecer que "funciona a
  // medias": el permiso se refleja bien, pero cualquier cifrado/descifrado
  // real falla en silencio. Este aviso hace ese problema imposible de pasar
  // por alto en vez de dejarlo como un bug fantasma.
  S.insecureContext = false;
  function warnIfInsecureContext() {
    if (typeof window.isSecureContext !== 'undefined' && window.isSecureContext && window.crypto?.subtle) return;
    S.insecureContext = true;
    const banner = document.createElement('div');
    banner.className = 'insecure-context-banner';
    banner.innerHTML = `<strong>⚠ Conexión sin cifrado disponible.</strong> Este navegador no tiene acceso a las funciones de cifrado (crypto.subtle) porque la página no se está sirviendo por HTTPS ni desde localhost. La bóveda, el chat y la visualización de CV no van a funcionar hasta que se acceda por un dominio con HTTPS real.`;
    document.body.prepend(banner);
  }

  async function hydrateSession() {
    try {
      const { user } = await api('/api/me');
      S.user = user;
      if (user && ['candidate', 'company'].includes(user.role)) ensureKeypair().catch(() => {});
    } catch {
      S.user = null;
    }
  }

  async function loadCatalog() {
    try { S.catalog = await api('/api/catalog'); } catch { /* noop */ }
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: 'same-origin'
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status, data });
    return data;
  }

  function navigate(path) {
    S.appNavCount += 1;
    history.pushState(null, '', path);
    route();
    // Sin esto, si el usuario estaba scrolleado hacia abajo, la página nueva
    // se renderiza pero la vista se queda en el mismo punto de scroll — da la
    // sensación de que "no pasó nada". Las rutas con #ancla manejan su propio
    // scroll (ver focusAnchorFromHash), así que no las tocamos acá.
    if (!path.includes('#')) window.scrollTo(0, 0);
  }

  // Botón "Atrás" propio de la página, para no depender del botón nativo
  // del navegador (útil en móvil o cuando el usuario entra directo a un
  // enlace y no tiene controles de navegación visibles a mano). Si hay
  // historial propio de la SPA, usamos history.back() para que quede
  // perfectamente sincronizado con lo que haría el botón nativo. Si el
  // usuario recién entró (no navegó nada todavía dentro de la app),
  // history.back() podría sacarlo del sitio entero — en ese caso lo
  // mandamos a un destino seguro en vez de arriesgarnos a eso.
  function goBack() {
    if (S.appNavCount > 0) {
      S.appNavCount -= 1;
      history.back();
    } else {
      navigate(panelPath());
    }
  }

  function clearRuntime() {
    if (S.eventSource) {
      S.eventSource.close();
      S.eventSource = null;
    }
    for (const id of S.timers) clearInterval(id);
    S.timers = [];
    for (const id of S.modalTimers) clearInterval(id);
    S.modalTimers = [];
    document.getElementById('modal-root')?.remove();
  }

  async function route() {
    clearRuntime();
    const path = location.pathname;
    const shortMatch = path.match(/^\/s\/([^/]+)$/);
    if (shortMatch) return renderShort(shortMatch[1]);
    if (path === '/') return renderHome();
    if (path === '/demo') return renderDemo();
    if (path === '/acceso') return renderAccess();
    if (path === '/operador') return renderOperatorAccess();
    if (path === '/oportunidades') return renderJobs();
    const jobMatch = path.match(/^\/jobs\/([^/]+)$/);
    if (jobMatch) return renderJob(jobMatch[1]);
    if (path === '/panel/candidato') return renderCandidatePanel();
    if (path === '/panel/empresa') return renderCompanyPanel();
    if (path === '/panel/operador') return renderOperatorPanel();
    const chatMatch = path.match(/^\/chat\/([^/]+)$/);
    if (chatMatch) return renderChat(chatMatch[1]);
    const shareMatch = path.match(/^\/share\/([^/]+)$/);
    if (shareMatch) return renderShareViewer(shareMatch[1]);
    renderNotFound();
  }

  function shell(content, opts = {}) {
    const loggedOut = !S.user;
    const navLinks = loggedOut
      ? `
          <a data-nav href="/#producto">Producto</a>
          <a data-nav href="/#seguridad">Seguridad</a>
          <a data-nav href="/#arquitectura">Arquitectura</a>
          <a class="btn secondary" data-nav href="/demo">Ver demo</a>
          <a class="btn primary" data-nav href="/acceso">Registro / Login</a>`
      : `
          ${S.user.role === 'candidate' ? '<a data-nav href="/oportunidades">Oportunidades</a><a data-nav href="/panel/candidato">Mi bóveda</a>' : ''}
          ${S.user.role === 'company' ? '<a data-nav href="/panel/empresa">Panel empresa</a>' : ''}
          ${S.user.role === 'operator' ? '<a data-nav href="/panel/operador">Consola técnica</a>' : ''}
          ${['candidate', 'company'].includes(S.user.role)
            ? `<button class="user-pill" type="button" data-action="open-edit-profile" title="Editar perfil"><span class="avatar">${esc(initials(S.user.name))}</span><span>${esc(S.user.name)}</span></button>`
            : `<span class="user-pill"><span class="avatar">${esc(initials(S.user.name))}</span><span>${esc(S.user.name)}</span></span>`}
          <button class="plain-btn" data-action="logout">Salir</button>`;
    return `
      <div class="top-strip"><div class="container"><span><strong>Cerrojo Trust Vault</strong> · documentos locales, salas cifradas y relay temporal para empresas reguladas.</span><span>${S.user ? roleBadge(S.user.role) : 'Acceso segmentado'}</span></div></div>
      <header class="header"><div class="container nav">
        <a class="brand" data-nav href="/"><span class="brand-mark">C</span><span>Cerrojo<small>TRUST VAULT</small></span></a>
        <button class="nav-toggle" type="button" data-action="toggle-nav" aria-label="Abrir menú" aria-expanded="false"><span></span><span></span><span></span></button>
        <nav class="nav-links" id="nav-links">${navLinks}</nav>
      </div></header>
      <main>
        ${location.pathname !== '/' ? `<div class="back-nav-bar container"><button class="back-btn" type="button" data-action="go-back"><span aria-hidden="true">←</span> Atrás</button></div>` : ''}
        ${content}
      </main>
      <footer class="footer"><div class="container"><div><strong>Cerrojo Trust Vault</strong><br><span>El servidor coordina acceso y auditoría; el binario sensible vive en el cliente.</span></div><div class="footer-links"><a class="link" data-nav href="/#seguridad">Modelo de seguridad</a><a class="link" data-nav href="/#arquitectura">Arquitectura</a></div></div></footer>`;
  }

  function roleBadge(role) {
    if (!role) return '';
    return `<strong>${role === 'candidate' ? 'Candidato' : role === 'company' ? 'Empresa' : 'Operador técnico'}</strong>`;
  }

  function panelPath() {
    if (!S.user) return '/acceso';
    if (S.user.role === 'candidate') return '/panel/candidato';
    if (S.user.role === 'company') return '/panel/empresa';
    return '/panel/operador';
  }

  function renderHome() {
    app.innerHTML = shell(`
      <section class="hero hero-pro"><div class="container hero-grid">
        <div class="hero-card premium-card">
          <span class="eyebrow">Client-side vault · relay cifrado</span>
          <h1>Reclutamiento privado sin entregar el CV al servidor.</h1>
          <p class="lead">Cerrojo convierte el proceso de contratación en una sala segura: el candidato conserva el binario en su navegador o dispositivo, la empresa solicita acceso temporal y el servidor solo actúa como intermediario de metadata, señalización, auditoría y ciphertext con TTL.</p>
          <div class="hero-actions">
            <a class="btn primary" data-nav href="/acceso">Entrar o crear cuenta</a>
            <a class="btn secondary" data-nav href="/demo">Ver demo sin registrarte</a>
            <a class="btn ghost" data-nav href="/#arquitectura">Ver arquitectura</a>
            <button class="btn ghost" data-action="quick-chat">Crear sala cifrada</button>
          </div>
          <div class="trust-row strong">
            <span class="pill good">Fuente local</span>
            <span class="pill good">0 bytes planos</span>
            <span class="pill">AES-GCM</span>
            <span class="pill">Llave nunca pasa por el servidor</span>
          </div>
        </div>
        <div class="product-preview enterprise-preview">
          <div class="preview-top"><span class="traffic"></span><strong>Data Room temporal</strong><span class="tag live">En vivo</span></div>
          <div class="preview-body">
            <div class="wire wide"></div><div class="wire mid"></div><div class="wire short"></div>
            <div class="message-card left">Empresa solicita vista del CV</div>
            <div class="message-card right">Candidato autoriza desde su bóveda local</div>
            <div class="message-card">El servidor solo transporta el mensaje cifrado; nunca ve el contenido original</div>
          </div>
          <div class="preview-foot"><span>Enlace privado, válido por tiempo limitado</span><strong>Binario fuente: local</strong></div>
        </div>
      </div></section>

      <section id="producto" class="section"><div class="container section-head"><span class="eyebrow">Producto</span><h2>Una plataforma, no una maqueta de portal de empleos.</h2><p>La búsqueda laboral existe dentro del workspace autenticado. La landing solo comunica el valor: control de datos, salas privadas, documentos locales y auditoría verificable.</p></div><div class="container grid three">
        ${feature('Bóveda local del candidato', 'El CV, imagen o PDF queda en IndexedDB/almacenamiento local del navegador. En móvil, el modelo contempla Keychain/Keystore para llaves y binarios sensibles.', '01')}
        ${feature('Sala privada cifrada', 'Chat en vivo con SSE. Cada mensaje se cifra en el navegador y el backend rechaza texto plano.', '02')}
        ${feature('Data room temporal', 'El visor solicita acceso; el dueño del binario autoriza una cápsula cifrada con expiración y revocación.', '03')}
      </div></section>

      <section id="seguridad" class="section"><div class="container flow-board panel">
        <div class="panel-title"><h2>Flujo de seguridad</h2><p>Diseñado para venderlo a empresas con control regulatorio.</p></div>
        <div class="flow-steps">
          ${landingStep('1', 'Registro local', 'El candidato registra metadata y guarda el archivo fuente solo en su dispositivo.')}
          ${landingStep('2', 'Solicitud de acceso', 'La empresa pide ver el documento o abre una sala privada por proceso.')}
          ${landingStep('3', 'Autorización cliente', 'El navegador que tiene el binario genera una cápsula AES-GCM temporal.')}
          ${landingStep('4', 'Relay ciego', 'El servidor relaya iv + ciphertext, registra auditoría y borra por TTL.')}
        </div>
      </div></section>

      <section id="arquitectura" class="section dark-section"><div class="container">
        <div class="section-head inverted"><span class="eyebrow dark">Arquitectura elevada</span><h2>Inspirado en data rooms, sincronización descentralizada y grafos de acceso.</h2><p>No copiamos un portal laboral: usamos la búsqueda como contexto, pero el núcleo es gestión documental descentralizada y trazable.</p></div>
        <div class="arch-grid">
          ${archCard('Papermark-style data room', 'Links temporales, control de acceso, eventos de vista y analítica sin guardar el documento fuente en claro.')}
          ${archCard('Syncthing-style ownership', 'El archivo pertenece al dispositivo del usuario. El servidor central funciona como señalización y descubrimiento, no como repositorio del binario sensible.')}
          ${archCard('GUN-style graph', 'Modelo de eventos y permisos como grafo: solicitud, autorización, entrega cifrada, revocación y expiración.')}
          ${archCard('Producción bancaria', 'PostgreSQL/Prisma para metadata, storage cifrado opcional solo para cápsulas temporales, Tinybird o similar para analítica sin contenido.')}
        </div>
      </div></section>

      <section class="section"><div class="container grid four proof-grid">
        <div class="metric glass"><strong>0</strong><span>bytes de archivo fuente en servidor</span></div>
        <div class="metric glass"><strong>TTL</strong><span>cápsulas expiran automáticamente</span></div>
        <div class="metric glass"><strong>0</strong><span>llaves compartidas con el servidor</span></div>
        <div class="metric glass"><strong>SSE</strong><span>chat en vivo sin texto plano</span></div>
      </div></section>

      <section class="section final-cta"><div class="container panel"><div><span class="eyebrow">Workspace privado</span><h2>Las oportunidades y filtros aparecen después de iniciar sesión.</h2><p class="muted">Candidato: busca, aplica y controla su bóveda. Empresa: publica procesos, solicita vistas y conversa en salas cifradas.</p></div><div class="form-actions"><a class="btn primary" data-nav href="/acceso">Entrar al workspace</a><a class="btn ghost" data-nav href="/demo">Probar la demo primero</a></div></div></section>
    `);
  }

  function landingStep(num, title, body) {
    return `<div class="flow-step"><span>${esc(num)}</span><strong>${esc(title)}</strong><p>${esc(body)}</p></div>`;
  }

  // --- Vista previa pública sin cuenta ------------------------------------
  // Esta es la plataforma real (Cerrojo Trust Vault, en beta). Lo único
  // ilustrativo son los 3 procesos de muestra y el archivo de prueba, porque
  // la búsqueda con procesos reales de empresas sigue exigiendo cuenta. El
  // cifrado que se ve acá corre de verdad con WebCrypto en el navegador.
  // Nunca llama a los endpoints reales de búsqueda, aplicación o bóveda.
  async function renderDemo() {
    if (S.user) return navigate(panelPath());
    let preview = { jobs: [], stats: {} };
    try { preview = await api('/api/demo/preview'); } catch { /* la demo igual funciona con las tarjetas locales */ }
    app.innerHTML = shell(`
      <section class="section demo-banner"><div class="container"><div class="panel demo-banner-card">
        <div><span class="eyebrow">Vista previa · sin cuenta</span><h1>Así es Cerrojo Trust Vault por dentro — la plataforma real, en fase beta.</h1><p class="muted">Todavía no tenés cuenta, así que esta vista está limitada: los procesos que ves abajo son de muestra para enseñarte el formato, y no podés aplicar ni guardar nada hasta registrarte. Todo lo demás — el cifrado que probás acá — es real y corre en tu navegador.</p></div>
        <div class="demo-limits"><span class="tag orange">Vista limitada</span><span class="tag orange">Sin aplicar todavía</span><span class="tag orange">Sin guardar archivos aquí</span><span class="tag green">Cifrado real en tu navegador</span></div>
      </div></div></section>

      <section class="section"><div class="container section-head"><span class="eyebrow">1 · Vista previa de procesos</span><h2>Así se listan las oportunidades adentro</h2><p>Dentro del workspace real esto se filtra por área, sede, modalidad y salario, con procesos activos de empresas verificadas. Acá van 3 fijos, solo para mostrarte el formato antes de que crees tu cuenta.</p></div>
        <div class="container job-list compact">${(preview.jobs || []).map(demoJobCard).join('')}</div>
      </div></section>

      <section class="section"><div class="container panel demo-widget"><div class="panel-title"><h2>2 · Probá el cifrado vos mismo</h2><p>Elegí un archivo cualquiera (o usá uno de prueba). El cálculo corre en tu navegador, con el mismo mecanismo de la bóveda real; nada se sube a ningún lado.</p></div>
        <div class="demo-crypto-box">
          <input id="demo-file" type="file" accept="image/*,.pdf,.txt">
          <button class="btn ghost" data-action="demo-use-sample-file" type="button">Usar un archivo de prueba</button>
          <button class="btn primary" data-action="demo-encrypt" type="button">Cifrar en mi navegador</button>
        </div>
        <div id="demo-crypto-result" class="demo-crypto-result"><p class="muted">Elegí un archivo y tocá "Cifrar en mi navegador" para ver el hash SHA-256 y la cápsula AES-GCM que generaría tu dispositivo — el mismo cálculo real de la bóveda, pero acá no se guarda ni se comparte con nadie.</p></div>
      </div></section>

      <section class="section"><div class="container panel demo-widget"><div class="panel-title"><h2>3 · Así ve el servidor un chat "cifrado"</h2><p>Este mensaje se cifra de verdad con AES-GCM en tu navegador. Alterná la vista para comparar lo que ves vos contra lo que llegaría al servidor.</p></div>
        <div class="demo-chat-box">
          <div class="bubble me" id="demo-chat-plain">Hola, nos interesa tu perfil para el proceso de Oficial de cumplimiento.</div>
        </div>
        <div class="form-actions"><button class="btn ghost" type="button" data-action="demo-toggle-cipher">Ver lo que ve el servidor</button></div>
      </div></section>

      <section class="section final-cta"><div class="container panel"><div><span class="eyebrow">¿Te gusta lo que ves?</span><h2>Regístrate y desbloqueá la plataforma completa.</h2><p class="muted">Búsqueda real con filtros, bóveda local para tu CV, salas cifradas con rotación automática de llaves y flujo completo de entrevista.</p></div><div class="form-actions"><a class="btn primary" data-nav href="/acceso?tipo=candidate&modo=register">Registrarme como candidato</a><a class="btn secondary" data-nav href="/acceso?tipo=company&modo=register">Registrar mi empresa</a></div></div></section>
    `);
    wireDemoWidgets();
  }

  function demoJobCard(j) {
    return `<article class="job-card demo-card"><div class="logo-tile">${esc((j.area || 'CV').slice(0, 2).toUpperCase())}</div>
      <div><div class="job-head"><h3>${esc(j.title)}</h3><span class="tag amber">Vista previa</span></div><p class="job-summary">${esc(j.teaser)}</p><div class="job-meta clean"><span>${esc(j.department)}</span><span>${esc(j.modality)}</span><span>${esc(j.seniority)}</span><span>Privacidad ${esc(j.privacyLevel)}</span></div></div>
      <div class="job-actions vertical"><button class="btn primary" type="button" data-action="demo-blocked">Aplicar</button><span class="help">Requiere cuenta</span></div>
    </article>`;
  }

  function wireDemoWidgets() {
    S.demo = { cipherShown: false, key: null, payload: null, plainText: 'Hola, nos interesa tu perfil para el proceso de Oficial de cumplimiento.' };
    (async () => {
      S.demo.key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
      S.demo.payload = await encryptString(S.demo.key, S.demo.plainText);
    })().catch(() => {});
  }

  function toggleDemoCipherView() {
    if (!S.demo?.payload) return;
    const el = document.getElementById('demo-chat-plain');
    const btn = document.querySelector('[data-action="demo-toggle-cipher"]');
    if (!el) return;
    S.demo.cipherShown = !S.demo.cipherShown;
    if (S.demo.cipherShown) {
      el.innerHTML = `<span class="mono">{ "iv": "${esc(short(S.demo.payload.iv, 20))}", "ciphertext": "${esc(short(S.demo.payload.ciphertext, 42))}" }</span>`;
      if (btn) btn.textContent = 'Ver mensaje original';
    } else {
      el.textContent = S.demo.plainText;
      if (btn) btn.textContent = 'Ver lo que ve el servidor';
    }
  }

  async function demoUseSampleFile() {
    const bytes = new TextEncoder().encode('Documento de muestra — Cerrojo Trust Vault demo. Este archivo nunca sale de tu navegador.');
    return new File([bytes], 'cv-ejemplo.txt', { type: 'text/plain' });
  }

  async function runDemoEncryption() {
    const box = document.getElementById('demo-crypto-result');
    const input = document.getElementById('demo-file');
    const file = input?.files?.[0] || await demoUseSampleFile();
    box.innerHTML = '<p class="muted">Cifrando en tu navegador…</p>';
    const buffer = await file.arrayBuffer();
    await sha256Hex(new Uint8Array(buffer));
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buffer.byteLength > 4096 ? buffer.slice(0, 4096) : buffer);
    box.innerHTML = `<div class="demo-confirm"><span class="demo-check">✓</span><div><strong>${esc(file.name)}</strong> se cifró en tu navegador (${formatBytes(file.size)})</div></div><p class="help">Nada de esto salió de esta pestaña. En la bóveda real, este mismo proceso guarda el archivo en tu dispositivo y solo suelta cápsulas temporales cuando vos autorizás.</p>`;
  }

  function archCard(title, body) {
    return `<article class="arch-card"><h3>${esc(title)}</h3><p>${esc(body)}</p></article>`;
  }

  function feature(title, body, num = '') {
    return `<article class="panel feature"><div class="icon">${esc(num || '•')}</div><h3>${esc(title)}</h3><p>${esc(body)}</p></article>`;
  }

  function searchForm(values = {}) {
    return `<form class="search-form refined" data-form="job-search">
      <div class="field search-field"><label>Buscar</label><input name="q" placeholder="Cargo, habilidad, empresa o palabra clave" value="${esc(values.q || '')}"></div>
      <div class="field"><label>Área</label><select name="area"><option value="">Todas las áreas</option>${options(S.catalog.areas, values.area)}</select></div>
      <div class="field"><label>Departamento</label><select name="department"><option value="">Todo El Salvador</option>${options(S.catalog.departments, values.department)}</select></div>
      <button class="btn primary" type="submit">Buscar</button>
    </form>`;
  }

  function options(items, selected = '') {
    return (items || []).map((x) => `<option value="${esc(x)}" ${String(x) === String(selected) ? 'selected' : ''}>${esc(x)}</option>`).join('');
  }

  function renderAccess() {
    const tab = new URLSearchParams(location.search).get('tipo') || S.authTab || 'candidate';
    const mode = new URLSearchParams(location.search).get('modo') || S.authMode || 'login';
    S.authTab = ['candidate', 'company'].includes(tab) ? tab : 'candidate';
    S.authMode = ['login', 'register'].includes(mode) ? mode : 'login';
    app.innerHTML = shell(`
      <section class="auth-wrap container">
        <div class="auth-card access-pro">
          <aside class="auth-side">
            <span class="eyebrow dark">Acceso segmentado</span>
            <h1>Un solo acceso, dos workspaces.</h1>
            <p>El visitante no ve búsqueda ni filtros hasta autenticarse. Primero se define el rol; luego entra al workspace correspondiente.</p>
            <div class="access-map">
              <div><strong>Candidato</strong><span>Bóveda local, oportunidades y salas privadas.</span></div>
              <div><strong>Empresa</strong><span>Procesos, solicitudes de vista y chats cifrados.</span></div>
            </div>
          </aside>
          <div class="auth-main">
            <div class="tabs large-tabs">
              <button class="tab ${S.authTab === 'candidate' ? 'active' : ''}" data-action="auth-tab" data-tab="candidate">Candidatos</button>
              <button class="tab ${S.authTab === 'company' ? 'active' : ''}" data-action="auth-tab" data-tab="company">Empresas</button>
            </div>
            <div class="toggle-row">
              <button class="btn ${S.authMode === 'login' ? 'primary' : 'ghost'}" data-action="auth-mode" data-mode="login">Iniciar sesión</button>
              <button class="btn ${S.authMode === 'register' ? 'primary' : 'ghost'}" data-action="auth-mode" data-mode="register">Crear cuenta</button>
            </div>
            ${S.authTab === 'candidate' ? candidateAuthForm(S.authMode) : companyAuthForm(S.authMode)}
            <p class="operator-hint">Acceso técnico disponible solo por ruta interna /operador.</p>
          </div>
        </div>
      </section>
    `);
  }

  function candidateAuthForm(mode) {
    if (mode === 'login') {
      return `<form class="form access-form" data-form="login" data-section="candidate"><h2>Acceso candidato</h2><p class="muted">Entra para buscar oportunidades, registrar documentos locales y autorizar vistas cifradas.</p><label>Correo<input name="email" type="email" autocomplete="email" required></label><label>Contraseña<input name="password" type="password" autocomplete="current-password" required></label><button class="btn primary block" type="submit">Entrar al workspace candidato</button></form>`;
    }
    return `<form class="form access-form" data-form="register" data-section="candidate"><h2>Crear workspace candidato</h2><div class="form-row"><label>Nombres<input name="firstName" required></label><label>Apellidos<input name="lastName" required></label></div><label>Correo<input name="email" type="email" autocomplete="email" required></label><label>Contraseña<input name="password" type="password" minlength="8" autocomplete="new-password" required></label><label>Titular profesional<input name="headline" placeholder="Analista de datos, Ejecutivo bancario, Soporte N2..."></label><div class="form-row"><label>Departamento<input name="department" placeholder="San Salvador"></label><label>Municipio<input name="municipality" placeholder="San Salvador"></label></div><div class="form-row"><label>Disponibilidad<input name="availability" placeholder="Inmediata / 15 días"></label><label>Salario esperado<input name="salaryExpectation" type="number" placeholder="1200"></label></div><button class="btn primary block" type="submit">Crear bóveda del candidato</button></form>`;
  }

  function companyAuthForm(mode) {
    if (mode === 'login') {
      return `<form class="form access-form" data-form="login" data-section="company"><h2>Acceso empresa</h2><p class="muted">Entra para publicar procesos privados, solicitar vistas y conversar en salas cifradas.</p><label>Correo institucional<input name="email" type="email" autocomplete="email" required></label><label>Contraseña<input name="password" type="password" autocomplete="current-password" required></label><button class="btn primary block" type="submit">Entrar al workspace empresa</button></form>`;
    }
    return `<form class="form access-form" data-form="register" data-section="company"><h2>Crear workspace empresa</h2><label>Nombre comercial<input name="commercialName" required></label><label>Razón social<input name="legalName"></label><label>Correo institucional<input name="email" type="email" autocomplete="email" required></label><label>Contraseña<input name="password" type="password" minlength="8" autocomplete="new-password" required></label><div class="form-row"><label>Sector<input name="sector" placeholder="Banca, Salud, Tecnología..."></label><label>Tamaño<input name="size" placeholder="51-100"></label></div><div class="form-row"><label>Contacto RRHH<input name="contactName"></label><label>Cargo contacto<input name="contactRole"></label></div><label>Qué procesos privados necesita<textarea name="description" placeholder="Ej. revisión de CVs sensibles, salas temporales, documentación de candidatos..."></textarea></label><button class="btn primary block" type="submit">Crear workspace empresa</button></form>`;
  }

  function renderOperatorAccess() {
    app.innerHTML = shell(`
      <section class="auth-wrap container"><div class="auth-card access-pro">
        <aside class="auth-side"><span class="eyebrow dark">Ruta técnica</span><h1>Operador / Auditoría</h1><p>Visibilidad técnica del relay: métricas, auditoría y prueba de que no se guardan binarios fuente ni plaintext.</p></aside>
        <div class="auth-main"><form class="form" data-form="operator-login"><h2>Login operador</h2><p class="muted">Uso interno. No participa como candidato ni empresa.</p><label>Correo técnico<input name="email" type="email" required></label><label>Contraseña<input name="password" type="password" required></label><button class="btn primary block" type="submit">Entrar a consola técnica</button></form></div>
      </div></section>`);
  }

  async function renderJobs() {
    if (!S.user) return navigate('/acceso?tipo=candidate&modo=login');
    if (S.user.role === 'operator') return navigate('/panel/operador');
    const params = new URLSearchParams(location.search);
    const data = await api(`/api/jobs?${params.toString()}`);
    const allAreas = countBy(data.jobs, (j) => j.area);
    const savedCount = savedJobs().length;
    app.innerHTML = shell(`
      <section class="market-hero"><div class="container">
        <div class="market-copy"><span class="eyebrow">Workspace autenticado</span><h1>Oportunidades privadas dentro de tu sesión.</h1><p class="muted">Búsqueda, filtros, compatibilidad y chat cifrado por cada aplicación. Esta sección no está disponible públicamente.</p></div>
        <div class="market-stats"><div><strong>${data.total}</strong><span>ofertas activas</span></div><div><strong>${Object.keys(allAreas).length}</strong><span>áreas</span></div><div><strong>${savedCount}</strong><span>guardadas localmente</span></div></div>
      </div></section>
      <section class="section"><div class="container panel search-panel elevated">${searchForm(Object.fromEntries(params.entries()))}<div class="active-filter-row">${activeFilterChips(params)}</div></div></section>
      <section class="section"><div class="container jobs-layout pro">
        <aside class="panel sidebar filters-card"><div class="panel-title"><h2>Refinar búsqueda</h2></div>
          <h3>Áreas principales</h3><div class="filter-list">${Object.entries(allAreas).map(([area, count]) => `<a class="filter-link" data-nav href="${filterHref('area', area)}"><span>${esc(area)}</span><strong>${count}</strong></a>`).join('') || '<p class="muted">Sin áreas.</p>'}</div>
          <h3>Filtros avanzados</h3><form data-form="advanced-filters" class="stack-form">
            <label>Departamento<select name="department"><option value="">Todos</option>${options(S.catalog.departments, params.get('department'))}</select></label>
            <label>Modalidad<select name="modality"><option value="">Todas</option>${options(S.catalog.modalities, params.get('modality'))}</select></label>
            <label>Nivel<select name="seniority"><option value="">Todos</option>${options(S.catalog.seniorities, params.get('seniority'))}</select></label>
            <label>Contrato<select name="contractType"><option value="">Todos</option>${options(S.catalog.contractTypes, params.get('contractType'))}</select></label>
            <label>Privacidad<select name="privacyLevel"><option value="">Cualquier nivel</option>${options(S.catalog.privacyLevels, params.get('privacyLevel'))}</select></label>
            <label>Salario mínimo<input name="salaryMin" type="number" value="${esc(params.get('salaryMin') || '')}" placeholder="800"></label>
            <button class="btn primary block" type="submit">Aplicar filtros</button><a class="btn ghost block" data-nav href="/oportunidades">Limpiar todo</a>
          </form>
        </aside>
        <div class="results-col">
          <div class="results-toolbar"><div><h2>Resultados privados</h2><p class="muted">Ordenados para comparar salario, modalidad, privacidad y compatibilidad.</p></div><label>Ordenar<select data-action="sort-jobs"><option value="recent" ${params.get('sort') === 'recent' || !params.get('sort') ? 'selected' : ''}>Más recientes</option><option value="match" ${params.get('sort') === 'match' ? 'selected' : ''}>Mayor compatibilidad</option><option value="salary" ${params.get('sort') === 'salary' ? 'selected' : ''}>Mayor salario</option><option value="expires" ${params.get('sort') === 'expires' ? 'selected' : ''}>Expira pronto</option></select></label></div>
          <div class="job-list premium-list">${data.jobs.map(jobCard).join('') || emptyResults()}</div>
        </div>
      </div></section>`);
  }

  function filterHref(key, value) {
    const params = new URLSearchParams(location.search);
    params.set(key, value);
    return `/oportunidades?${params.toString()}`;
  }

  function activeFilterChips(params) {
    const chips = [];
    for (const [key, label] of [['q','Búsqueda'], ['area','Área'], ['department','Departamento'], ['modality','Modalidad'], ['seniority','Nivel'], ['contractType','Contrato'], ['privacyLevel','Privacidad'], ['salaryMin','Salario min.']]) {
      const value = params.get(key);
      if (value) chips.push(`<span class="chip">${label}: ${esc(value)} <a data-nav href="${removeFilterHref(key)}">×</a></span>`);
    }
    return chips.length ? chips.join('') : '<span class="muted small">Sin filtros activos. Usa búsqueda o filtros avanzados.</span>';
  }

  function removeFilterHref(key) {
    const params = new URLSearchParams(location.search);
    params.delete(key);
    const qs = params.toString();
    return qs ? `/oportunidades?${qs}` : '/oportunidades';
  }

  function emptyResults() {
    return '<div class="empty large"><h3>No encontramos oportunidades con esos filtros.</h3><p>Prueba reducir salario mínimo, cambiar área o limpiar filtros.</p><a class="btn primary" data-nav href="/oportunidades">Ver todas</a></div>';
  }

  function countBy(items, fn) {
    return items.reduce((acc, item) => { const key = fn(item) || 'Otros'; acc[key] = (acc[key] || 0) + 1; return acc; }, {});
  }

  function jobCard(j) {
    const saved = isSavedJob(j.id);
    const match = j.match ? `<div class="match-ring"><strong>${j.match.score}%</strong><span>match</span></div>` : `<div class="match-ring neutral"><strong>${esc(j.privacyLevel || 'Alta')}</strong><span>privacidad</span></div>`;
    const verifiedBadge = j.company?.verified ? `<span class="tag green" title="Verificada por el operador técnico">✔ Empresa verificada</span>` : `<span class="tag orange">Verificación pendiente</span>`;
    return `<article class="job-card premium-job"><div class="logo-tile rich">${esc(j.company?.logoText || initials(j.company?.commercialName))}</div><div class="job-main"><div class="job-head"><div><h3>${esc(j.title)}</h3><strong>${esc(j.company?.commercialName || 'Empresa')}</strong></div>${match}</div><div class="job-meta clean"><span>${esc(j.department)}, ${esc(j.municipality)}</span><span>${esc(j.modality)}</span><span>${esc(j.seniority || '')}</span><span>${money(j.salaryMin)} - ${money(j.salaryMax)}</span></div><p class="job-summary">${esc(short(j.description, 180))}</p><div class="trust-row">${verifiedBadge}${(j.tags || []).slice(0,3).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}<span class="tag green">${esc(j.privacyLevel || 'Alta')} privacidad</span><span class="tag amber">Expira ${fmtDate(j.expiresAt)}</span></div></div><div class="job-actions vertical"><button class="btn ghost small" data-action="save-job" data-id="${esc(j.id)}">${saved ? '★ Guardada' : '☆ Guardar'}</button><a class="btn primary small" data-nav href="/jobs/${esc(j.id)}">Ver proceso</a></div></article>`;
  }

  async function renderJob(id) {
    if (!S.user) return navigate('/acceso?tipo=candidate&modo=login');
    try {
      const { job } = await api(`/api/jobs/${id}`);
      const canApply = S.user?.role === 'candidate';
      const isBlocked = S.user && S.user.role !== 'candidate';
      app.innerHTML = shell(`<section class="section"><div class="container job-detail-layout">
        <article class="panel detail-card"><a class="link" data-nav href="/oportunidades">← Volver a resultados</a><div class="detail-hero"><div><span class="eyebrow">Proceso privado · ${esc(job.privacyLevel || 'Alta')} privacidad</span><h1>${esc(job.title)}</h1><p class="lead-sm"><strong>${esc(job.company?.commercialName)}</strong> · ${esc(job.department)}, ${esc(job.municipality)} · ${esc(job.modality)}</p></div><div class="logo-tile jumbo">${esc(job.company?.logoText)}</div></div><div class="trust-row big">${job.company?.verified ? '<span class="tag green">✔ Empresa verificada</span>' : '<span class="tag orange">Verificación pendiente</span>'}<span class="tag green">Chat cifrado</span><span class="tag">CV local</span><span class="tag amber">${money(job.salaryMin)} - ${money(job.salaryMax)}</span><span class="tag">${esc(job.contractType)}</span><span class="tag">${esc(job.seniority || '')}</span></div>${job.match ? matchPanel(job.match) : ''}<section><h2>Descripción del rol</h2><p>${esc(job.description)}</p></section><section><h2>Requisitos principales</h2><div class="check-list">${(job.requirements || []).map((r) => `<span>${esc(r)}</span>`).join('')}</div></section><section><h2>Beneficios y condiciones</h2><div class="check-list soft">${(job.benefits || []).map((b) => `<span>${esc(b)}</span>`).join('') || '<span>Beneficios se confirman durante el proceso.</span>'}</div></section><section><h2>Proceso protegido</h2><div class="timeline">${(job.hiringProcess || []).map((step, i) => `<div><strong>${String(i+1).padStart(2,'0')}</strong><span>${esc(step)}</span></div>`).join('')}</div></section><div class="form-actions detail-actions">${canApply ? `<button class="btn primary" data-action="apply-job" data-id="${esc(job.id)}">Postularme</button>` : isBlocked ? '<span class="tag amber">Solo candidatos pueden aplicar</span>' : `<a class="btn primary" data-nav href="/acceso?tipo=candidate&modo=login">Entrar como candidato para aplicar</a>`}<button class="btn ghost" data-action="save-job" data-id="${esc(job.id)}">${isSavedJob(job.id) ? '★ Guardada' : 'Guardar oferta'}</button></div></article>
        <aside class="side-stack"><div class="panel sticky-card"><div class="panel-title"><h2>Resumen</h2></div><div class="fact-list"><div><span>Empresa</span><strong>${esc(job.company?.commercialName)}</strong></div><div><span>Vacantes</span><strong>${esc(job.vacancies || 1)}</strong></div><div><span>Ruta / zona</span><strong>${esc(job.routeHint || 'Por confirmar')}</strong></div><div><span>Educación</span><strong>${esc(job.education || 'No especificada')}</strong></div><div><span>Idiomas</span><strong>${esc((job.languages || []).join(', ') || 'No especificado')}</strong></div></div></div><div class="panel"><div class="panel-title"><h2>Control de datos</h2></div><p class="muted">Al aplicar, la conversación queda en una sala cifrada. El CV se comparte por solicitud y se visualiza desde una cápsula temporal generada por el cliente.</p></div></aside>
      </div></section>`);
    } catch (err) { renderNotFound(err.message); }
  }

  function matchPanel(match) {
    return `<div class="match-panel"><div class="match-ring big"><strong>${match.score}%</strong><span>compatibilidad</span></div><div><h3>${esc(match.label)}</h3><p>${esc((match.reasons || []).join(' · ') || 'Actualiza tu perfil para mejorar recomendaciones.')}</p></div></div>`;
  }

  async function renderCandidatePanel() {
    if (!guard('candidate', '/acceso?tipo=candidate&modo=login')) return;
    const [profile, apps, shares, rooms, audit, proof, recommended] = await Promise.all([
      api('/api/profile'),
      api('/api/applications'),
      api('/api/shares'),
      api('/api/rooms'),
      api('/api/audit').catch(() => ({ audit: [] })),
      api('/api/vault/proof').catch(() => ({ proof: null })),
      api('/api/jobs?sort=match').catch(() => ({ jobs: [] }))
    ]);
    const candidate = profile.candidate;
    app.innerHTML = shell(`<section class="dashboard"><div class="container">
      <div class="dash-head"><div><span class="eyebrow green">Bóveda local del candidato</span><h1>Panel candidato</h1><p class="muted">Tu CV/imagen queda en tu navegador. Solo creas cápsulas cifradas temporales cuando autorizas a un visor.</p></div><a class="btn primary" data-nav href="/oportunidades">Buscar oportunidades</a></div>
      <div class="grid four"><div class="metric"><strong>${candidate.completeness}%</strong>Perfil<div class="progress"><span style="width:${candidate.completeness}%"></span></div></div><div class="metric"><strong>${shares.shares.length}</strong>Shares locales</div><div class="metric"><strong>${apps.applications.length}</strong>Aplicaciones</div><div class="metric"><strong>${rooms.rooms.length}</strong>Chats cifrados</div></div>
      ${quickNav([
        ['search-section', '🔎', 'Buscar'],
        ['profile-editor', '🧑', 'Mi perfil'],
        ['vault-section', '🔒', 'CV / bóveda'],
        ['recommended-section', '⭐', 'Recomendadas'],
        ['activity-section', '💬', 'Aplicaciones y chats']
      ])}
      <section class="panel section search-panel elevated" id="search-section"><div class="panel-title"><h2>Buscar oportunidades</h2><p>Disponible solo dentro del workspace autenticado.</p></div>${searchForm()}</section>
      <section class="panel section" id="profile-editor"><div class="panel-title"><h2>Identidad profesional</h2></div><div class="split reverse"><form class="form" data-form="candidate-profile"><div class="form-row"><label>Nombres<input name="firstName" value="${esc(candidate.firstName || '')}"></label><label>Apellidos<input name="lastName" value="${esc(candidate.lastName || '')}"></label></div><label>Titular profesional<input name="headline" value="${esc(candidate.headline || '')}"></label><div class="form-row"><label>Departamento<input name="department" value="${esc(candidate.department || '')}"></label><label>Municipio<input name="municipality" value="${esc(candidate.municipality || '')}"></label></div><div class="form-row"><label>Teléfono<input name="phone" value="${esc(candidate.phone || '')}"></label><label>Salario esperado<input name="salaryExpectation" type="number" value="${esc(candidate.salaryExpectation || '')}"></label></div><label>Disponibilidad<input name="availability" value="${esc(candidate.availability || '')}" placeholder="Inmediata, 15 días, etc."></label><label>Resumen<textarea name="summary">${esc(candidate.summary || '')}</textarea></label><label>Habilidades, separadas por coma<input name="skills" value="${esc((candidate.skills || []).join(', '))}"></label><button class="btn primary" type="submit">Guardar perfil</button></form><div class="security-cell"><strong>${esc(candidate.fullName)}</strong>${esc(candidate.headline || 'Completa tu perfil')}<br><br><span class="pill good">Datos de perfil operativo</span><p class="muted">El perfil puede tener metadata normal; los documentos sensibles usan la bóveda local cifrada.</p></div></div></section>
      <section class="panel section" id="vault-section"><div class="panel-title"><h2>CV / documentos locales</h2><span class="tag green">Fuente no se sube</span></div>${localVaultUploader()}<div style="margin-top:18px"><h3>Shares activos</h3><div class="share-list">${shares.shares.map(shareRow).join('') || '<div class="empty">Aún no has registrado documentos locales.</div>'}</div></div></section>
      <section class="panel section" id="recommended-section"><div class="panel-title"><h2>Oportunidades recomendadas</h2><p>Ranking por habilidades, ubicación y salario esperado.</p></div><div class="job-list compact">${(recommended.jobs || []).slice(0, 3).map(jobCard).join('') || '<div class="empty">Completa tu perfil para ver recomendaciones.</div>'}</div></section>
      <section class="section grid two" id="activity-section"><div class="panel"><div class="panel-title"><h2>Mis procesos</h2><p>Activos e historial finalizado.</p></div><div id="applications-live">${applicationsSections(apps.applications, 'candidate')}</div></div><div class="panel"><div class="panel-title"><h2>Chats de entrevista</h2><p>Cada sala se crea al pasar a entrevista y dura 1 hora.</p></div><div class="room-list">${rooms.rooms.map(roomRow).join('') || '<div class="empty">No hay salas todavía.</div>'}</div></div></section>
    </div></section>`);
    refreshShareRequests(shares.shares);
    focusAnchorFromHash();
    startApplicationsLivePoll('candidate', apps.applications);
  }

  function quickNav(items) {
    return `<nav class="quick-nav">${items.map(([id, icon, label]) => `<a href="#${id}"><span class="qn-icon">${icon}</span>${esc(label)}</a>`).join('')}</nav>`;
  }

  // La tabla de aplicaciones se renderiza una sola vez al cargar el panel;
  // si la otra parte (candidato o empresa) cambia algo mientras esta pestaña
  // sigue abierta —por ejemplo, el candidato autoriza el CV— antes esto se
  // quedaba mostrando el estado viejo ("esperando respuesta") hasta que se
  // recargaba la página a mano. Este sondeo silencioso revisa cada pocos
  // segundos y refresca SOLO la tabla de aplicaciones (no el resto del
  // panel) apenas detecta un cambio real.
  function appsFingerprint(applications) {
    return (applications || []).map((a) => `${a.id}:${a.status}:${a.roomId}:${a.completedAt}:${a.cvAccess?.status}:${a.cvAccess?.expiresAt}:${a.cvAccess?.viewedAt}:${Boolean(a.cvAccess?.wrappedCvKey)}:${Boolean(a.cvAccess?.envelopeReady)}:${a.cvAccess?.keyMismatch}`).join('|');
  }

  function startApplicationsLivePoll(scope, initialApplications) {
    if (!document.getElementById('applications-live')) return;
    let lastFingerprint = appsFingerprint(initialApplications);
    const tick = async () => {
      const container = document.getElementById('applications-live');
      if (!container) return; // se salió de este panel; S.timers ya lo va a limpiar
      try {
        const { applications } = await api('/api/applications');
        const fp = appsFingerprint(applications);
        if (fp !== lastFingerprint) {
          container.innerHTML = applicationsSections(applications, scope);
          toast(scope === 'candidate' ? 'Tus aplicaciones se actualizaron' : 'Una aplicación cambió: revisá el estado del CV', 'good');
        }
        lastFingerprint = fp;
      } catch { /* silencioso: se reintenta en el próximo tick */ }
    };
    const id = setInterval(tick, 4000);
    S.timers.push(id);
  }

  function focusAnchorFromHash() {
    const id = location.hash.replace('#', '');
    if (!id) return;
    requestAnimationFrame(() => {
      const el = document.getElementById(id);
      if (!el) return;
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      el.classList.add('anchor-flash');
      setTimeout(() => el.classList.remove('anchor-flash'), 1600);
    });
  }

  function localVaultUploader() {
    return `<div class="drop"><h3>Agregar CV a la bóveda local</h3><p class="muted">El navegador calcula SHA-256, genera llave AES-GCM y guarda el archivo en IndexedDB local. Al servidor solo se envía metadata.</p><input id="vault-file" type="file" accept="image/*,.pdf,.txt,.doc,.docx"><div class="form-row" style="margin-top:12px"><input id="vault-title" placeholder="Título para compartir, ej. CV Andrea Pérez"><select id="vault-ttl"><option value="10080" selected>Disponible 7 días</option><option value="1440">Disponible 24 horas</option><option value="60">Disponible 1 hora</option></select></div><div class="form-actions"><button class="btn primary" data-action="register-local-share">Guardar CV local</button><span class="help">Al aceptar una entrevista, el permiso del CV dura exactamente 3 días.</span></div></div>`;
  }

  function shareRow(s) {
    return `<div class="share-row" data-share-id="${esc(s.id)}"><h3>${esc(s.title)}</h3><p class="muted">${esc(s.fileName)} · ${formatBytes(s.fileSize)}</p><div class="trust-row"><span class="tag ${statusClass(s.status)}">${statusLabel(s.status)}</span><span class="tag green">Archivo fuente: nunca en el servidor</span></div><div class="row-actions"><button class="btn small ghost" data-action="copy-share" data-id="${esc(s.id)}">Copiar enlace privado</button><button class="btn small primary" data-action="load-requests" data-id="${esc(s.id)}">Ver solicitudes (${s.pendingRequests || 0})</button><button class="btn small danger" data-action="revoke-share" data-id="${esc(s.id)}">Revocar</button></div><div class="request-list" id="requests-${esc(s.id)}"></div></div>`;
  }

  async function refreshShareRequests(shares) {
    for (const s of shares || []) {
      if (s.pendingRequests > 0) loadRequests(s.id).catch(() => {});
    }
  }

  async function loadRequests(shareId) {
    const box = document.getElementById(`requests-${shareId}`);
    if (!box) return;
    const { requests } = await api(`/api/shares/${shareId}/requests`);
    box.innerHTML = requests.length ? requests.map((r) => `<div class="request-row"><strong>${esc(r.viewerName)}</strong> <span class="tag ${statusClass(r.status)}">${statusLabel(r.status)}</span><p class="muted">${esc(r.viewerEmail || '')} · ${esc(r.purpose || 'Sin propósito')}</p><div class="row-actions">${r.status !== 'served' ? `<button class="btn small green" data-action="serve-envelope" data-share-id="${esc(shareId)}" data-request-id="${esc(r.id)}">Autorizar y enviar cápsula cifrada</button>` : '<span class="tag green">Cápsula enviada</span>'}</div></div>`).join('') : '<div class="empty">Sin solicitudes pendientes.</div>';
  }

  function applicationsSections(items, scope) {
    const active = (items || []).filter((a) => !a.inHistory);
    const history = (items || []).filter((a) => a.inHistory).sort((a, b) => new Date(b.completedAt || b.updatedAt) - new Date(a.completedAt || a.updatedAt));
    return `<div class="application-section"><h3>Procesos activos</h3>${applicationsTable(active, scope, 'No hay procesos activos.')}</div>
      <div class="application-section history-section"><h3>Historial</h3>${applicationsTable(history, scope, 'Aún no hay procesos finalizados.')}</div>`;
  }

  function applicationsTable(items, scope, emptyText = 'Sin postulaciones.') {
    if (!items || !items.length) return `<div class="empty">${esc(emptyText)}</div>`;
    return `<div class="table-wrap"><table class="table"><thead><tr><th>Oferta</th><th>${scope === 'company' ? 'Candidato' : 'Empresa'}</th><th>Estado</th><th>CV</th><th>Chat</th><th>${items.some((a) => a.inHistory) ? 'Finalizado' : 'Acciones'}</th></tr></thead><tbody>${items.map((a) => `<tr><td>${esc(a.job?.title)}</td><td>${scope === 'company' ? esc(a.candidate?.fullName) : esc(a.company?.commercialName)}</td><td><span class="tag ${statusClass(a.status)}">${statusLabel(a.status)}</span></td><td>${cvAccessBadge(a)}</td><td>${a.roomId && !a.inHistory ? `<a class="link" data-nav href="/chat/${esc(a.roomId)}">Abrir sala</a>` : a.roomId ? '<span class="muted small">Sala finalizada</span>' : '—'}</td><td class="actions">${a.inHistory ? `<span class="muted small">${fmtDateTime(a.completedAt || a.updatedAt)}</span>` : applicationActions(a, scope)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  function cvAccessBadge(a) {
    const cv = a.cvAccess;
    if (!cv || cv.status === 'none') return '<span class="muted small">—</span>';
    if (cv.status === 'accepted') {
      // Bugfix: mostrar "esperando cápsula" cuando el candidato aceptó pero
      // el envelope todavía no llegó (o expiró). Antes esta franja de tiempo
      // aparecía como "Autorizado hasta ..." en verde, aunque la empresa no
      // podía ver nada.
      if (!cv.envelopeReady) return `<span class="tag orange">Autorizado · esperando cápsula</span>`;
      return `<span class="tag green">Autorizado hasta ${fmtDateTime(cv.expiresAt)}</span>`;
    }
    return `<span class="tag ${statusClass(cv.status)}">${statusLabel(cv.status)}</span>`;
  }

  function applicationActions(a, scope) {
    if (scope !== 'company') return candidateApplicationActions(a);
    if (a.status === 'applied') {
      return `<button class="btn small primary" data-action="app-status" data-id="${esc(a.id)}" data-status="review">Pasar a revisión</button><button class="btn small danger" data-action="app-status" data-id="${esc(a.id)}" data-status="rejected">Descartar</button>`;
    }
    const buttons = [];
    if (a.status === 'review') {
      buttons.push(`<button class="btn small ghost" data-action="view-application" data-id="${esc(a.id)}">Ver candidatura</button>`);
      buttons.push(`<button class="btn small primary" data-action="app-status" data-id="${esc(a.id)}" data-status="interview">Entrevista</button>`);
      buttons.push(`<button class="btn small danger" data-action="app-status" data-id="${esc(a.id)}" data-status="rejected">Descartar</button>`);
    }
    if (a.status === 'interview') {
      buttons.push(cvAccessCompanyControl(a));
      if (a.cvAccess?.status === 'accepted' && a.cvAccess?.viewedAt) buttons.push(`<button class="btn small green" data-action="app-status" data-id="${esc(a.id)}" data-status="hired">Contratar y finalizar</button>`);
      buttons.push(`<button class="btn small danger" data-action="app-status" data-id="${esc(a.id)}" data-status="rejected">Descartar</button>`);
    }
    return buttons.join('');
  }

  function cvAccessCompanyControl(a) {
    const cv = a.cvAccess;
    if (!cv || cv.status === 'none') return '';
    if (cv.status === 'no_share') return '<span class="tag red">El candidato no tiene CV registrado aún</span>';
    if (cv.status === 'requested') return '<span class="tag orange">Esperando respuesta del candidato</span>';
    if (cv.status === 'declined') return '<span class="tag red">El candidato no autorizó el CV</span>';
    if (cv.status === 'accepted') {
      // Bugfix: si el candidato aceptó pero el envelope no está disponible
      // (falló la entrega automática, o venció la cápsula temporal), no
      // ofrecemos "Ver CV autorizado" — se queda haciendo poll infinito sin
      // feedback. Le decimos a la empresa qué está pasando y qué acción
      // esperar del candidato.
      if (!cv.envelopeReady) {
        return `<span class="tag orange">Autorizado, esperando cápsula del candidato</span><p class="help" style="margin:4px 0 0">El candidato aceptó desde su panel, pero su navegador todavía no entregó la cápsula cifrada del CV. Pedile que abra su panel y toque "Reenviar CV a la empresa".</p>`;
      }
      if (cv.keyMismatch) {
        const whoChanged = cv.keyMismatchSide === 'candidate'
          ? 'La llave del candidato cambió desde que aceptó (entró desde otro navegador o dispositivo)'
          : 'Tu llave de este navegador cambió desde que se autorizó el CV';
        return `<span class="tag red" title="${esc(whoChanged)}">⚠ Llave desactualizada</span><p class="help" style="margin:4px 0 0">${esc(whoChanged)}. Pedile al candidato que toque "Reenviar CV" para renovarlo.</p>`;
      }
      return `<button class="btn small primary" data-action="cv-request-view" data-id="${esc(a.id)}">${cv.viewedAt ? 'Volver a ver CV' : 'Ver CV autorizado'}</button>`;
    }
    if (cv.status === 'expired' || cv.status === 'revoked') return `<span class="tag red">Vigencia vencida</span>`;
    return '';
  }

  function candidateApplicationActions(a) {
    const cv = a.cvAccess;
    const parts = [];
    if (cv && cv.status === 'requested') {
      parts.push(`<button class="btn small green" data-action="cv-access-accept" data-id="${esc(a.id)}">Aceptar mostrar CV</button>`);
      parts.push(`<button class="btn small danger" data-action="cv-access-decline" data-id="${esc(a.id)}">Rechazar</button>`);
    }
    if (cv && cv.status === 'accepted') {
      // Bugfix: antes solo destacábamos "Reenviar CV" cuando faltaba la llave
      // envuelta. También hay que destacarlo cuando la cápsula no llegó o
      // venció — si no, del lado de la empresa se ve el badge naranja
      // "esperando cápsula" y del lado del candidato no hay nada llamativo
      // que hacer.
      const needsRetry = !cv.wrappedCvKey || !cv.envelopeReady;
      parts.push(`<button class="btn small ${needsRetry ? 'primary' : 'ghost'}" data-action="retry-cv-key" data-id="${esc(a.id)}">Reenviar CV a la empresa</button>`);
      if (needsRetry) parts.push(`<span class="tag orange" style="margin-left:6px">La empresa aún no puede ver tu CV — usá "Reenviar CV"</span>`);
    }
    if (a.terminal) parts.push(`<span class="tag ${statusClass(a.status)}">Proceso finalizado</span>`);
    else if (!parts.length) parts.push('<span class="muted small">Esperando empresa</span>');
    return parts.join('');
  }

  function roomRow(r) {
    return `<div class="room-row"><h3>${esc(r.title)}</h3><p class="muted">${esc(r.company?.commercialName || '')} ${r.candidate ? '· ' + esc(r.candidate.fullName) : ''}</p><div class="trust-row"><span class="tag ${statusClass(r.status)}">${statusLabel(r.status)}</span><span class="tag blue">${r.messageCount} mensajes cifrados</span><span class="tag">Expira ${fmtDateTime(r.expiresAt)}</span></div><div class="row-actions">${r.status === 'active' ? `<a class="btn small primary" data-nav href="/chat/${esc(r.id)}">Abrir chat</a>` : '<span class="muted small">Chat no disponible</span>'}</div></div>`;
  }

  function openModal(html) {
    let root = document.getElementById('modal-root');
    if (!root) { root = document.createElement('div'); root.id = 'modal-root'; document.body.appendChild(root); }
    root.innerHTML = `<div class="modal-backdrop" data-action="close-modal"><div class="modal-card">${html}</div></div>`;
  }

  function closeModal() {
    const root = document.getElementById('modal-root');
    if (root) root.remove();
    for (const id of S.modalTimers) clearInterval(id);
    S.modalTimers = [];
  }

  async function showApplicationPreview(applicationId) {
    const { applications } = await api('/api/applications');
    const a = applications.find((x) => x.id === applicationId);
    if (!a) return toast('Aplicación no encontrada', 'bad');
    const c = a.candidate || {};
    openModal(`<div class="panel-title"><h2>Previsualización de candidatura</h2><button class="btn small ghost" data-action="close-modal">Cerrar</button></div>
      <div class="split reverse">
        <div><h3>${esc(c.fullName || 'Candidato')}</h3><p class="muted">${esc(c.headline || '')}</p>
          <div class="check-list soft">${(c.skills || []).map((s) => `<span>${esc(s)}</span>`).join('') || '<span>Sin habilidades registradas</span>'}</div>
          <p><strong>Propuesta enviada:</strong> ${esc(a.note || 'Sin nota adicional del candidato.')}</p>
          <p class="muted">Oferta: ${esc(a.job?.title || '')} · Perfil completo: ${esc(c.completeness ?? 0)}%</p>
        </div>
        <div class="security-cell"><span class="pill good">Vista breve</span><p class="muted">Solo se muestra metadata de perfil. El CV se solicita en la fase de entrevista y requiere autorización del candidato.</p></div>
      </div>
      <div class="form-actions"><button class="btn primary" data-action="app-status" data-id="${esc(a.id)}" data-status="interview">Pasar a entrevista</button><button class="btn danger" data-action="app-status" data-id="${esc(a.id)}" data-status="rejected">Descartar</button></div>`);
  }

  async function respondCvAccess(applicationId, decision) {
    let wrappedCvKey = null;
    if (decision === 'accept') {
      wrappedCvKey = await buildWrappedCvKey(applicationId);
    }
    const { application } = await api(`/api/applications/${applicationId}/cv-access`, { method: 'PATCH', body: { decision, wrappedCvKey } });
    if (decision === 'accept') {
      // Entregar la llave no alcanza: hace falta además cifrar y enviar el
      // propio archivo (la "cápsula"), o la empresa nunca tiene qué
      // descifrar. Antes este paso faltaba por completo — se mandaba la
      // llave pero jamás el contenido, así que la vista de la empresa se
      // quedaba esperando para siempre. Se hace todo en un solo clic acá.
      let delivered = false;
      let deliveryError = null;
      if (wrappedCvKey) {
        try { await deliverCvEnvelope(application); delivered = true; }
        catch (err) { deliveryError = err.message; }
      }
      if (delivered) toast('Aceptaste: tu CV quedó disponible para la empresa por 3 días', 'good');
      else if (deliveryError) toast(`Aceptaste, pero no se pudo entregar el archivo automáticamente: ${deliveryError}. Usá "Reenviar CV" en tu aplicación.`, 'bad');
      else toast('Aceptaste, pero no se pudo entregar el archivo automáticamente. Usá "Reenviar CV" en tu aplicación.', 'bad');
    } else {
      toast('Rechazaste la solicitud de CV', 'bad');
    }
    renderCandidatePanel();
    return application;
  }

  async function buildWrappedCvKey(applicationId) {
    if (S.insecureContext) throw new Error('este navegador no tiene cifrado disponible (falta HTTPS o localhost)');
    const { applications } = await api('/api/applications');
    const application = applications.find((a) => a.id === applicationId);
    const shareId = application?.cvAccess?.shareId;
    if (!shareId) throw new Error('sin CV activo');
    const fileRec = await idbGet('files', shareId);
    if (!fileRec?.file) throw new Error('este navegador no tiene el archivo local de ese CV; vuelve a guardarlo en tu bóveda');
    const keyRec = await idbGet('keys', shareId);
    if (!keyRec?.keyText) throw new Error('este navegador no tiene la llave local de ese documento');
    const companyPub = application.company?.publicKey;
    if (!companyPub) throw new Error('la empresa todavía no registra llave pública');
    return wrapKeyTextForPeer(companyPub, keyRec.keyText);
  }

  // Cifra el archivo local (guardado en este navegador al momento de subir
  // el CV) y lo entrega como cápsula ligada a la MISMA solicitud que se creó
  // automáticamente cuando la empresa pasó a "entrevista". La empresa no
  // necesita pedir nada aparte: solo hace falta que este navegador tenga el
  // archivo y su llave guardados localmente (igual que en la bóveda).
  async function deliverCvEnvelope(application) {
    if (S.insecureContext) throw new Error('este navegador no tiene cifrado disponible (falta HTTPS o localhost)');
    const shareId = application?.cvAccess?.shareId;
    const requestId = application?.cvAccess?.requestId;
    if (!shareId || !requestId) throw new Error('esta aplicación no tiene una solicitud de CV activa');
    const fileRec = await idbGet('files', shareId);
    const keyRec = await idbGet('keys', shareId);
    if (!fileRec?.file || !keyRec?.keyText) throw new Error('este navegador no tiene el archivo o la llave local de tu CV; volvé a subirlo desde "CV / bóveda"');
    const key = await importKeyUrl(keyRec.keyText);
    const fileBytes = new Uint8Array(await fileRec.file.arrayBuffer());
    const encrypted = await encryptBytes(key, fileBytes);
    await api(`/api/shares/${shareId}/envelopes`, {
      method: 'POST',
      body: {
        requestId,
        alg: 'AES-GCM-256',
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        keyFingerprint: await keyFingerprint(key),
        contentType: fileRec.mimeType || 'application/octet-stream',
        ttlMinutes: 60 * 24 * 3
      }
    });
  }

  // Si el candidato aceptó antes de que la empresa tuviera su llave pública
  // lista, o si la cápsula ya venció (vigencia corta por seguridad) y la
  // empresa quiere ver el CV de nuevo dentro de la ventana de 3 días, este
  // botón reintenta ambos pasos —llave y archivo— sin repetir la aceptación.
  async function retryCvKeyDelivery(applicationId) {
    try {
      const { applications } = await api('/api/applications');
      const application = applications.find((a) => a.id === applicationId);
      const wrappedCvKey = await buildWrappedCvKey(applicationId);
      if (!wrappedCvKey) throw new Error('la empresa aún no tiene llave pública');
      await api(`/api/applications/${applicationId}/cv-key-wrap`, { method: 'PATCH', body: { wrappedCvKey } });
      await deliverCvEnvelope({ ...application, cvAccess: { ...application.cvAccess, wrappedCvKey } });
      toast('CV reenviado a la empresa', 'good');
    } catch (err) { toast(`No se pudo reenviar el CV: ${err.message}`, 'bad'); }
    renderCandidatePanel();
  }

  async function requestCvView(applicationId) {
    const { request, shareId, wrappedCvKey, candidatePublicKey } = await api(`/api/applications/${applicationId}/cv-view`, { method: 'POST', body: {} });
    openModal(`<div class="panel-title"><h2>CV protegido</h2><button class="btn small ghost" data-action="close-modal">Cerrar</button></div>
      <div class="secure-view protected-surface" id="app-secure-view"><div class="doc-placeholder"><h2>Cargando cápsula cifrada…</h2><p class="muted">El candidato ya autorizó este acceso. Si no carga en unos segundos, pedile que toque "Reenviar CV" desde su panel.</p></div><div class="watermark"></div></div>
      <p class="help">Las capturas de pantalla están desactivadas dentro de este visor. El acceso vence a los 3 días de aceptado.</p>`);
    if (S.insecureContext) {
      showSecureViewError('Este navegador no tiene cifrado disponible (falta HTTPS o localhost). No se puede descifrar el CV aquí — probá desde una URL con HTTPS real.');
      return;
    }
    let rawKeyText = null;
    try {
      rawKeyText = await unwrapKeyTextFromPeer(candidatePublicKey, wrappedCvKey);
    } catch (err) {
      showSecureViewError(`No se pudo descifrar la llave del CV: ${err.message}`);
      return;
    }
    if (!rawKeyText) {
      showSecureViewError('No se pudo descifrar la llave del CV con este navegador. Puede que la llave pública registrada haya cambiado — pedile al candidato que toque "Reenviar CV".');
      return;
    }
    const key = await importKeyUrl(rawKeyText);
    pollApplicationEnvelope(shareId, request.id, key);
  }

  function showSecureViewError(message) {
    const view = document.getElementById('app-secure-view');
    if (view) view.innerHTML = `<div class="doc-placeholder"><h2>No se pudo mostrar el CV</h2><p class="muted">${esc(message)}</p></div>`;
    toast(message, 'bad');
    for (const id of S.modalTimers) clearInterval(id);
    S.modalTimers = [];
  }

  function pollApplicationEnvelope(shareId, requestId, key) {
    let attempts = 0;
    const tick = async () => {
      attempts += 1;
      let data;
      try {
        data = await api(`/api/shares/${shareId}/envelopes/${requestId}`);
      } catch (err) {
        // Error de red al consultar si ya llegó la cápsula: puede ser algo
        // pasajero, seguimos reintentando hasta el límite de intentos.
        if (attempts >= 5) showSecureViewError(`No se pudo consultar la cápsula cifrada: ${err.message}`);
        return;
      }
      if (data.pending) {
        if (attempts === 5) {
          const view = document.getElementById('app-secure-view');
          if (view) view.querySelector('h2').textContent = 'Sin respuesta todavía';
          if (view) view.querySelector('p').textContent = 'La cápsula puede haber vencido. Pedile al candidato que toque "Reenviar CV" en su panel de aplicaciones.';
        }
        return;
      }
      // A partir de acá SÍ hay una cápsula real del servidor. Si descifrarla
      // falla, reintentar no va a arreglar nada (los mismos bytes van a
      // fallar siempre con esta llave) — hay que avisar y parar, no
      // quedarse reintentando en silencio como pasaba antes.
      const env = data.envelope;
      let bytes;
      try {
        bytes = await decryptBytes(key, env.iv, env.ciphertext);
      } catch (err) {
        showSecureViewError(`La cápsula llegó pero no se pudo descifrar con esta llave (${err.name || 'error'}). Esto suele pasar si cambiaste de navegador/dispositivo o se borraron los datos del sitio desde que se autorizó el CV. Pedile al candidato que toque "Reenviar CV" para generar una cápsula nueva con tu llave actual.`);
        return;
      }
      const blob = new Blob([bytes], { type: env.contentType || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const view = document.getElementById('app-secure-view');
      if (!view) return;
      const wm = `<div class="watermark">${esc(S.user?.name || 'Visor')} · ${new Date().toLocaleString()}</div>`;
      if ((env.contentType || '').startsWith('image/')) view.innerHTML = `<img src="${url}" alt="CV cifrado descifrado localmente">${wm}`;
      else if ((env.contentType || '').includes('pdf')) view.innerHTML = `<iframe src="${url}" title="CV cifrado descifrado localmente"></iframe>${wm}`;
      else view.innerHTML = `<div class="doc-placeholder"><h2>Cápsula descifrada</h2><p>${esc(env.fileName || 'documento')}</p></div>${wm}`;
      applyPrivacyGuards(view);
      for (const id of S.modalTimers) clearInterval(id);
      S.modalTimers = [];
    };
    tick();
    const id = setInterval(tick, 3000);
    S.modalTimers.push(id);
  }

  function applyPrivacyGuards(el) {
    if (!el || el.dataset.guarded) return;
    el.dataset.guarded = '1';
    el.addEventListener('contextmenu', (e) => e.preventDefault());
    el.setAttribute('draggable', 'false');
    const setBlur = (blurred) => el.classList.toggle('privacy-hidden', blurred);
    window.addEventListener('blur', () => {
      setTimeout(() => {
        if (!el.isConnected) return;
        const focused = document.activeElement;
        const usingEmbeddedViewer = focused?.tagName === 'IFRAME' && el.contains(focused);
        setBlur(!usingEmbeddedViewer);
      }, 0);
    });
    window.addEventListener('focus', () => setBlur(false));
    document.addEventListener('visibilitychange', () => setBlur(document.hidden));
    window.addEventListener('keyup', (e) => {
      if (e.key === 'PrintScreen') {
        setBlur(true);
        toast('Las capturas de pantalla no están permitidas en este contenido', 'bad');
        setTimeout(() => setBlur(false), 2500);
      }
    });
  }
  async function renderCompanyPanel() {
    if (!guard('company', '/acceso?tipo=company&modo=login')) return;
    const [profile, apps, rooms, jobs, audit, proof] = await Promise.all([
      api('/api/profile'),
      api('/api/applications'),
      api('/api/rooms'),
      api('/api/company/jobs'),
      api('/api/audit').catch(() => ({ audit: [] })),
      api('/api/vault/proof').catch(() => ({ proof: null }))
    ]);
    const company = profile.company;
    app.innerHTML = shell(`<section class="dashboard"><div class="container">
      <div class="dash-head"><div><span class="eyebrow green">Panel empresa</span><h1>${esc(company.commercialName)}</h1><p class="muted">Gestiona aplicaciones y chats cifrados. No hay botones de admin ni de candidato.</p></div><a class="btn primary" data-nav href="/oportunidades">Ver mercado</a></div>
      <div class="grid four"><div class="metric"><strong>${company.completeness}%</strong>Perfil empresa<div class="progress"><span style="width:${company.completeness}%"></span></div></div><div class="metric"><strong>${jobs.jobs.length}</strong>Ofertas</div><div class="metric"><strong>${apps.applications.length}</strong>Aplicaciones</div><div class="metric"><strong>${proof.proof?.sourceFileBytesStored ?? 0}</strong>bytes fuente servidor</div></div>
      ${quickNav([
        ['verification-section', '✅', 'Verificación'],
        ['profile-editor', '🏢', 'Mi perfil'],
        ['activity-section', '💬', 'Aplicaciones y chats'],
        ['jobs-section', '📋', 'Ofertas']
      ])}
      <section class="panel section" id="verification-section"><div class="panel-title"><h2>Estado de verificación</h2></div><div class="trust-row big"><span class="tag ${verificationClass(company.verification?.status)}">${verificationLabel(company.verification?.status)}</span><span class="tag ${companyStatusClass(company.status)}">Cuenta ${companyStatusLabel(company.status).toLowerCase()}</span></div>${company.verification?.status === 'rejected' ? `<p class="muted">Motivo del operador: ${esc(company.verification.notes || 'Sin detalle')}</p>` : ''}${company.status === 'suspended' ? '<p class="muted">Tu cuenta fue suspendida por el administrador. No puedes publicar nuevas ofertas ni recibir aplicaciones hasta que se reactive.</p>' : '<p class="muted">La verificación la otorga el operador técnico desde el panel administrativo tras validar documentación legal.</p>'}</section>
      <section class="panel section" id="profile-editor"><div class="panel-title"><h2>Perfil institucional</h2></div><div class="split reverse"><form class="form" data-form="company-profile"><label>Nombre comercial<input name="commercialName" value="${esc(company.commercialName || '')}"></label><label>Razón social<input name="legalName" value="${esc(company.legalName || '')}"></label><div class="form-row"><label>Sector<input name="sector" value="${esc(company.sector || '')}"></label><label>Tamaño<input name="size" value="${esc(company.size || '')}"></label></div><div class="form-row"><label>Departamento<input name="department" value="${esc(company.department || '')}"></label><label>Municipio<input name="municipality" value="${esc(company.municipality || '')}"></label></div><div class="form-row"><label>Contacto<input name="contactName" value="${esc(company.contactName || '')}"></label><label>Cargo contacto<input name="contactRole" value="${esc(company.contactRole || '')}"></label></div><div class="form-row"><label>Teléfono<input name="phone" value="${esc(company.phone || '')}"></label><label>Sitio web<input name="website" value="${esc(company.website || '')}"></label></div><label>Perfil de riesgo / control de datos<input name="riskProfile" value="${esc(company.riskProfile || '')}" placeholder="Alto control de datos"></label><label>Descripción<textarea name="description">${esc(company.description || '')}</textarea></label><button class="btn primary" type="submit">Guardar empresa</button></form><div class="security-cell"><strong>${esc(company.logoText)}</strong>${esc(company.riskProfile || 'Control de datos')}<br><br><span class="pill good">Visor de CV por solicitud</span><p class="muted">La empresa solicita vista; el candidato autoriza desde su bóveda local. El servidor no guarda el archivo fuente.</p></div></div></section>
      <section class="section grid two" id="activity-section"><div class="panel"><div class="panel-title"><h2>Procesos de contratación</h2><p>Postulaciones activas e historial finalizado.</p></div><div id="applications-live">${applicationsSections(apps.applications, 'company')}</div></div><div class="panel"><div class="panel-title"><h2>Chats de entrevista</h2><p>Las salas nacen en la fase de entrevista y vencen en 1 hora.</p></div><div class="room-list">${rooms.rooms.map(roomRow).join('') || '<div class="empty">Sin salas.</div>'}</div></div></section>
      <section class="section grid two" id="jobs-section"><div class="panel"><div class="panel-title"><h2>Publicar oportunidad privada</h2></div>${companyJobForm()}</div><div class="panel"><div class="panel-title"><h2>Mis oportunidades</h2></div>${companyJobsTable(jobs.jobs)}</div></section>
    </div></section>`);
    focusAnchorFromHash();
    startApplicationsLivePoll('company', apps.applications);
  }

  function companyJobForm() {
    return `<form class="form" data-form="company-job">
      <label>Cargo solicitado<input name="title" placeholder="Ej. Analista de cumplimiento KYC" required></label>
      <div class="form-row"><label>Área<input name="area" placeholder="Banca | Servicios Financieros" required></label><label>Nivel<select name="seniority"><option>Junior</option><option>Semi senior</option><option>Senior</option><option>Coordinación</option><option>Gerencia</option></select></label></div>
      <div class="form-row"><label>Modalidad<select name="modality" required><option>Presencial</option><option>Híbrido</option><option>Remoto</option></select></label><label>Tipo de contrato<select name="contractType"><option>Tiempo completo</option><option>Servicios profesionales</option><option>Turnos rotativos</option><option>Temporal</option></select></label></div>
      <div class="form-row"><label>Departamento<input name="department" value="San Salvador" required></label><label>Municipio<input name="municipality" value="San Salvador" required></label></div>
      <div class="form-row"><label>Salario mínimo<input name="salaryMin" type="number" placeholder="900"></label><label>Salario máximo<input name="salaryMax" type="number" placeholder="1500"></label></div>
      <div class="form-row"><label>Vacantes<input name="vacancies" type="number" value="1"></label><label>Nivel de privacidad<select name="privacyLevel"><option>Alta</option><option>Crítica</option><option>Media</option></select></label></div>
      <label>Horario<input name="schedule" placeholder="Lunes a viernes, turnos, flexible..."></label>
      <label>Zona / rutas / ubicación<input name="routeHint" placeholder="Ej. Centro financiero, rutas 30B / 52"></label>
      <label>Descripción<textarea name="description" required placeholder="Responsabilidades, contexto del proceso, equipo..."></textarea></label>
      <label>Requisitos, uno por línea<textarea name="requirements" placeholder="Excel avanzado\nKYC\nComunicación ejecutiva"></textarea></label>
      <label>Beneficios, separados por coma o línea<textarea name="benefits" placeholder="Seguro médico, bonos, home office parcial"></textarea></label>
      <label>Etiquetas<input name="tags" placeholder="Riesgo, Banco, Auditoría"></label>
      <button class="btn primary" type="submit">Publicar oportunidad privada</button><p class="help">La oferta crea flujo de aplicación con sala cifrada; los documentos sensibles se comparten por cápsula temporal.</p>
    </form>`;
  }

  function companyJobsTable(items) {
    if (!items || !items.length) return '<div class="empty">Aún no tienes oportunidades.</div>';
    return `<table class="table"><thead><tr><th>Oferta</th><th>Estado</th><th>Salario</th><th>Expira</th></tr></thead><tbody>${items.map((j) => `<tr><td><a class="link" data-nav href="/jobs/${esc(j.id)}">${esc(j.title)}</a></td><td><span class="tag ${jobStatusClass(j.status)}">${jobStatusLabel(j.status)}</span></td><td>${money(j.salaryMin)} - ${money(j.salaryMax)}</td><td>${fmtDate(j.expiresAt)}</td></tr>`).join('')}</tbody></table>`;
  }

  async function renderOperatorPanel() {
    if (!guard('operator', '/operador')) return;
    const [data, usersOut, companiesOut, jobsOut] = await Promise.all([
      api('/api/operator/overview'),
      api('/api/operator/users'),
      api('/api/operator/companies'),
      api('/api/operator/jobs')
    ]);
    app.innerHTML = shell(`<section class="dashboard"><div class="container">
      <div class="dash-head"><div><span class="eyebrow green">Operador técnico</span><h1>Consola de relay, auditoría y administración</h1><p class="muted">Este panel demuestra el modelo de relay ciego y permite administrar usuarios, empresas (verificación/suspensión) y ofertas (moderación), todo cargado desde la base de datos precargada del proyecto. Nunca ve binarios fuente ni mensajes en claro.</p></div><a class="btn ghost" data-nav href="/">Volver</a></div>
      <div class="grid four">${Object.entries(data.counters).map(([k, v]) => `<div class="metric"><strong>${v}</strong>${esc(k)}</div>`).join('')}</div>
      <section class="panel section"><div class="panel-title"><h2>Usuarios registrados en la base de datos</h2><p>Cargados directamente de la base de datos precargada: cada fila es una cuenta real, no un dato de ejemplo generado en memoria.</p></div><div class="admin-table-wrap">${operatorUsersTable(usersOut.users)}</div></section>
      <section class="panel section"><div class="panel-title"><h2>Empresas · verificación y estado</h2><p>Aprobar, rechazar o suspender empresas afecta de inmediato la visibilidad de sus ofertas y su capacidad de operar.</p></div><div class="admin-table-wrap">${operatorCompaniesTable(companiesOut.companies)}</div></section>
      <section class="panel section"><div class="panel-title"><h2>Ofertas · moderación</h2><p>Suspender una oferta la retira inmediatamente del buscador de candidatos.</p></div><div class="admin-table-wrap">${operatorJobsTable(jobsOut.jobs)}</div></section>
      <section class="section grid two"><div class="panel"><div class="panel-title"><h2>Shares locales registrados</h2></div><div class="share-list">${data.shares.map((s) => `<div class="share-row"><strong>${esc(s.title)}</strong><p class="muted">${esc(s.fileName)} · ${statusLabel(s.status)}</p></div>`).join('') || '<div class="empty">Sin shares.</div>'}</div></div><div class="panel"><div class="panel-title"><h2>Salas privadas</h2></div><div class="room-list">${data.rooms.map(roomRow).join('') || '<div class="empty">Sin salas.</div>'}</div></div></section>
    </div></section>`);
  }

  function operatorUsersTable(users) {
    if (!users || !users.length) return '<div class="empty">Sin usuarios en la base de datos.</div>';
    const roleLabel = (r) => ({ candidate: 'Candidato', company: 'Empresa', operator: 'Operador' }[r] || r);
    return `<table class="table"><thead><tr><th>Correo</th><th>Rol</th><th>Nombre / Empresa</th><th>Estado de cuenta</th><th>Acciones</th></tr></thead><tbody>${users.map((u) => `
      <tr data-user-row="${esc(u.id)}">
        <td><strong>${esc(u.email)}</strong></td>
        <td>${esc(roleLabel(u.role))}</td>
        <td>${esc(u.linkedName || '—')}</td>
        <td><span class="tag ${companyStatusClass(u.status)}">${companyStatusLabel(u.status)}</span></td>
        <td class="actions">${u.role === 'operator' ? '<span class="muted small">No aplica</span>' : `<button class="btn small ${u.status === 'suspended' ? 'primary' : 'danger'}" data-action="toggle-user-status" data-id="${esc(u.id)}" data-next="${u.status === 'suspended' ? 'active' : 'suspended'}">${u.status === 'suspended' ? 'Reactivar' : 'Suspender'}</button>`}</td>
      </tr>`).join('')}</tbody></table>`;
  }

  function operatorCompaniesTable(companies) {
    if (!companies || !companies.length) return '<div class="empty">Sin empresas registradas.</div>';
    return `<table class="table"><thead><tr><th>Empresa</th><th>Verificación</th><th>Cuenta</th><th>Ofertas</th><th>Aplicaciones</th><th>Acciones</th></tr></thead><tbody>${companies.map((c) => `
      <tr data-company-row="${esc(c.id)}">
        <td><strong>${esc(c.commercialName)}</strong><br><span class="muted small">${esc(c.ownerEmail || 'Sin cuenta propietaria')}</span></td>
        <td><span class="tag ${verificationClass(c.verification.status)}">${verificationLabel(c.verification.status)}</span>${c.verification.notes ? `<br><span class="muted small">${esc(c.verification.notes)}</span>` : ''}</td>
        <td><span class="tag ${companyStatusClass(c.status)}">${companyStatusLabel(c.status)}</span></td>
        <td>${c.jobsActive}/${c.jobsTotal}</td>
        <td>${c.applicationsTotal}</td>
        <td class="actions">
          <div class="row-actions">
            ${c.verification.status !== 'verified' ? `<button class="btn small green" data-action="verify-company" data-id="${esc(c.id)}">Verificar</button>` : ''}
            ${c.verification.status !== 'rejected' ? `<button class="btn small danger" data-action="reject-company" data-id="${esc(c.id)}">Rechazar</button>` : ''}
            ${c.verification.status !== 'pending' ? `<button class="btn small ghost" data-action="reset-company-verification" data-id="${esc(c.id)}">Marcar pendiente</button>` : ''}
            <button class="btn small ${c.status === 'suspended' ? 'primary' : 'danger'}" data-action="toggle-company-status" data-id="${esc(c.id)}" data-next="${c.status === 'suspended' ? 'active' : 'suspended'}">${c.status === 'suspended' ? 'Reactivar' : 'Suspender'}</button>
          </div>
        </td>
      </tr>`).join('')}</tbody></table>`;
  }

  function operatorJobsTable(jobs) {
    if (!jobs || !jobs.length) return '<div class="empty">Sin ofertas registradas.</div>';
    return `<table class="table"><thead><tr><th>Oferta</th><th>Empresa</th><th>Estado</th><th>Aplicaciones</th><th>Acciones</th></tr></thead><tbody>${jobs.slice(0, 60).map((j) => `
      <tr data-job-row="${esc(j.id)}">
        <td><a class="link" data-nav href="/jobs/${esc(j.id)}">${esc(j.title)}</a></td>
        <td>${esc(j.company?.commercialName || '—')}${j.company?.verified ? ' <span class="tag green small">✔</span>' : ''}</td>
        <td><span class="tag ${jobStatusClass(j.status)}">${jobStatusLabel(j.status)}</span></td>
        <td>${j.applicationsTotal}</td>
        <td class="actions"><button class="btn small ${j.status === 'suspended' ? 'primary' : 'danger'}" data-action="toggle-job-status" data-id="${esc(j.id)}" data-next="${j.status === 'suspended' ? 'active' : 'suspended'}">${j.status === 'suspended' ? 'Reactivar' : 'Suspender'}</button></td>
      </tr>`).join('')}</tbody></table>`;
  }

  async function renderChat(roomId) {
    if (!S.user || !['candidate', 'company', 'operator'].includes(S.user.role)) return navigate('/acceso');
    try {
      const { room, messages } = await api(`/api/rooms/${roomId}`);
      let key = await resolveRoomKey(room);
      const hasKey = Boolean(key);
      const sessionState = roomSessionState(room);
      app.innerHTML = shell(`<section class="dashboard"><div class="container chat-layout">
        <aside class="side-stack"><div class="panel"><div class="panel-title"><h2>Sala privada</h2></div><h3>${esc(room.title)}</h3><p class="muted">${esc(room.company?.commercialName || '')} ${room.candidate ? '· ' + esc(room.candidate.fullName) : ''}</p><div class="trust-row"><span class="tag ${statusClass(room.status)}">${statusLabel(room.status)}</span><span class="tag blue">SSE en vivo</span><span class="tag">Expira ${fmtDateTime(room.expiresAt)}</span></div><div class="row-actions"><button class="btn small ghost" data-action="copy-chat-link" data-id="${esc(room.id)}">Copiar enlace privado</button>${!hasKey && S.user?.role !== 'operator' ? `<button class="btn small primary" data-action="generate-chat-key" data-id="${esc(room.id)}">Generar llave local</button>` : ''}</div></div><div class="panel"><div class="panel-title"><h2>Llave de sesión</h2></div><div class="trust-row"><span class="tag ${sessionState.tagClass}">${esc(sessionState.label)}</span><span class="tag">Rotación automática cada ${room.sessionKeyTtlMinutes} min</span></div><p class="help">${hasKey ? 'Establecida automáticamente entre este navegador y el de la otra parte mediante ECDH; nunca pasa por el servidor.' : 'Esta parte todavía no registra una llave pública; abre el chat desde ese lado o usa el enlace completo que te compartieron.'}</p></div><div class="panel"><div class="panel-title"><h2>Cifrado de la sala</h2></div>${hasKey ? '<p class="help">Los mensajes se cifran en tu navegador antes de salir. El servidor solo transporta el mensaje cifrado y nunca tiene forma de leerlo.</p>' : '<div class="key-warning">Falta llave local. Podés ver la sala, pero no descifrar ni enviar mensajes todavía.</div>'}</div></aside>
        <section class="chat-box protected-surface" id="chat-box"><div class="chat-head"><div><strong>${esc(room.title)}</strong><br><span class="status-dot">en vivo</span></div><span class="tag green">AES-GCM</span></div><div class="messages" id="messages">${await renderMessages(messages, key)}</div>${S.user.role === 'operator' ? '<div class="composer"><span class="muted">Operador solo lectura.</span></div>' : `<form class="composer" data-form="chat-message" data-room-id="${esc(room.id)}"><input name="message" placeholder="Escribe un mensaje; se cifrará antes de salir del navegador" ${hasKey ? '' : 'disabled'}><button class="btn primary" type="submit" ${hasKey ? '' : 'disabled'}>Enviar cifrado</button></form>`}</section>
      </div></section>`);
      applyPrivacyGuards(document.getElementById('chat-box'));
      connectRoomStream(room.id, key);
      if (S.user.role !== 'operator') {
        const tick = () => maintainRoomKeyRotation(room.id).catch(() => {});
        const id = setInterval(tick, 20000);
        S.timers.push(id);
        tick();
      }
    } catch (err) {
      renderNotFound(err.message);
    }
  }

  function roomSessionState(room) {
    const active = new Date(room.sessionKeyExpiresAt) > new Date();
    return active
      ? { label: `Vigente hasta ${new Date(room.sessionKeyExpiresAt).toLocaleTimeString()}`, tagClass: 'green' }
      : { label: 'Vencida · rotando automáticamente', tagClass: 'orange' };
  }

  function peerPublicKeyFor(room) {
    if (!S.user) return null;
    if (S.user.role === 'candidate') return room.company?.publicKey || null;
    if (S.user.role === 'company') return room.candidate?.publicKey || null;
    return null;
  }

  // Intenta obtener la llave AES de la sala en este orden: (1) link/caché manual
  // con #key, (2) descifrado automático vía ECDH del wrappedKey del epoch actual.
  async function resolveRoomKey(room) {
    const manual = await getChatKeyFromHash(room.id);
    if (manual) return manual;
    const epoch = room.epochs[room.epochs.length - 1];
    if (!epoch?.wrappedKey) return null;
    const peerPub = peerPublicKeyFor(room);
    if (!peerPub) return null;
    const rawKeyText = await unwrapKeyTextFromPeer(peerPub, epoch.wrappedKey);
    if (!rawKeyText) return null;
    const key = await importKeyUrl(rawKeyText);
    S.chatKeys.set(room.id, key);
    idbPut('roomKeys', { id: room.id, keyText: rawKeyText, savedAt: new Date().toISOString() }).catch(() => {});
    return key;
  }

  // Rotación automática: si la llave de sesión venció, cualquiera de las dos
  // partes que tenga el navegador abierto genera una llave nueva, la envuelve
  // con ECDH para la otra parte y la sube; nadie tiene que hacerlo a mano.
  async function maintainRoomKeyRotation(roomId) {
    if (!S.user || S.user.role === 'operator') return;
    const { room } = await api(`/api/rooms/${roomId}`);
    if (new Date(room.sessionKeyExpiresAt) > new Date()) return;
    const peerPub = peerPublicKeyFor(room);
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const fp = await keyFingerprint(key);
    const keyText = await exportKeyUrl(key);
    const wrappedSessionKey = peerPub ? await wrapKeyTextForPeer(peerPub, keyText) : null;
    const { rotated, room: updated } = await api(`/api/rooms/${roomId}/rotate-key`, { method: 'POST', body: { keyFingerprint: fp, wrappedSessionKey } });
    if (!rotated) return;
    S.chatKeys.set(roomId, key);
    idbPut('roomKeys', { id: roomId, keyText, savedAt: new Date().toISOString() }).catch(() => {});
    const badge = document.querySelector('.trust-row .tag.orange');
    if (badge && document.getElementById('chat-box')) toast('Llave de la sala rotada automáticamente (vigencia de 1 hora)', 'good');
    if (document.getElementById('chat-box')) renderChat(roomId);
  }

  async function renderMessages(messages, key) {
    if (!messages || !messages.length) return '<div class="empty">Sin mensajes. El primer mensaje se cifrará localmente.</div>';
    const parts = [];
    for (const m of messages) parts.push(await messageBubble(m, key));
    return parts.join('');
  }

  async function messageBubble(m, key) {
    const mine = S.user && m.senderUserId === S.user.id;
    if (m.kind === 'cv-key-delivery') {
      let label = '🔐 Acceso temporal al CV compartido (cifrado)';
      if (key) {
        try {
          const rawKeyText = await decryptString(key, m.iv, m.ciphertext);
          if (m.shareId) await idbPut('receivedKeys', { id: m.shareId, keyText: rawKeyText, receivedAt: new Date().toISOString() });
          label = '🔐 Recibiste acceso temporal para ver el CV · llave guardada localmente en este navegador';
        } catch { label = '🔐 Cápsula de acceso a CV (no se pudo descifrar con esta llave local)'; }
      }
      return `<div class="bubble system" data-message-id="${esc(m.id)}"><div>${esc(label)}</div><div class="meta">${esc(m.senderRole)} · ${fmtTime(m.createdAt)}</div></div>`;
    }
    let text = '[Mensaje cifrado — abrí este chat con el enlace completo para leerlo]';
    if (key) {
      try { text = await decryptString(key, m.iv, m.ciphertext); } catch { text = '[no se pudo descifrar con esta llave]'; }
    }
    return `<div class="bubble ${mine ? 'me' : ''}" data-message-id="${esc(m.id)}"><div>${esc(text)}</div><div class="meta">${esc(m.senderRole)} · ${fmtTime(m.createdAt)}</div></div>`;
  }

  function connectRoomStream(roomId, key) {
    if (!window.EventSource) return;
    const es = new EventSource(`/api/rooms/${roomId}/events`);
    S.eventSource = es;
    es.addEventListener('message', async (event) => {
      try {
        const data = JSON.parse(event.data);
        const box = document.getElementById('messages');
        if (!box || !data.message) return;
        if (box.querySelector(`[data-message-id="${CSS.escape(data.message.id)}"]`)) return;
        if (box.querySelector('.empty')) box.innerHTML = '';
        box.insertAdjacentHTML('beforeend', await messageBubble(data.message, key));
        box.scrollTop = box.scrollHeight;
      } catch { /* noop */ }
    });
  }
  async function renderShareViewer(shareId) {
    try {
      const { share } = await api(`/api/shares/${shareId}`);
      const key = await getShareKeyFromHash(shareId);
      app.innerHTML = shell(`<section class="share-viewer container"><div class="viewer-card">
        <div class="dash-head"><div><span class="eyebrow green">Visor temporal</span><h1>${esc(share.title)}</h1><p class="muted">${esc(share.fileName)} · ${formatBytes(share.fileSize)} · fuente en servidor: ${share.serverStoredSourceBytes} bytes</p></div><span class="tag ${statusClass(share.status)}">${statusLabel(share.status)}</span></div>
        <div class="viewer-grid"><div><div class="secure-view protected-surface" id="secure-view"><div class="doc-placeholder"><h2>Esperando autorización del dueño del binario</h2><p class="muted">El candidato debe estar conectado y enviar una cápsula cifrada temporal desde su navegador. El servidor no tiene el archivo fuente.</p></div><div class="watermark"></div></div></div>
        <aside class="side-stack"><div class="panel flat"><div class="panel-title"><h2>Acceso</h2></div>${key ? `<span class="tag green">Llave local detectada</span>` : `<div class="key-warning">Falta la llave del enlace. Sin ella no se puede ver el documento.</div>`}<form data-form="request-share" data-share-id="${esc(share.id)}"><label>Tu nombre<input name="viewerName" placeholder="Reclutador / banco / visor" required></label><label>Correo<input name="viewerEmail" type="email"></label><label>Propósito<input name="purpose" placeholder="Revisión de CV para proceso X"></label><button class="btn primary block" type="submit">Solicitar vista cifrada</button></form><div id="request-status"></div></div><div class="panel flat"><div class="panel-title"><h2>Cómo funciona</h2></div><p class="help">El documento nunca se sube al servidor. Quien lo compartió autoriza tu vista desde su propio navegador, y solo queda disponible por tiempo limitado.</p></div></aside></div>
      </div></section>`);
      applyPrivacyGuards(document.getElementById('secure-view'));
    } catch (err) {
      renderNotFound(err.message);
    }
  }

  async function renderShort(code) {
    try {
      const { target } = await api(`/api/short/${code}`);
      const hash = location.hash || '';
      history.replaceState(null, '', `${target}${hash}`);
      route();
    } catch (err) {
      renderNotFound('Link corto no disponible o expirado.');
    }
  }

  function renderNotFound(msg = 'Página no encontrada') {
    app.innerHTML = shell(`<section class="section"><div class="container panel"><h1>${esc(msg)}</h1><p class="muted">Verifica el enlace o vuelve al inicio.</p><a class="btn primary" data-nav href="/">Inicio</a></div></section>`);
  }

  function guard(role, redirect) {
    if (!S.user || S.user.role !== role) {
      navigate(redirect);
      return false;
    }
    return true;
  }

  async function onClick(e) {
    const nav = e.target.closest('[data-nav]');
    if (nav) {
      e.preventDefault();
      const href = nav.getAttribute('href');
      if (href.includes('#') && href.startsWith('/#')) {
        navigate('/');
        setTimeout(() => document.getElementById(href.slice(2))?.scrollIntoView(), 60);
      } else navigate(href);
      return;
    }

    const actionEl = e.target.closest('[data-action]');
    if (!actionEl) return;
    const action = actionEl.dataset.action;

    try {
      if (action === 'toggle-nav') {
        const links = document.getElementById('nav-links');
        const open = links.classList.toggle('open');
        actionEl.classList.toggle('open', open);
        actionEl.setAttribute('aria-expanded', open ? 'true' : 'false');
        return;
      }
      if (action === 'go-back') {
        goBack();
        return;
      }
      if (action === 'logout') {
        await api('/api/auth/logout', { method: 'POST', body: {} });
        S.user = null;
        toast('Sesión cerrada', 'good');
        navigate('/');
      }
      if (action === 'auth-tab') {
        S.authTab = actionEl.dataset.tab;
        navigate(`/acceso?tipo=${S.authTab}&modo=${S.authMode}`);
      }
      if (action === 'auth-mode') {
        S.authMode = actionEl.dataset.mode;
        navigate(`/acceso?tipo=${S.authTab}&modo=${S.authMode}`);
      }
      if (action === 'quick-chat') {
        if (!S.user || !['candidate', 'company'].includes(S.user.role)) return navigate('/acceso');
        const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
        const fp = await keyFingerprint(key);
        const { room } = await api('/api/rooms', { method: 'POST', body: { title: 'Sala privada temporal', kind: 'manual', keyFingerprint: fp, expiresMinutes: 60 * 24 } });
        const keyText = await exportKeyUrl(key);
        await idbPut('roomKeys', { id: room.id, keyText, savedAt: new Date().toISOString() }).catch(() => {});
        navigate(`/chat/${room.id}#key=${keyText}`);
      }
      if (action === 'apply-job') {
        if (!S.user || S.user.role !== 'candidate') return navigate('/acceso?tipo=candidate&modo=login');
        const { alreadyExisted } = await api('/api/applications', { method: 'POST', body: { jobId: actionEl.dataset.id } });
        toast(alreadyExisted ? 'Ya estabas postulado a esta oferta' : 'Postulación enviada. La empresa decidirá si pasa a revisión.', 'good');
        navigate('/panel/candidato#activity-section');
      }
      if (action === 'save-job') {
        toggleSavedJob(actionEl.dataset.id);
        toast(isSavedJob(actionEl.dataset.id) ? 'Oferta guardada localmente' : 'Oferta quitada de guardados', 'good');
        route();
      }
      if (action === 'register-local-share') await registerLocalShare();
      if (action === 'copy-share') await copyShareLink(actionEl.dataset.id);
      if (action === 'load-requests') await loadRequests(actionEl.dataset.id);
      if (action === 'serve-envelope') await serveEnvelope(actionEl.dataset.shareId, actionEl.dataset.requestId);
      if (action === 'revoke-share') {
        await api(`/api/shares/${actionEl.dataset.id}`, { method: 'DELETE', body: {} });
        toast('Documento revocado; cápsulas activas eliminadas', 'good');
        renderCandidatePanel();
      }
      if (action === 'copy-chat-link') await copyChatLink(actionEl.dataset.id);
      if (action === 'generate-chat-key') {
        const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
        const keyText = await exportKeyUrl(key);
        navigate(`/chat/${actionEl.dataset.id}#key=${keyText}`);
      }
      if (action === 'app-status') {
        const nextStatus = actionEl.dataset.status;
        const payload = { status: nextStatus };
        let interviewKeyText = null;
        if (nextStatus === 'interview') {
          const { applications } = await api('/api/applications');
          const target = applications.find((a) => a.id === actionEl.dataset.id);
          const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
          interviewKeyText = await exportKeyUrl(key);
          payload.keyFingerprint = await keyFingerprint(key);
          if (target?.candidate?.publicKey) payload.wrappedSessionKey = await wrapKeyTextForPeer(target.candidate.publicKey, interviewKeyText);
        }
        const { application } = await api(`/api/applications/${actionEl.dataset.id}/status`, { method: 'PATCH', body: payload });
        if (nextStatus === 'interview' && application.roomId && interviewKeyText) {
          await idbPut('roomKeys', { id: application.roomId, keyText: interviewKeyText, savedAt: new Date().toISOString() }).catch(() => {});
        }
        toast(`Estado actualizado: ${statusLabel(application.status)}`, 'good');
        closeModal();
        renderCompanyPanel();
      }
      if (action === 'verify-company') {
        await api(`/api/operator/companies/${actionEl.dataset.id}/verification`, { method: 'PATCH', body: { status: 'verified' } });
        toast('Empresa verificada', 'good');
        renderOperatorPanel();
      }
      if (action === 'reject-company') {
        const notes = prompt('Motivo del rechazo de verificación (visible para la empresa):', '') || '';
        await api(`/api/operator/companies/${actionEl.dataset.id}/verification`, { method: 'PATCH', body: { status: 'rejected', notes } });
        toast('Verificación rechazada', 'bad');
        renderOperatorPanel();
      }
      if (action === 'reset-company-verification') {
        await api(`/api/operator/companies/${actionEl.dataset.id}/verification`, { method: 'PATCH', body: { status: 'pending' } });
        toast('Verificación marcada como pendiente', 'good');
        renderOperatorPanel();
      }
      if (action === 'toggle-company-status') {
        const next = actionEl.dataset.next;
        await api(`/api/operator/companies/${actionEl.dataset.id}/status`, { method: 'PATCH', body: { status: next } });
        toast(next === 'suspended' ? 'Empresa suspendida' : 'Empresa reactivada', next === 'suspended' ? 'bad' : 'good');
        renderOperatorPanel();
      }
      if (action === 'toggle-job-status') {
        const next = actionEl.dataset.next;
        await api(`/api/operator/jobs/${actionEl.dataset.id}/status`, { method: 'PATCH', body: { status: next } });
        toast(next === 'suspended' ? 'Oferta suspendida' : 'Oferta reactivada', next === 'suspended' ? 'bad' : 'good');
        renderOperatorPanel();
      }
      if (action === 'toggle-user-status') {
        const next = actionEl.dataset.next;
        await api(`/api/operator/users/${actionEl.dataset.id}/status`, { method: 'PATCH', body: { status: next } });
        toast(next === 'suspended' ? 'Usuario suspendido' : 'Usuario reactivado', next === 'suspended' ? 'bad' : 'good');
        renderOperatorPanel();
      }
      if (action === 'view-application') await showApplicationPreview(actionEl.dataset.id);
      if (action === 'cv-access-accept') await respondCvAccess(actionEl.dataset.id, 'accept');
      if (action === 'cv-access-decline') await respondCvAccess(actionEl.dataset.id, 'decline');
      if (action === 'cv-request-view') await requestCvView(actionEl.dataset.id);
      if (action === 'retry-cv-key') await retryCvKeyDelivery(actionEl.dataset.id);
      if (action === 'open-edit-profile') {
        const target = S.user.role === 'candidate' ? '/panel/candidato' : '/panel/empresa';
        navigate(`${target}#profile-editor`);
      }
      if (action === 'demo-blocked') {
        toast('Esto requiere una cuenta. Registrate para aplicar de verdad.', 'bad');
        setTimeout(() => navigate('/acceso?tipo=candidate&modo=register'), 900);
      }
      if (action === 'demo-use-sample-file') {
        const input = document.getElementById('demo-file');
        if (input) input.value = '';
        await runDemoEncryption();
      }
      if (action === 'demo-encrypt') await runDemoEncryption();
      if (action === 'demo-toggle-cipher') toggleDemoCipherView();
      if (action === 'close-modal') {
        const isBackdrop = actionEl.classList.contains('modal-backdrop');
        if (!isBackdrop || e.target === actionEl) closeModal();
      }
    } catch (err) {
      toast(err.message || 'Error', 'bad');
    }
  }

  async function onSubmit(e) {
    const form = e.target.closest('form[data-form]');
    if (!form) return;
    e.preventDefault();
    const name = form.dataset.form;
    const body = Object.fromEntries(new FormData(form).entries());
    try {
      if (name === 'login') {
        const section = form.dataset.section;
        const { user } = await api('/api/auth/login', { method: 'POST', body: { ...body, section } });
        S.user = user;
        if (['candidate', 'company'].includes(user.role)) ensureKeypair().catch(() => {});
        toast('Sesión iniciada', 'good');
        navigate(panelPath());
      }
      if (name === 'register') {
        const section = form.dataset.section;
        const nameValue = section === 'candidate' ? `${body.firstName || ''} ${body.lastName || ''}`.trim() : body.commercialName;
        const { user } = await api('/api/auth/register', { method: 'POST', body: { ...body, role: section, name: nameValue } });
        S.user = user;
        if (['candidate', 'company'].includes(user.role)) ensureKeypair().catch(() => {});
        toast('Cuenta creada', 'good');
        navigate(panelPath());
      }
      if (name === 'operator-login') {
        const { user } = await api('/api/auth/operator-login', { method: 'POST', body });
        S.user = user;
        toast('Operador autenticado', 'good');
        navigate('/panel/operador');
      }
      if (name === 'job-search') {
        const qs = new URLSearchParams(body).toString();
        navigate(`/oportunidades?${qs}`);
      }
      if (name === 'advanced-filters') {
        const current = new URLSearchParams(location.search);
        Object.entries(body).forEach(([k, v]) => v ? current.set(k, v) : current.delete(k));
        navigate(`/oportunidades?${current.toString()}`);
      }
      if (name === 'candidate-profile') {
        const payload = { ...body, skills: String(body.skills || '').split(',').map((x) => x.trim()).filter(Boolean) };
        await api('/api/profile/candidate', { method: 'PATCH', body: payload });
        toast('Perfil candidato actualizado', 'good');
        renderCandidatePanel();
      }
      if (name === 'company-profile') {
        await api('/api/profile/company', { method: 'PATCH', body });
        toast('Empresa actualizada', 'good');
        renderCompanyPanel();
      }
      if (name === 'company-job') {
        await api('/api/company/jobs', { method: 'POST', body });
        toast('Oportunidad publicada', 'good');
        renderCompanyPanel();
      }
      if (name === 'chat-message') {
        await sendChatMessage(form, body.message || '');
      }
      if (name === 'request-share') {
        await requestShareView(form, body);
      }
    } catch (err) {
      toast(err.message || 'Error', 'bad');
    }
  }

  function onChange(e) {
    if (e.target.matches('[data-action="sort-jobs"]')) {
      const params = new URLSearchParams(location.search);
      params.set('sort', e.target.value);
      navigate(`/oportunidades?${params.toString()}`);
    }
  }
  async function registerLocalShare() {
    if (!S.user || S.user.role !== 'candidate') return navigate('/acceso?tipo=candidate&modo=login');
    const fileInput = document.getElementById('vault-file');
    const file = fileInput?.files?.[0];
    if (!file) throw new Error('Selecciona un archivo primero');
    const title = document.getElementById('vault-title')?.value || file.name;
    const expiresMinutes = Number(document.getElementById('vault-ttl')?.value || 60);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const sha = await sha256Hex(bytes);
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const keyFp = await keyFingerprint(key);
    const response = await api('/api/shares', {
      method: 'POST',
      body: { title, fileName: file.name, mimeType: file.type || 'application/octet-stream', fileSize: file.size, sha256: sha, keyFingerprint: keyFp, expiresMinutes, envelopeTtlMinutes: 10, requireOwnerOnline: true }
    });
    const shareId = response.share.id;
    await idbPut('files', { id: shareId, file, fileName: file.name, mimeType: file.type || 'application/octet-stream', size: file.size, sha256: sha, createdAt: new Date().toISOString() });
    const keyText = await exportKeyUrl(key);
    await idbPut('keys', { id: shareId, keyText, keyFingerprint: keyFp, createdAt: new Date().toISOString() });
    toast('Share local registrado. El binario quedó en tu navegador.', 'good');
    await navigator.clipboard?.writeText(`${location.origin}/share/${shareId}#key=${keyText}`).catch(() => {});
    renderCandidatePanel();
  }

  async function copyShareLink(shareId) {
    const keyRec = await idbGet('keys', shareId);
    const keyPart = keyRec?.keyText || 'PEGA_KEY_LOCAL';
    const share = await api(`/api/shares/${shareId}`).then((x) => x.share);
    const link = `${location.origin}${share.shortPath || `/share/${shareId}`}#key=${keyPart}`;
    await navigator.clipboard?.writeText(link).catch(() => {});
    toast('Enlace privado copiado', 'good');
  }

  async function copyChatLink(roomId) {
    const key = await getChatKeyFromHash(roomId);
    let keyText = '';
    if (key) keyText = await exportKeyUrl(key);
    const link = `${location.origin}/chat/${roomId}${keyText ? `#key=${keyText}` : ''}`;
    await navigator.clipboard?.writeText(link).catch(() => {});
    toast(keyText ? 'Enlace del chat copiado' : 'Enlace copiado (sin llave todavía)', 'good');
  }

  async function serveEnvelope(shareId, requestId) {
    const rec = await idbGet('files', shareId);
    const keyRec = await idbGet('keys', shareId);
    if (!rec?.file || !keyRec?.keyText) throw new Error('Este navegador no tiene el binario local o la llave. Debe autorizar quien tiene el archivo fuente.');
    const key = await importKeyUrl(keyRec.keyText);
    const fileBytes = new Uint8Array(await rec.file.arrayBuffer());
    const encrypted = await encryptBytes(key, fileBytes);
    const response = await api(`/api/shares/${shareId}/envelopes`, {
      method: 'POST',
      body: {
        requestId,
        alg: 'AES-GCM-256',
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        keyFingerprint: await keyFingerprint(key),
        contentType: rec.mimeType || 'application/octet-stream',
        ttlMinutes: 10
      }
    });
    toast(`Cápsula cifrada enviada. Fuente servidor: ${response.proof.sourceFileBytesStored} bytes`, 'good');
    loadRequests(shareId);
  }

  async function requestShareView(form, body) {
    const shareId = form.dataset.shareId;
    const key = await getShareKeyFromHash(shareId);
    if (!key) throw new Error('Falta la llave en el enlace. No se puede descifrar el contenido.');
    const { request } = await api(`/api/shares/${shareId}/requests`, { method: 'POST', body });
    const status = document.getElementById('request-status');
    status.innerHTML = `<div class="tag orange" style="margin-top:14px">Solicitud enviada: ${esc(request.id)}</div><p class="help">Esperando que el dueño del binario autorice desde su navegador.</p>`;
    pollEnvelope(shareId, request.id, key);
  }

  function pollEnvelope(shareId, requestId, key) {
    const tick = async () => {
      let data;
      try {
        data = await api(`/api/shares/${shareId}/envelopes/${requestId}`);
      } catch (err) {
        const status = document.getElementById('request-status');
        if (status) status.innerHTML = `<div class="tag red" style="margin-top:14px">${esc(err.message)}</div>`;
        return; // error de red: puede ser pasajero, seguimos reintentando
      }
      if (data.pending) return;
      const env = data.envelope;
      let bytes;
      try {
        bytes = await decryptBytes(key, env.iv, env.ciphertext);
      } catch (err) {
        const status = document.getElementById('request-status');
        if (status) status.innerHTML = `<div class="tag red" style="margin-top:14px">La cápsula llegó pero no se pudo descifrar con esta llave (${esc(err.name || 'error')}). Verificá que el enlace tenga la llave completa.</div>`;
        for (const id of S.timers) clearInterval(id);
        S.timers = [];
        return; // no tiene sentido reintentar: el mismo ciphertext va a fallar siempre con esta llave
      }
      const blob = new Blob([bytes], { type: env.contentType || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const view = document.getElementById('secure-view');
      if (!view) return;
      if ((env.contentType || '').startsWith('image/')) {
        view.innerHTML = `<img src="${url}" alt="Documento cifrado descifrado localmente"><div class="watermark"></div>`;
      } else if ((env.contentType || '').includes('pdf')) {
        view.innerHTML = `<iframe src="${url}" title="PDF cifrado descifrado localmente"></iframe><div class="watermark"></div>`;
      } else {
        view.innerHTML = `<div class="doc-placeholder"><h2>Cápsula descifrada</h2><p>${esc(env.fileName || 'documento')}</p><a class="btn primary" href="${url}" download="${esc(env.fileName || 'documento')}">Abrir archivo descifrado en memoria</a><p class="help">El servidor solo entregó ciphertext. Este blob se generó en tu navegador.</p></div><div class="watermark"></div>`;
      }
      const status = document.getElementById('request-status');
      if (status) status.innerHTML = `<div class="tag green" style="margin-top:14px">Cápsula descifrada localmente · expira ${fmtTime(env.expiresAt)}</div>`;
      for (const id of S.timers) clearInterval(id);
      S.timers = [];
    };
    tick();
    const id = setInterval(tick, 3500);
    S.timers.push(id);
  }

  async function sendChatMessage(form, text) {
    const roomId = form.dataset.roomId;
    if (!text.trim()) return;
    const key = await getChatKeyFromHash(roomId);
    if (!key) throw new Error('Falta la llave local para descifrar');
    const payload = await encryptString(key, text.trim());
    const fp = await keyFingerprint(key);
    await api(`/api/rooms/${roomId}/messages`, { method: 'POST', body: { alg: 'AES-GCM-256', iv: payload.iv, ciphertext: payload.ciphertext, keyFingerprint: fp, proof: 'client-side-encrypted-before-fetch', ttlMinutes: 60 * 24 * 7 } });
    form.reset();
  }

  async function getChatKeyFromHash(roomId) {
    const params = parseHash();
    if (params.key) {
      const key = await importKeyUrl(params.key);
      S.chatKeys.set(roomId, key);
      idbPut('roomKeys', { id: roomId, keyText: params.key, savedAt: new Date().toISOString() }).catch(() => {});
      return key;
    }
    if (S.chatKeys.get(roomId)) return S.chatKeys.get(roomId);
    try {
      const rec = await idbGet('roomKeys', roomId);
      if (rec?.keyText) {
        const key = await importKeyUrl(rec.keyText);
        S.chatKeys.set(roomId, key);
        return key;
      }
    } catch { /* no persisted key yet */ }
    return null;
  }

  async function getShareKeyFromHash(shareId) {
    const params = parseHash();
    if (params.key) {
      const key = await importKeyUrl(params.key);
      S.shareKeys.set(shareId, key);
      return key;
    }
    return S.shareKeys.get(shareId) || null;
  }

  function parseHash() {
    const raw = (location.hash || '').replace(/^#/, '');
    const out = {};
    for (const part of raw.split('&')) {
      const [k, v] = part.split('=');
      if (k) out[decodeURIComponent(k)] = decodeURIComponent(v || '');
    }
    return out;
  }

  async function encryptString(key, text) {
    const bytes = new TextEncoder().encode(text);
    return encryptBytes(key, bytes);
  }

  async function decryptString(key, ivB64, cipherB64) {
    const bytes = await decryptBytes(key, ivB64, cipherB64);
    return new TextDecoder().decode(bytes);
  }

  async function encryptBytes(key, bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
    return { iv: b64url(iv), ciphertext: b64url(new Uint8Array(cipher)) };
  }

  async function decryptBytes(key, ivB64, cipherB64) {
    const iv = b64ToBytes(ivB64);
    const cipher = b64ToBytes(cipherB64);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    return new Uint8Array(plain);
  }

  async function exportKeyUrl(key) {
    const raw = await crypto.subtle.exportKey('raw', key);
    return b64url(new Uint8Array(raw));
  }

  async function importKeyUrl(text) {
    const raw = b64ToBytes(text);
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  }

  async function keyFingerprint(key) {
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    const hash = await crypto.subtle.digest('SHA-256', raw);
    return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 24);
  }

  async function sha256Hex(bytes) {
    const hash = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // --- Identidad ECDH (P-256): permite que dos navegadores acuerden una llave
  // simétrica sin que la llave privada de nadie, ni la llave acordada, pasen
  // nunca por el servidor. Solo la llave PÚBLICA (segura de compartir) viaja
  // por la API. Se usa para: (a) establecer automáticamente la llave de una
  // sala de chat/reunión sin copiar/pegar enlaces, y (b) entregar la llave del
  // CV a la empresa que ganó acceso, ambas cosas sin intervención manual.
  let identityPromise = null;
  function ensureKeypair() {
    if (!S.user) return Promise.resolve(null);
    if (!identityPromise) identityPromise = (async () => {
      let rec = null;
      try { rec = await idbGet('identity', S.user.id); } catch { rec = null; }
      if (rec?.privateKey && rec?.publicJwk) {
        uploadPublicKeyIfNeeded(rec.publicJwk).catch(() => {});
        return rec;
      }
      const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
      const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
      const record = { id: S.user.id, privateKey: pair.privateKey, publicJwk };
      await idbPut('identity', record).catch(() => {});
      uploadPublicKeyIfNeeded(publicJwk).catch(() => {});
      return record;
    })();
    return identityPromise;
  }

  async function uploadPublicKeyIfNeeded(publicJwk) {
    await api('/api/profile/public-key', { method: 'PATCH', body: { publicKeyJwk: publicJwk } });
  }

  async function derivePeerKey(peerPublicJwk) {
    if (!peerPublicJwk) return null;
    const identity = await ensureKeypair();
    if (!identity) return null;
    const peerPublicKey = await crypto.subtle.importKey('jwk', peerPublicJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    return crypto.subtle.deriveKey({ name: 'ECDH', public: peerPublicKey }, identity.privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function wrapKeyTextForPeer(peerPublicJwk, rawKeyText) {
    const peerKey = await derivePeerKey(peerPublicJwk);
    if (!peerKey) return null;
    return encryptString(peerKey, rawKeyText);
  }

  async function unwrapKeyTextFromPeer(peerPublicJwk, wrapped) {
    if (!wrapped) return null;
    const peerKey = await derivePeerKey(peerPublicJwk);
    if (!peerKey) return null;
    try { return await decryptString(peerKey, wrapped.iv, wrapped.ciphertext); }
    catch { return null; }
  }

  function b64url(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function b64ToBytes(text) {
    const padded = String(text || '').replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(text || '').length + 3) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open('cerrojo-client-vault', 3);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('files')) db.createObjectStore('files', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('keys')) db.createObjectStore('keys', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('roomKeys')) db.createObjectStore('roomKeys', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('receivedKeys')) db.createObjectStore('receivedKeys', { keyPath: 'id' });
        if (!db.objectStoreNames.contains('identity')) db.createObjectStore('identity', { keyPath: 'id' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbPut(storeName, value) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, 'readwrite');
      tx.objectStore(storeName).put(value);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function idbGet(storeName, id) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, 'readonly');
      const req = tx.objectStore(storeName).get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }


  function savedJobs() {
    try { return JSON.parse(localStorage.getItem('cerrojo-saved-jobs') || '[]'); } catch { return []; }
  }

  function isSavedJob(id) {
    return savedJobs().includes(id);
  }

  function toggleSavedJob(id) {
    const set = new Set(savedJobs());
    if (set.has(id)) set.delete(id); else set.add(id);
    localStorage.setItem('cerrojo-saved-jobs', JSON.stringify([...set]));
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function toast(message, type = '') {
    const item = document.createElement('div');
    item.className = `toast-item ${type}`;
    item.textContent = message;
    toastBox.appendChild(item);
    setTimeout(() => item.remove(), 4200);
  }
})();
