# Cerrojo Trust Vault v7

Plataforma de reclutamiento privado con **bóveda de documentos en el cliente** (client-side vault), chat cifrado de punta a punta, cápsulas de documentos temporales y búsqueda laboral disponible solo dentro de sesión autenticada.

La idea central **no es clonar un portal de empleo**. El portal laboral es el contexto de uso; el núcleo real del producto es que el candidato conserva su CV/imagen/documento en su propio navegador o dispositivo, mientras el servidor actúa únicamente como intermediario ciego de señalización, metadata, auditoría y cápsulas cifradas temporales — **nunca almacena el binario fuente del documento**.

Está construido como una aplicación Node.js autocontenida, sin framework de backend y sin dependencias de terceros, pensada para ser revisada, auditada y desplegada rápidamente.

---

## Tabla de contenidos

1. [Filosofía y modelo de confianza](#filosofía-y-modelo-de-confianza)
2. [Stack tecnológico](#stack-tecnológico)
3. [Estructura del proyecto](#estructura-del-proyecto)
4. [Instalación y ejecución](#instalación-y-ejecución)
5. [Variables de entorno](#variables-de-entorno)
6. [Cuentas de demostración](#cuentas-de-demostración)
7. [Roles y paneles](#roles-y-paneles)
8. [Flujo de contratación](#flujo-de-contratación)
9. [Modelo de cifrado](#modelo-de-cifrado)
10. [Rutas del frontend (SPA)](#rutas-del-frontend-spa)
11. [Referencia de la API](#referencia-de-la-api)
12. [Tiempo real (Server-Sent Events)](#tiempo-real-server-sent-events)
13. [Modelo de datos y persistencia](#modelo-de-datos-y-persistencia)
14. [Política de expiración (TTL) y purgado](#política-de-expiración-ttl-y-purgado)
15. [Seguridad de la API](#seguridad-de-la-api)
16. [Modo demo público](#modo-demo-público)
17. [Pruebas y verificación](#pruebas-y-verificación)
18. [Diseño e interfaz](#diseño-e-interfaz)
19. [Límites conscientes y ruta a producción](#límites-conscientes-y-ruta-a-producción)
20. [Solución de problemas comunes](#solución-de-problemas-comunes)
21. [Licencia](#licencia)

---

## Filosofía y modelo de confianza

Cerrojo se apoya en tres ideas tomadas de arquitecturas de seguridad ya probadas en otros dominios, adaptadas a un flujo de reclutamiento:

| Inspiración | Qué aporta al proyecto |
|---|---|
| **Data room al estilo Papermark** | Enlaces con permisos, ciclo de vida de acceso, eventos y analítica — sin guardar el documento fuente en texto plano. |
| **Modelo de propiedad al estilo Syncthing** | El archivo pertenece al dispositivo del candidato. El servidor central es señalización/descubrimiento, nunca repositorio del binario sensible. |
| **Grafo de eventos al estilo GUN** | Solicitud → autorización → entrega cifrada → revocación → expiración, modelado como un grafo auditable de eventos, no como un simple flag de "aprobado/no aprobado". |

En la práctica, esto se traduce en una regla que el backend hace cumplir activamente (no solo por convención): **el servidor rechaza explícitamente cualquier payload que intente subir binario fuente, texto plano de mensajes, o contenido base64 crudo fuera de una cápsula cifrada** (ver [`rejectRawUploadPayload`](#seguridad-de-la-api)).

---

## Stack tecnológico

- **Backend:** Node.js (`>=18`) con el módulo `http` nativo — **sin Express ni ningún framework web**, sin ORM, sin base de datos externa.
- **Frontend:** JavaScript vanilla (SPA propia con enrutado por `history.pushState`, sin React/Vue/Angular), HTML y CSS servidos como archivos estáticos.
- **Persistencia:** un único archivo JSON (`data/db.json`) como base de datos, leído/escrito directamente por el proceso Node.
- **Criptografía:** [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) nativa del navegador (`crypto.subtle`) — no hay librerías de cifrado de terceros ni en cliente ni en servidor.
- **Tiempo real:** Server-Sent Events (SSE) nativos sobre HTTP, sin WebSockets ni Socket.io.
- **Tipografías:** Fraunces (títulos), IBM Plex Sans (cuerpo) e IBM Plex Mono (datos técnicos), cargadas desde Google Fonts vía CDN — es la única dependencia externa de red que carga la interfaz.
- **Pruebas:** el test runner nativo de Node (`node:test` + `node:assert/strict`), sin Jest/Mocha/Vitest.

**Cero dependencias de `npm install`**: `package.json` no declara ningún paquete en `dependencies`. Todo el proyecto corre con Node puro.

---

## Estructura del proyecto

```
cerrojo-trust-vault-v7/
├── server.js                # Servidor HTTP, API REST, SSE, lógica de negocio y persistencia
├── package.json              # Metadata del proyecto y scripts (sin dependencias externas)
├── package-lock.json
├── README.md                  # Este archivo
├── data/
│   └── db.json                 # Base de datos precargada (usuarios, empresas, ofertas, etc.)
├── public/                     # Todo lo servido estáticamente al navegador
│   ├── index.html               # Punto de entrada de la SPA
│   ├── app.js                    # Frontend completo: enrutado, render, llamadas API, criptografía cliente
│   └── styles.css                 # Sistema de diseño (tokens de color, tipografía, componentes, responsive)
├── scripts/
│   └── audit-console.js          # Script de auditoría técnica end-to-end (usado por `npm run verify`)
├── audit-console.js            # Script de auditoría alternativo/histórico (ejecutable de forma independiente)
└── test/
    └── platform.test.js         # Suite de pruebas automatizadas (10 casos) contra la API real
```

---

## Instalación y ejecución

Requisito: Node.js 18 o superior.

```bash
npm install     # no instala dependencias externas; solo prepara el proyecto
npm start       # equivalente a: node server.js
```

Por defecto, el servidor levanta en:

```
http://localhost:3000
```

La primera vez que se ejecuta sin un `data/db.json` existente, el servidor genera automáticamente una base de datos de ejemplo (empresas, ofertas y cuentas de demostración — ver más abajo). Si el archivo ya existe, sus datos **se migran** en caliente a cualquier campo nuevo que una versión más reciente del proyecto necesite, sin borrar ni sobrescribir información real (ver [`migrateState`](#modelo-de-datos-y-persistencia)).

---

## Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `PORT` | `3000` | Puerto HTTP en el que escucha el servidor. |
| `DATA_DIR` | `./data` | Carpeta donde se lee/escribe `db.json`. Útil para apuntar a un volumen persistente en despliegues o para aislar datos de prueba (usado así por el propio `test/platform.test.js`). |

No hay archivo `.env`; estas variables se leen directamente de `process.env` al arrancar.

---

## Cuentas de demostración

Precargadas en `data/db.json` la primera vez que se genera:

```
Candidato
  candidato@demo.com / Demo12345!
  (Andrea Pérez)

Empresa — Banco Horizonte
  empresa@demo.com / Demo12345!

Empresa — Innova Shared Services
  ops@demo.com / Demo12345!

Operador técnico (acceso administrativo)
  operador@demo.com / Admin12345!
  Se accede desde la ruta /operador (no aparece enlazada en la navegación pública)
```

Existen además dos empresas de solo lectura en el catálogo (**Clínica Nova** y **DataBridge SV**) con ofertas publicadas y estados de verificación distintos (verificada / rechazada) para poder mostrar variedad en el buscador, pero **sin cuenta de acceso propia** (`ownerUserId: null`) — sirven como contenido de catálogo, no como cuentas que se puedan usar para iniciar sesión.

Estas credenciales son solo para revisión local; la interfaz no las prellena.

---

## Roles y paneles

El sistema tiene tres roles con paneles y permisos completamente separados:

### Candidato (`/panel/candidato`)
- Edita su perfil profesional (nombre, titular, ubicación, disponibilidad, salario esperado, resumen, habilidades).
- Busca y aplica a oportunidades (la búsqueda con filtros **solo existe dentro de la sesión autenticada**, nunca en la landing pública).
- Registra documentos (CV, imagen, etc.) en su **bóveda local**: el archivo se queda en `IndexedDB` de su propio navegador; el servidor solo recibe metadata (nombre, tamaño, hash SHA-256, huella de la llave, TTL).
- Responde solicitudes de acceso al CV que le llegan durante la fase de entrevista (aceptar / rechazar).
- Autoriza, desde el mismo navegador que tiene el archivo, la generación de una cápsula cifrada temporal para quien la solicitó.
- Puede reenviar manualmente la cápsula si la ventana de acceso sigue vigente pero la cápsula anterior ya expiró.

### Empresa (`/panel/empresa`)
- Publica ofertas privadas (no indexadas públicamente).
- Recibe aplicaciones y las mueve por las fases del flujo de contratación.
- Al pasar una aplicación a "revisión", solo ve el **perfil profesional público** del candidato (no su CV).
- Al pasar a "entrevista": el sistema crea automáticamente una **sala de chat cifrada temporal** y dispara automáticamente la **solicitud de acceso al CV** al candidato.
- Solo puede ver el contenido del CV si el candidato autorizó la cápsula cifrada correspondiente, y únicamente mientras esa autorización siga vigente (ventana de 3 días).
- Solo puede marcar la aplicación como "contratado" después de que el CV autorizado fue efectivamente abierto por la empresa (`cvAccess.viewedAt`).

### Operador técnico (`/panel/operador`, acceso vía `/operador`)
- Consola de auditoría y administración de la plataforma, no un flujo de aprobación de candidatos.
- Ve contadores globales (usuarios, empresas, ofertas, aplicaciones, salas, shares, cápsulas activas, verificaciones pendientes).
- Aprueba, rechaza o pone en pendiente la verificación legal de una empresa.
- Suspende o reactiva cuentas de usuario y empresas.
- Suspende o reactiva ofertas publicadas (moderación de contenido).
- Puede editar campos administrativos de empresas y ofertas.
- Tiene visibilidad de auditoría global (salas, shares, eventos), pero **no** puede leer contenido cifrado ni participar en chats.

---

## Flujo de contratación

El estado de una aplicación (`application.status`) sigue una máquina de estados estricta, validada en el servidor (`allowedApplicationTransitions`):

```
applied → review → interview → hired
                 ↘  rejected  ↙
```

Paso a paso:

1. **Postulación (`applied`).** El candidato aplica a una oferta. Todavía no existe ninguna sala de chat.
2. **Revisión (`review`).** La empresa mueve la aplicación a revisión y solo puede ver el perfil profesional público del candidato — nombre, titular, habilidades, resumen. El CV sigue siendo invisible.
3. **Entrevista (`interview`).** Al pasar a esta fase, el servidor dispara dos cosas automáticamente en la misma transacción:
   - Crea una **sala de chat cifrada** con una llave de sesión que vence y rota cada hora (ver [Modelo de cifrado](#modelo-de-cifrado)).
   - Dispara una **solicitud de acceso al CV** hacia el candidato.
4. **Autorización del CV.** El candidato acepta o rechaza. Si acepta, la empresa obtiene acceso durante **3 días** (`CV_ACCESS_TTL_MINUTES`), y debe abrir efectivamente el documento (no solo tener el permiso) antes de poder contratar.
5. **Contratado (`hired`) o Descartado (`rejected`).** Cualquiera de los dos estados es terminal: cierra la sala de chat y revoca inmediatamente cualquier acceso al CV que siguiera activo.

Casos borde ya cubiertos por el servidor:

- Si el candidato aplica **antes** de tener un CV registrado en su bóveda, la solicitud automática queda en estado `no_share` (sin CV disponible). En cuanto el candidato registra un documento nuevo, el servidor **reintenta automáticamente** cualquier solicitud de entrevista que se había quedado esperando un CV.
- Si la solicitud de CV vence antes de que el candidato responda, debe pedirse de nuevo (no se puede aceptar una solicitud caducada).
- Revocar, rechazar, contratar o descartar limpia también las cápsulas cifradas activas asociadas, para que no quede contenido descifrable después de que el permiso ya no es válido.

---

## Modelo de cifrado

Todo el cifrado ocurre **en el navegador**, usando la Web Crypto API nativa (`crypto.subtle`). El servidor nunca ve una llave privada ni el contenido en texto plano — solo transporta `iv + ciphertext` y metadata.

### Primitivas usadas

| Propósito | Algoritmo |
|---|---|
| Cifrado simétrico de mensajes y documentos | AES-GCM 256 bits |
| Acuerdo de llaves entre dos navegadores (candidato ↔ empresa) | ECDH sobre curva P-256 |
| Huellas de integridad / fingerprint de llave | SHA-256 |

### Identidad y establecimiento automático de llaves

Cada usuario genera, en su propio navegador, un par de llaves ECDH (P-256) la primera vez que inicia sesión. La llave privada **nunca sale del navegador** (se guarda en `IndexedDB`, no es exportable); solo la llave pública se sube al servidor (`PATCH /api/profile/public-key`), porque una llave pública es segura de compartir por definición.

Esto permite dos cosas sin que el usuario tenga que copiar/pegar ningún enlace manualmente:

1. **Establecer la llave de una sala de chat automáticamente.** Cuando se crea una sala, quien la crea envuelve (cifra) la llave simétrica de la sesión usando ECDH con la llave pública del otro participante. El otro lado la desenvuelve solo, apenas entra a la sala.
2. **Entregar la llave de descifrado del CV a la empresa autorizada**, de la misma forma, cuando el candidato acepta la solicitud de acceso.

### Rotación de llaves de sala (salas de chat)

Cada sala mantiene un historial de "epochs" (épocas) de llave:

- La llave de sesión de una sala vence a los **60 minutos** (`SESSION_KEY_TTL_MINUTES`).
- Al vencer, cualquiera de las dos partes que tenga la pestaña abierta genera una nueva llave AES-GCM, la envuelve vía ECDH para la otra parte, y la sube (`POST /api/rooms/:id/rotate-key`) — sin intervención manual del usuario.
- El servidor guarda cada época (epoch) con su propia llave envuelta y fecha de expiración, permitiendo descifrar mensajes históricos con la llave que estaba vigente en ese momento.

### Documentos y cápsulas cifradas

- Al registrar un documento en la bóveda local, el navegador calcula su SHA-256, genera una llave AES-GCM y guarda el archivo y la llave en `IndexedDB` — nada de esto sale del navegador todavía.
- El servidor solo recibe metadata: título, nombre de archivo, tamaño, hash, huella de la llave y política de expiración.
- Cuando alguien solicita ver el documento (ya sea vía enlace directo compartido, o automáticamente durante una entrevista), el candidato autoriza desde el mismo navegador que tiene el binario, que cifra el archivo en una **cápsula temporal** (`envelope`) y la sube — el servidor la retransmite, pero nunca la puede leer.
- Las cápsulas vencen rápido por diseño (10 minutos por defecto, configurable por política del share, con un techo de 60 minutos, o acotado al tiempo restante de la autorización de 3 días si aplica) y se eliminan (`ciphertext`/`iv` se vacían) al expirar o revocarse.

### Protecciones adicionales en la interfaz del visor

El visor de documentos protegidos (`protected-surface` / `applyPrivacyGuards`) aplica medidas disuasorias de captura de pantalla: deshabilita clic derecho, difumina el contenido si la ventana pierde el foco o la pestaña deja de estar visible, y detecta la tecla Impr Pant para ocultar momentáneamente el contenido con un aviso. Esto son medidas de disuasión de UX, **no un bloqueo criptográfico real de capturas** — ninguna aplicación web puede impedir de forma garantizada una captura a nivel de sistema operativo.

---

## Rutas del frontend (SPA)

El enrutado es manejado enteramente en `public/app.js` vía `history.pushState`, sin recargar la página:

| Ruta | Descripción | Acceso |
|---|---|---|
| `/` | Landing pública (producto, seguridad, arquitectura) | Pública |
| `/demo` | Vista previa interactiva sin necesidad de cuenta | Pública |
| `/acceso` | Login / registro de candidato o empresa | Pública |
| `/operador` | Login exclusivo del operador técnico | Pública (ruta no enlazada) |
| `/oportunidades` | Buscador de ofertas con filtros | Requiere sesión (candidato/empresa) |
| `/jobs/:id` | Detalle de una oferta | Requiere sesión |
| `/panel/candidato` | Panel del candidato | Requiere sesión de candidato |
| `/panel/empresa` | Panel de la empresa | Requiere sesión de empresa |
| `/panel/operador` | Consola del operador | Requiere sesión de operador |
| `/chat/:roomId` | Sala de chat cifrada | Requiere pertenecer a la sala |
| `/share/:shareId` | Visor de un documento compartido por enlace | Pública (el contenido solo se descifra con la llave del enlace) |
| `/s/:code` | Enlace corto que redirige a `/share/:id` o `/chat/:id` | Pública |

---

## Referencia de la API

Todos los endpoints devuelven JSON. Los que requieren sesión validan un cookie (`cv_session`) creada en login/registro.

### Autenticación y sesión

| Método | Ruta | Rol requerido | Descripción |
|---|---|---|---|
| GET | `/api/health` | — | Estado del servidor y evidencia del modelo (bytes de binario almacenados, cápsulas activas, etc.) |
| GET | `/api/demo/preview` | — | Contenido de muestra para la vista `/demo`, sin exponer datos reales |
| GET | `/api/me` | — | Usuario de la sesión actual, si existe |
| POST | `/api/auth/register` | — | Registro de candidato o empresa |
| POST | `/api/auth/login` | — | Login de candidato o empresa |
| POST | `/api/auth/operator-login` | — | Login exclusivo de operador |
| POST | `/api/auth/logout` | — | Cierra la sesión |
| GET | `/api/catalog` | — | Catálogo general (para poblar selects/filtros) |

### Perfil

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/profile` | candidato/empresa | Perfil propio |
| PATCH | `/api/profile/candidate` | candidato | Editar perfil de candidato |
| PATCH | `/api/profile/company` | empresa | Editar perfil de empresa |
| PATCH | `/api/profile/public-key` | candidato/empresa | Registrar la llave pública ECDH del navegador actual |

### Ofertas y aplicaciones

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/jobs` | candidato/empresa | Buscador de ofertas con filtros (requiere sesión) |
| GET | `/api/jobs/:id` | candidato/empresa | Detalle de una oferta |
| GET | `/api/company/jobs` | empresa | Ofertas propias de la empresa |
| POST | `/api/company/jobs` | empresa | Publicar una oferta nueva |
| POST | `/api/applications` | candidato | Aplicar a una oferta |
| GET | `/api/applications` | candidato/empresa | Aplicaciones propias (según el rol) |
| PATCH | `/api/applications/:id/status` | empresa | Cambiar de fase (`review`/`interview`/`hired`/`rejected`) |
| PATCH | `/api/applications/:id/cv-access` | candidato | Aceptar o rechazar la solicitud de acceso al CV |
| PATCH | `/api/applications/:id/cv-key-wrap` | candidato | Reenviar la llave del CV ya envuelta (si la empresa aún no la tenía) |
| POST | `/api/applications/:id/cv-view` | empresa | Solicitar/reutilizar la cápsula del CV autorizado |

### Salas de chat cifradas

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| POST | `/api/rooms` | candidato/empresa | Crear una sala manual |
| GET | `/api/rooms` | candidato/empresa/operador | Listar salas propias (o todas, si es operador) |
| GET | `/api/rooms/:id` | miembro de la sala | Detalle de la sala + mensajes |
| GET / POST | `/api/rooms/:id/messages` | miembro de la sala | Leer / enviar mensajes (solo `iv + ciphertext + alg`) |
| GET | `/api/rooms/:id/events` | miembro de la sala | Stream SSE de eventos en vivo |
| POST | `/api/rooms/:id/rotate-key` | miembro de la sala | Rotar la llave de sesión vencida |
| PATCH | `/api/rooms/:id/epoch-wrap` | miembro de la sala | Reenviar la llave envuelta de una época existente |

### Documentos (bóveda / shares / cápsulas)

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| POST | `/api/shares` | candidato | Registrar metadata de un documento local (nunca el binario) |
| GET | `/api/shares` | candidato/operador | Listar shares propios (o todos, si es operador) |
| GET | `/api/shares/:id` | — | Metadata pública de un share |
| DELETE | `/api/shares/:id` | candidato (dueño) | Revocar un share y sus cápsulas activas |
| POST | `/api/shares/:id/requests` | — | Solicitar ver un documento compartido por enlace |
| GET | `/api/shares/:id/requests` | candidato (dueño) | Ver solicitudes pendientes sobre un share propio |
| POST | `/api/shares/:id/envelopes` | candidato (dueño) | Entregar la cápsula cifrada para una solicitud |
| GET | `/api/shares/:id/envelopes/:requestId` | — | Consultar (polling) si la cápsula ya está disponible |
| GET | `/api/short/:code` | — | Resolver un enlace corto a su destino |

### Auditoría y operador técnico

| Método | Ruta | Rol | Descripción |
|---|---|---|---|
| GET | `/api/vault/proof` | candidato/empresa/operador | Evidencia del modelo (bytes de binario en servidor = 0, cápsulas activas, etc.) |
| GET | `/api/audit` | candidato/empresa/operador | Bitácora de auditoría filtrada según lo que le pertenece al rol |
| GET | `/api/operator/overview` | operador | Panorama general con contadores y auditoría global |
| GET / PATCH | `/api/operator/users` · `/api/operator/users/:id/status` | operador | Listar usuarios / suspender-reactivar |
| GET / PATCH | `/api/operator/companies` · `/api/operator/companies/:id/verification` · `/api/operator/companies/:id/status` · `/api/operator/companies/:id` | operador | Listar, verificar, suspender o editar empresas |
| GET / PATCH | `/api/operator/jobs` · `/api/operator/jobs/:id/status` · `/api/operator/jobs/:id` | operador | Listar, moderar o editar ofertas |

---

## Tiempo real (Server-Sent Events)

Cada sala de chat expone `GET /api/rooms/:id/events`, un stream SSE que empuja eventos `message` (nuevo mensaje cifrado) y `room_updated` (cambios de estado, rotación de llave) a todos los clientes conectados a esa sala. No se usa WebSockets: SSE es unidireccional (servidor → cliente) y suficiente para este caso de uso, sobre HTTP simple.

---

## Modelo de datos y persistencia

Toda la base de datos vive en un único archivo JSON (`data/db.json`), leído en memoria al arrancar el proceso y reescrito en disco (`saveState`) después de cada operación que modifica el estado. Colecciones principales:

`users`, `candidates`, `companies`, `jobs`, `applications`, `rooms`, `messages`, `shares`, `shareRequests`, `envelopes`, `shortLinks`, `sessions`, `audit`.

### Migraciones en caliente

Cada vez que arranca, `migrateState()` revisa el `db.json` existente y completa campos que una versión más nueva del código necesita pero que no existían en datos más viejos (estado de verificación de empresa, historial de estados de una aplicación, campos de cifrado de sala, etc.), **sin borrar ni reemplazar los datos reales ya existentes**. Esto permite actualizar el código del proyecto sobre una base de datos que ya tiene actividad real, sin perder información.

---

## Política de expiración (TTL) y purgado

Un job interno (`setInterval`, cada 60 segundos) llama a `purgeExpired()`, que:

- Elimina mensajes de chat vencidos.
- Marca como expiradas las salas, shares y cápsulas cuya fecha de expiración ya pasó (y vacía el `ciphertext`/`iv` de las cápsulas vencidas, para no dejar contenido cifrado "muerto" ocupando espacio).
- Expira solicitudes de acceso a CV que nadie respondió a tiempo.
- Expira automáticamente el acceso al CV cuando se cumple la ventana de 3 días, revocando también cualquier cápsula que siguiera activa.
- Limpia sesiones de login vencidas.

| Recurso | TTL |
|---|---|
| Sesión de login | 12 horas |
| Llave de sesión de sala de chat | 1 hora (rota automáticamente) |
| Cápsula cifrada de documento | 10 minutos por defecto (máx. 60, o acotado a la ventana de acceso al CV) |
| Acceso autorizado al CV | 3 días |
| Share (enlace de documento) | 1 hora por defecto, configurable hasta 14 días |

---

## Seguridad de la API

Más allá de la autenticación por sesión y separación de roles, el servidor **valida activamente** que nadie —ni por error ni a propósito— intente mandar contenido sensible en texto plano:

- `rejectRawUploadPayload`: rechaza cualquier payload que incluya campos como `file`, `content`, `data`, `dataUrl`, `base64`, `blob`, `raw`, `bytes`, `plain`, `plaintext` o `documentBinary` al registrar un share o subir una cápsula.
- `assertNoPlaintextMessage`: un mensaje de chat solo se acepta si trae `iv + ciphertext + alg`; si trae `message`, `text` o `plain`, se rechaza.
- `isBase64Like`: detecta y rechaza intentos de colar contenido binario disfrazado de texto plano largo en campos que no deberían llevarlo (como el "preview" de una solicitud).
- Cabeceras de seguridad en cada respuesta: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy` restringiendo cámara/micrófono/geolocalización.
- El buscador de empleo (`/api/jobs`) y el detalle de oferta exigen sesión activa — la landing pública nunca expone búsqueda ni filtros (verificado explícitamente en las pruebas automatizadas).

---

## Modo demo público

La ruta `/demo` (respaldada por `GET /api/demo/preview`, sin autenticación) ofrece una vista previa real de la plataforma para quien todavía no tiene cuenta:

- Tres procesos de ejemplo con formato idéntico al real, pero contenido ilustrativo (las ofertas reales de empresas siguen privadas hasta iniciar sesión).
- Un widget de cifrado interactivo: el visitante puede cifrar un archivo propio (o uno de prueba) directamente en su navegador con AES-GCM real, para comprobar que el mecanismo de cifrado no es una simulación.
- Un ejemplo de chat cifrado donde se puede alternar entre "lo que ve el usuario" y "lo que vería el servidor" (el ciphertext).
- Llamado a la acción para registrarse como candidato o como empresa al final.

---

## Pruebas y verificación

```bash
npm run check     # valida sintaxis de server.js y public/app.js
npm test          # corre la suite de 10 pruebas automatizadas (node:test)
npm run verify     # levanta el servidor real contra una copia temporal de la base
                    # de datos y ejecuta peticiones HTTP reales de extremo a extremo
```

### `npm test` — 10 casos cubiertos

1. El healthcheck demuestra el modelo de relay client-vault (0 bytes de binario fuente almacenados).
2. El login público está segmentado; un operador no puede entrar como candidato.
3. Se acepta metadata de un share, pero se rechaza cualquier payload con binario fuente.
4. El relay de cápsulas cifradas solo almacena ciphertext, y de forma temporal.
5. El chat rechaza texto plano y solo acepta payload cifrado.
6. El flujo de contratación respeta el historial `applied → review → interview → CV aprobado → hired`.
7. Una empresa puede publicar una oferta; un operador no puede aplicar a una.
8. La búsqueda de empleo es privada y tiene filtros avanzados solo después de iniciar sesión.
9. La landing pública no expone el buscador de empleo antes de iniciar sesión.
10. El panel de operador es de auditoría/evidencia, no un flujo de aprobación.

### `npm run verify` / `scripts/audit-console.js`

A diferencia de `npm test` (que valida comportamiento puntual), este script simula una auditoría técnica externa completa: levanta el servidor real, ejecuta peticiones HTTP reales contra la API (incluyendo cifrado AES-GCM real vía el `webcrypto` nativo de Node, replicando exactamente lo que hace un navegador) y confirma con evidencia objetiva — no visual — que cada requerimiento técnico del proyecto se cumple: separación de roles, flujo de contratación completo, salas privadas y chat en tiempo real, bóveda de documentos y cápsulas cifradas, enlaces temporales y revocación, auditoría, y administración desde el panel de operador.

Existe también un `audit-console.js` en la raíz del proyecto con un propósito similar, pensado para poder ejecutarse de forma independiente apuntando a una ruta de proyecto arbitraria (`node audit-console.js /ruta/al/proyecto`), útil para auditar una copia desplegada sin tener que integrarlo al propio repositorio.

---

## Diseño e interfaz

- **Paleta:** tonos índigo/berenjena (`--brand: #2E3564`) y acento bronce (`--accent: #A8823F`) sobre fondos cálidos claros — deliberadamente alejada de la estética azul genérica de SaaS, buscando transmitir seriedad de "banca/legal" sin perder calidez.
- **Tipografía:** Fraunces (serif con carácter) para títulos, IBM Plex Sans para texto de cuerpo, IBM Plex Mono para cualquier dato técnico.
- **Responsive:** navegación con menú hamburguesa en móvil, reordenamiento de layout (`order`) para que el contenido principal aparezca antes que los paneles laterales en pantallas angostas, tablas con scroll horizontal contenido (no se filtran fuera del viewport), y objetivos táctiles ampliados en botones de acción.
- **Sin bloques de código/JSON crudo en la interfaz de producción:** los paneles muestran el estado de las cosas en lenguaje natural (por ejemplo "El servidor solo transporta el mensaje cifrado y nunca tiene forma de leerlo") en lugar de mostrar JSON técnico como prueba, salvo en el widget educativo de la vista `/demo`, donde mostrar el mecanismo es justamente el propósito.

---

## Límites conscientes y ruta a producción

Esta versión es una base funcional **autocontenida en Node.js sin base de datos externa**, pensada para revisión, demostración y validación de arquitectura — no para operar con volumen real de usuarios concurrentes. Para producción real se recomienda:

- **PostgreSQL + un ORM (ej. Prisma)** para la metadata, en lugar del archivo JSON plano.
- **Redis** para sesiones, rate limiting y manejo de TTLs a escala.
- **Storage privado (ej. S3 con cifrado)** solo si se necesita retención temporal de cápsulas más allá de lo que un único proceso Node puede sostener en memoria.
- **Cola de eventos / analítica (ej. Tinybird)** para analítica de uso sin tocar contenido.
- **HTTPS obligatorio** — el modelo de cifrado ECDH/AES-GCM del cliente **requiere un contexto seguro** (HTTPS o `localhost`); `crypto.subtle` no funciona sobre HTTP plano en producción, así que un despliegue real necesita TLS delante (por ejemplo, un proxy inverso como Caddy o Nginx).
- **Llavero nativo en móvil** (iOS Keychain / Android Keystore) si se construye una app nativa, en lugar de depender de `IndexedDB`.
- **Política legal de revocación** clara: revocar acceso en la plataforma impide nuevas cápsulas y descifrados futuros, pero no puede eliminar copias que ya se hayan descargado y guardado fuera de la plataforma antes de la revocación.

---

## Solución de problemas comunes

**El cifrado no funciona / los botones de aceptar CV o chat fallan en silencio.**
Casi siempre es porque se está accediendo por `http://` a una IP o dominio que no es `localhost`. La Web Crypto API exige un [contexto seguro](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts); hace falta HTTPS real (o probar directamente en `localhost`) para que `crypto.subtle` esté disponible.

**Perdí acceso a un archivo que subí a mi bóveda.**
El archivo y su llave viven únicamente en el `IndexedDB` de ese navegador específico. Si se borran los datos del sitio, se usa otro navegador o un modo incógnito, el archivo deja de estar disponible — hay que volver a registrarlo.

**La empresa no ve el CV aunque el candidato ya aceptó.**
Verificar que: (1) la ventana de 3 días (`cvAccess.expiresAt`) no haya vencido, (2) el candidato haya tenido su navegador con el archivo abierto en algún momento después de aceptar (para que la cápsula se sirva), y (3) si pasó más de la vigencia corta de la cápsula (~10-60 min) desde que se sirvió, pedirle al candidato que la reenvíe desde su panel.

**Actualicé el código sobre una base de datos con actividad real.**
No hace falta ninguna migración manual: al arrancar, `migrateState()` completa los campos nuevos que la versión más reciente necesita directamente sobre el mismo `data/db.json`, sin tocar los datos ya existentes. Sí es recomendable respaldar `data/db.json` antes de cualquier actualización, como buena práctica general.

---

## Licencia

`UNLICENSED` — uso restringido, ver `package.json`. No se distribuye bajo una licencia de código abierto.
