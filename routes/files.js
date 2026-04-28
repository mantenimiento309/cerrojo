const express = require('express');
const multer = require('multer');
const router = express.Router();
const vault = require('../vault');
const { requireAuth, requireRole, getUserById } = require('../auth');
const audit = require('../audit');

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 }, // 20MB
  fileFilter: (req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error('FILE_TYPE_NOT_ALLOWED'));
  }
});

// POST /api/files/upload
router.post('/upload', requireAuth, requireRole('sender'), upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'NO_FILE' });

  let policy;
  try {
    policy = req.body.policy ? JSON.parse(req.body.policy) : {};
  } catch {
    return res.status(400).json({ error: 'INVALID_POLICY_JSON' });
  }

  if (!policy.allowlist || !Array.isArray(policy.allowlist) || policy.allowlist.length === 0) {
    return res.status(400).json({ error: 'ALLOWLIST_REQUIRED' });
  }

  const file_id = vault.storeFile(
    req.file.buffer,
    req.file.mimetype,
    req.file.originalname,
    req.user.id,
    policy
  );

  audit.log({
    action: 'FILE_UPLOADED',
    file_id,
    user_id: req.user.id,
    owner_id: req.user.id,
    filename: req.file.originalname,
    size: req.file.size,
    allowlist: policy.allowlist
  });

  res.status(201).json({
    file_id,
    filename: req.file.originalname,
    secure: true,
    policy_active: true,
    message: 'Archivo encriptado y almacenado. Cerrojo activo.'
  });
});

// GET /api/files/my — list sender's files
router.get('/my', requireAuth, requireRole('sender'), (req, res) => {
  const files = vault.listOwnerFiles(req.user.id);
  res.json({ files });
});

// GET /api/files/:file_id/meta — get file metadata
router.get('/:file_id/meta', requireAuth, (req, res) => {
  const meta = vault.getFileMeta(req.params.file_id);
  if (!meta) return res.status(404).json({ error: 'FILE_NOT_FOUND' });

  const policy = vault.getPolicy(req.params.file_id);
  if (policy.owner_id !== req.user.id && !policy.allowlist.includes(req.user.id)) {
    return res.status(403).json({ error: 'FORBIDDEN' });
  }

  res.json(meta);
});

// GET /api/files/:file_id/access — receiver requests access
router.get('/:file_id/access', requireAuth, (req, res) => {
  const { file_id } = req.params;
  const user_id = req.user.id;
  const device_id = req.headers['x-device-id'] || 'unknown';
  const ip = req.ip;

  const check = vault.checkPolicy(file_id, user_id);

  if (!check.ok) {
    audit.log({
      action: 'ACCESS_DENIED',
      file_id,
      user_id,
      device_id,
      ip,
      reason: check.reason,
      owner_id: vault.getPolicy(file_id)?.owner_id
    });
    const status = check.reason === 'FILE_NOT_FOUND' ? 404 : 403;
    return res.status(status).json({ error: check.reason });
  }

  const baseUrl = `${req.protocol}://${req.get('host')}`;
  const { signed_url, expiresAt } = vault.generateSignedUrl(file_id, user_id, baseUrl);

  vault.incrementViews(file_id);

  const policy = vault.getPolicy(file_id);
  const views_remaining = policy.ttl_views !== null
    ? Math.max(0, policy.ttl_views - policy.views_count)
    : null;

  audit.log({
    action: 'FILE_ACCESSED',
    file_id,
    user_id,
    device_id,
    ip,
    owner_id: policy.owner_id,
    filename: vault.getFileMeta(file_id)?.originalName
  });

  res.json({
    policy_ok: true,
    signed_url,
    expires_at: expiresAt,
    viewer_config: {
      download: policy.can_download,
      print: false,
      copy: false,
      ttl: 60
    },
    views_remaining
  });
});

// GET /api/files/serve/:token — serve the actual file via signed URL
router.get('/serve/:token', (req, res) => {
  const result = vault.consumeSignedUrl(req.params.token);
  if (!result.ok) {
    return res.status(403).send(`
      <html><body style="font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#fef2f2;">
        <div style="text-align:center;">
          <div style="font-size:48px;">🔒</div>
          <h2 style="color:#dc2626;">Acceso denegado</h2>
          <p style="color:#6b7280;">${result.reason === 'FILE_REVOKED' ? 'Este archivo fue revocado por el remitente.' : 'El enlace expiró. Solicite acceso nuevamente.'}</p>
        </div>
      </body></html>
    `);
  }

  const file = vault.getFileData(result.file_id);
  if (!file) return res.status(404).send('File not found');

  res.set({
    'Content-Type': file.mimeType,
    'Content-Disposition': 'inline',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'X-Frame-Options': 'SAMEORIGIN',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline';"
  });

  res.send(file.buffer);
});

// PATCH /api/files/:file_id/policy — revoke or update policy
router.patch('/:file_id/policy', requireAuth, requireRole('sender'), (req, res) => {
  const { file_id } = req.params;
  const { active, allowlist } = req.body;

  if (active === false) {
    const result = vault.revokeFile(file_id, req.user.id);
    if (!result.ok) {
      return res.status(result.reason === 'NOT_OWNER' ? 403 : 404).json({ error: result.reason });
    }

    audit.log({
      action: 'FILE_REVOKED',
      file_id,
      user_id: req.user.id,
      owner_id: req.user.id,
      filename: vault.getFileMeta(file_id)?.originalName
    });

    return res.json({ revoked: true, revoked_at: new Date().toISOString() });
  }

  if (allowlist) {
    const result = vault.updateAllowlist(file_id, req.user.id, allowlist);
    if (!result.ok) {
      return res.status(result.reason === 'NOT_OWNER' ? 403 : 404).json({ error: result.reason });
    }
    audit.log({
      action: 'ALLOWLIST_UPDATED',
      file_id,
      user_id: req.user.id,
      owner_id: req.user.id,
      new_allowlist: allowlist
    });
    return res.json({ ok: true, allowlist });
  }

  res.status(400).json({ error: 'NOTHING_TO_UPDATE' });
});

// POST /api/files/forward — attempt to forward
router.post('/forward', requireAuth, (req, res) => {
  const { file_id, to } = req.body;
  const requester_id = req.user.id;
  const device_id = req.headers['x-device-id'] || 'unknown';
  const ip = req.ip;

  if (!file_id || !to) return res.status(400).json({ error: 'MISSING_FIELDS' });

  const policy = vault.getPolicy(file_id);
  const check = vault.checkForwardPermission(file_id, requester_id, to);

  audit.log({
    action: check.ok ? 'FORWARD_ALLOWED' : 'FORWARD_BLOCKED',
    file_id,
    user_id: requester_id,
    target_id: to,
    device_id,
    ip,
    owner_id: policy?.owner_id,
    reason: check.ok ? null : check.reason,
    filename: vault.getFileMeta(file_id)?.originalName
  });

  if (!check.ok) {
    return res.status(403).json({
      error: check.reason,
      message: 'No tienes permiso para compartir este archivo.'
    });
  }

  res.json({ ok: true, message: 'Forward permitido por la política del archivo.' });
});

module.exports = router;
