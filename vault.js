const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const MASTER_KEY = process.env.VAULT_KEY
  ? Buffer.from(process.env.VAULT_KEY, 'hex')
  : crypto.randomBytes(32);

// In-memory stores
const fileStore = {};      // file_id -> { encryptedData, iv, authTag, mimeType, originalName, size }
const policyStore = {};    // file_id -> policy object
const signedUrlStore = {}; // token -> { file_id, expiresAt, used }
const blacklist = new Set(); // revoked file_ids

function encrypt(buffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return { encryptedData: encrypted, iv, authTag };
}

function decrypt(encryptedData, iv, authTag) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(encryptedData), decipher.final()]);
}

function storeFile(fileBuffer, mimeType, originalName, senderId, policy) {
  const file_id = uuidv4();
  const { encryptedData, iv, authTag } = encrypt(fileBuffer);

  fileStore[file_id] = {
    encryptedData,
    iv,
    authTag,
    mimeType,
    originalName,
    size: fileBuffer.length,
    uploadedAt: new Date().toISOString()
  };

  policyStore[file_id] = {
    active: true,
    owner_id: senderId,
    allowlist: policy.allowlist || [],
    can_forward: policy.can_forward === true,
    can_download: policy.can_download === true,
    ttl_views: policy.ttl_views || null,
    views_count: 0,
    expiry: policy.expiry || null,
    alert_on_forward_attempt: policy.alert_on_forward_attempt !== false,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  };

  return file_id;
}

function checkPolicy(file_id, user_id) {
  if (blacklist.has(file_id)) return { ok: false, reason: 'FILE_REVOKED' };

  const policy = policyStore[file_id];
  if (!policy) return { ok: false, reason: 'FILE_NOT_FOUND' };
  if (!policy.active) return { ok: false, reason: 'FILE_REVOKED' };
  if (policy.expiry && new Date() > new Date(policy.expiry)) return { ok: false, reason: 'FILE_EXPIRED' };
  if (!policy.allowlist.includes(user_id)) return { ok: false, reason: 'USER_NOT_IN_ALLOWLIST' };
  if (policy.ttl_views !== null && policy.views_count >= policy.ttl_views) return { ok: false, reason: 'VIEW_LIMIT_REACHED' };

  return { ok: true, policy };
}

function checkForwardPermission(file_id, requester_id, target_id) {
  const policy = policyStore[file_id];
  if (!policy) return { ok: false, reason: 'FILE_NOT_FOUND' };
  if (!policy.active || blacklist.has(file_id)) return { ok: false, reason: 'FILE_REVOKED' };
  if (!policy.can_forward) return { ok: false, reason: 'FORWARD_NOT_ALLOWED' };
  if (!policy.allowlist.includes(target_id)) return { ok: false, reason: 'TARGET_NOT_IN_ALLOWLIST' };
  return { ok: true };
}

function generateSignedUrl(file_id, user_id, baseUrl) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 60 * 1000); // 60 seconds

  signedUrlStore[token] = { file_id, user_id, expiresAt, used: false };

  // Auto-expire from memory after 65s
  setTimeout(() => { delete signedUrlStore[token]; }, 65000);

  return { signed_url: `${baseUrl}/api/files/serve/${token}`, expiresAt };
}

function consumeSignedUrl(token) {
  const entry = signedUrlStore[token];
  if (!entry) return { ok: false, reason: 'INVALID_OR_EXPIRED_TOKEN' };
  if (new Date() > entry.expiresAt) {
    delete signedUrlStore[token];
    return { ok: false, reason: 'TOKEN_EXPIRED' };
  }
  if (blacklist.has(entry.file_id)) {
    delete signedUrlStore[token];
    return { ok: false, reason: 'FILE_REVOKED' };
  }
  // Don't mark as used so viewer can reload within TTL
  return { ok: true, file_id: entry.file_id };
}

function revokeFile(file_id, sender_id) {
  const policy = policyStore[file_id];
  if (!policy) return { ok: false, reason: 'FILE_NOT_FOUND' };
  if (policy.owner_id !== sender_id) return { ok: false, reason: 'NOT_OWNER' };

  policy.active = false;
  policy.updated_at = new Date().toISOString();
  blacklist.add(file_id);

  // Kill all signed urls for this file
  for (const [token, entry] of Object.entries(signedUrlStore)) {
    if (entry.file_id === file_id) delete signedUrlStore[token];
  }

  return { ok: true };
}

function incrementViews(file_id) {
  if (policyStore[file_id]) policyStore[file_id].views_count++;
}

function getFileData(file_id) {
  const meta = fileStore[file_id];
  if (!meta) return null;
  const decrypted = decrypt(meta.encryptedData, meta.iv, meta.authTag);
  return { buffer: decrypted, mimeType: meta.mimeType, originalName: meta.originalName };
}

function getFileMeta(file_id) {
  const f = fileStore[file_id];
  const p = policyStore[file_id];
  if (!f || !p) return null;
  return {
    file_id,
    originalName: f.originalName,
    mimeType: f.mimeType,
    size: f.size,
    uploadedAt: f.uploadedAt,
    policy: { ...p, encryptedData: undefined }
  };
}

function getPolicy(file_id) {
  return policyStore[file_id] || null;
}

function updateAllowlist(file_id, sender_id, allowlist) {
  const policy = policyStore[file_id];
  if (!policy) return { ok: false, reason: 'FILE_NOT_FOUND' };
  if (policy.owner_id !== sender_id) return { ok: false, reason: 'NOT_OWNER' };
  policy.allowlist = allowlist;
  policy.updated_at = new Date().toISOString();
  return { ok: true };
}

function listOwnerFiles(owner_id) {
  return Object.keys(policyStore)
    .filter(id => policyStore[id].owner_id === owner_id)
    .map(id => getFileMeta(id))
    .filter(Boolean);
}

module.exports = {
  storeFile,
  checkPolicy,
  checkForwardPermission,
  generateSignedUrl,
  consumeSignedUrl,
  revokeFile,
  incrementViews,
  getFileData,
  getFileMeta,
  getPolicy,
  updateAllowlist,
  listOwnerFiles
};
