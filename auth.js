const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(64).toString('hex');
const JWT_EXPIRES = '8h';

const users = {
  'sender_001': { id: 'sender_001', name: 'Lic. Carlos Mendoza', role: 'sender', password: 'sender123' },
  'sender_002': { id: 'sender_002', name: 'Dra. Ana Pérez', role: 'sender', password: 'sender456' },
  'receiver_001': { id: 'receiver_001', name: 'Empresa ABC S.A.', role: 'receiver', password: 'receiver123' },
  'receiver_002': { id: 'receiver_002', name: 'Juan Ramírez', role: 'receiver', password: 'receiver456' },
  'receiver_003': { id: 'receiver_003', name: 'Notaría Del Valle', role: 'receiver', password: 'receiver789' }
};

function login(userId, password) {
  const user = users[userId];
  if (!user) return { ok: false, reason: 'USER_NOT_FOUND' };
  if (user.password !== password) return { ok: false, reason: 'INVALID_PASSWORD' };
  const token = jwt.sign(
    { sub: user.id, name: user.name, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES }
  );
  return { ok: true, token, user: { id: user.id, name: user.name, role: user.role } };
}

function verifyToken(token) {
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    return { ok: true, user: { id: payload.sub, name: payload.name, role: payload.role } };
  } catch (e) {
    return { ok: false, reason: e.message };
  }
}

function requireAuth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) return res.status(401).json({ error: 'NO_TOKEN' });
  const token = header.slice(7);
  const result = verifyToken(token);
  if (!result.ok) return res.status(401).json({ error: 'INVALID_TOKEN', detail: result.reason });
  req.user = result.user;
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (req.user.role !== role) return res.status(403).json({ error: 'FORBIDDEN', required_role: role });
    next();
  };
}

function listReceivers() {
  return Object.values(users).filter(u => u.role === 'receiver').map(u => ({ id: u.id, name: u.name }));
}

function getUserById(id) { return users[id] || null; }

module.exports = { login, verifyToken, requireAuth, requireRole, listReceivers, getUserById };
