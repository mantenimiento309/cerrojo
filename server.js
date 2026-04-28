require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const { login, listReceivers, requireAuth } = require('./auth');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Auth routes
app.post('/api/auth/login', (req, res) => {
  const { user_id, password } = req.body;
  if (!user_id || !password) return res.status(400).json({ error: 'MISSING_FIELDS' });
  const result = login(user_id, password);
  if (!result.ok) return res.status(401).json({ error: result.reason });
  res.json(result);
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.get('/api/auth/receivers', requireAuth, (req, res) => {
  res.json({ receivers: listReceivers() });
});

// File routes
app.use('/api/files', require('./routes/files'));

// Audit routes
app.use('/api/audit', require('./routes/audit'));

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Catch-all: serve index for SPA routing
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Cerrojo server running on port ${PORT}`);
});
