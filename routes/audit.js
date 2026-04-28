const express = require('express');
const router = express.Router();
const { requireAuth, requireRole } = require('../auth');
const auditModule = require('../audit');

// GET /api/audit — get audit log (sender sees only their files)
router.get('/', requireAuth, requireRole('sender'), (req, res) => {
  const { file_id, action } = req.query;
  const entries = auditModule.getLog({
    file_id,
    action,
    owner_id: req.user.id
  });
  res.json({ entries, total: entries.length });
});

module.exports = router;
