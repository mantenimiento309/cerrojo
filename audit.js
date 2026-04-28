const { v4: uuidv4 } = require('uuid');

const auditLog = [];

function log(event) {
  const entry = {
    id: uuidv4(),
    timestamp: new Date().toISOString(),
    ...event
  };
  auditLog.unshift(entry); // newest first
  if (auditLog.length > 1000) auditLog.pop(); // keep last 1000
  return entry;
}

function getLog(filters = {}) {
  let result = [...auditLog];
  if (filters.file_id) result = result.filter(e => e.file_id === filters.file_id);
  if (filters.user_id) result = result.filter(e => e.user_id === filters.user_id);
  if (filters.action) result = result.filter(e => e.action === filters.action);
  if (filters.owner_id) result = result.filter(e => e.owner_id === filters.owner_id);
  return result;
}

module.exports = { log, getLog };
