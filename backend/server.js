const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const express = require('express');
const cors = require('cors');
const db = require('./config/db');
const { restoreWatchers } = require('./services/monitorService');

const authRoutes = require('./routes/authRoutes');
const scanRoutes = require('./routes/scanRoutes');
const fileRoutes = require('./routes/fileRoutes');
const reportRoutes = require('./routes/reportRoutes');
const monitorRoutes = require('./routes/monitorRoutes');

const app = express();
const PORT = Number(process.env.PORT || 4500);
const FRONTEND_DIR = path.resolve(__dirname, '..', 'frontend');

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'Personal Data Guardian API',
    database: db.getDbStatus(),
    timestamp: new Date().toISOString()
  });
});

app.use('/api', authRoutes);
app.use('/api', scanRoutes);
app.use('/api', fileRoutes);
app.use('/api', reportRoutes);
app.use('/api', monitorRoutes);

app.use(express.static(FRONTEND_DIR));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(path.join(FRONTEND_DIR, 'index.html'));
});

async function startServer() {
  const dbStatus = await db.initDatabase();
  await restoreWatchers();
  const server = app.listen(PORT, () => {
    console.log(`[PDG] Server running at http://localhost:${PORT} (DB: ${dbStatus.engine})`);
  });
  return server;
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error('[PDG] Fatal startup error:', err);
    process.exit(1);
  });
}

module.exports = { app, startServer };
