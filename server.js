require('dotenv').config();

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { createClient } = require('redis');
const cloudinary = require('cloudinary').v2;

const root = __dirname;
const port = Number(process.env.PORT || 3000);
const types = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.json':'application/json; charset=utf-8', '.svg':'image/svg+xml' };
const database = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
}) : null;
const redis = process.env.REDIS_URL ? createClient({ url: process.env.REDIS_URL }) : null;
const status = { database: 'not_configured', redis: 'not_configured', cloudinary: 'not_configured' };
const jwtSecret = process.env.JWT_SECRET;
const cloudConfig = getCloudinaryConfig();
const schema = fs.readFileSync(path.join(root, 'database.sql'), 'utf8');

if (database) database.on('error', error => console.error('PostgreSQL client error:', error.message));
if (redis) redis.on('error', error => console.error('Redis client error:', error.message));
if (cloudConfig) {
  cloudinary.config({ ...cloudConfig, secure: true });
  status.cloudinary = 'configured';
}

function getCloudinaryConfig() {
  const cloudName = process.env.CLOUDINARY_CLOUD_NAME;
  const apiKey = process.env.CLOUDINARY_API_KEY;
  const apiSecret = process.env.CLOUDINARY_API_SECRET;
  if (cloudName && apiKey && apiSecret) return { cloud_name: cloudName, api_key: apiKey, api_secret: apiSecret };

  const cloudinaryUrl = process.env.CLOUDINARY_URL;
  if (!cloudinaryUrl) return null;
  try {
    const parsed = new URL(cloudinaryUrl);
    if (parsed.protocol !== 'cloudinary:') throw new Error('CLOUDINARY_URL must use the cloudinary:// scheme');
    return {
      cloud_name: parsed.hostname,
      api_key: decodeURIComponent(parsed.username),
      api_secret: decodeURIComponent(parsed.password)
    };
  } catch (error) {
    console.error('Invalid Cloudinary configuration:', error.message);
    return null;
  }
}

function sendJson(res, code, payload) {
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  res.end(JSON.stringify(payload));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    let tooLarge = false;
    req.on('data', chunk => {
      if (tooLarge) return;
      body += chunk;
      if (body.length > 64 * 1024) {
        tooLarge = true;
        body = '';
      }
    });
    req.on('end', () => {
      if (tooLarge) {
        reject(Object.assign(new Error('Request body is too large'), { statusCode: 413 }));
        return;
      }
      try {
        const parsed = body ? JSON.parse(body) : {};
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(Object.assign(new Error('Request body must be a JSON object'), { statusCode: 400 }));
          return;
        }
        resolve(parsed);
      }
      catch { reject(Object.assign(new Error('Request body must be valid JSON'), { statusCode: 400 })); }
    });
    req.on('error', reject);
  });
}

function requireServices(res, names) {
  const unavailable = names.filter(name => status[name] !== 'connected' && status[name] !== 'configured');
  if (!jwtSecret || jwtSecret.length < 32) unavailable.push('JWT_SECRET');
  if (unavailable.length) {
    sendJson(res, 503, { error: `Configure the required services before using this endpoint: ${[...new Set(unavailable)].join(', ')}` });
    return false;
  }
  return true;
}

async function authenticate(req, res) {
  if (!requireServices(res, [])) return null;
  const authorization = req.headers.authorization || '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    sendJson(res, 401, { error: 'A Bearer access token is required' });
    return null;
  }
  try {
    return jwt.verify(match[1], jwtSecret);
  } catch {
    sendJson(res, 401, { error: 'The access token is invalid or expired' });
    return null;
  }
}

async function enforceRateLimit(req, res) {
  if (!requireServices(res, ['redis'])) return false;
  const minute = Math.floor(Date.now() / 60000);
  const key = `ratelimit:${req.socket.remoteAddress || 'unknown'}:${minute}`;
  const count = await redis.incr(key);
  if (count === 1) await redis.expire(key, 60);
  res.setHeader('x-ratelimit-limit', '60');
  res.setHeader('x-ratelimit-remaining', String(Math.max(0, 60 - count)));
  if (count > 60) {
    sendJson(res, 429, { error: 'Rate limit exceeded; try again in a minute' });
    return false;
  }
  return true;
}

function extractHashtags(caption) {
  return [...new Set((caption.match(/#[\p{L}\p{N}_]+/gu) || []).map(tag => tag.slice(1).toLowerCase()))];
}

function isCloudinaryImage(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' &&
      parsed.hostname === 'res.cloudinary.com' &&
      parsed.pathname.startsWith(`/${cloudConfig.cloud_name}/image/upload/`);
  } catch {
    return false;
  }
}

async function handleApi(req, res, url) {
  if (url.pathname === '/api/health' && req.method === 'GET') {
    const ready = Boolean(database && redis && cloudConfig && jwtSecret && jwtSecret.length >= 32) &&
      status.database === 'connected' && status.redis === 'connected';
    sendJson(res, ready ? 200 : 503, {
      status: ready ? 'ready' : 'not_ready',
      providers: status,
      authentication: jwtSecret && jwtSecret.length >= 32 ? 'configured' : 'not_configured'
    });
    return;
  }

  if (!url.pathname.startsWith('/api/v1/')) {
    sendJson(res, 404, { error: 'API route not found' });
    return;
  }
  if (!await enforceRateLimit(req, res)) return;

  if (url.pathname === '/api/v1/auth/register' && req.method === 'POST') {
    if (!requireServices(res, ['database'])) return;
    if (!jwtSecret || jwtSecret.length < 32) {
      sendJson(res, 503, { error: 'Configure JWT_SECRET with at least 32 characters' });
      return;
    }
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const passwordBytes = Buffer.byteLength(password, 'utf8');
    if (!/^[a-z0-9._]{3,30}$/.test(username) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || passwordBytes > 72) {
      sendJson(res, 400, { error: 'Provide a valid username and email, and a password of at least 12 characters and no more than 72 UTF-8 bytes' });
      return;
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await database.query(
      'INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id, username, email, created_at',
      [username, email, passwordHash]
    );
    const user = result.rows[0];
    sendJson(res, 201, { user, access_token: jwt.sign({ sub: String(user.id), username: user.username }, jwtSecret, { expiresIn: '15m' }), token_type: 'Bearer' });
    return;
  }

  if (url.pathname === '/api/v1/auth/login' && req.method === 'POST') {
    if (!requireServices(res, ['database'])) return;
    if (!jwtSecret || jwtSecret.length < 32) {
      sendJson(res, 503, { error: 'Configure JWT_SECRET with at least 32 characters' });
      return;
    }
    const body = await readJson(req);
    const identity = String(body.identity || '').trim().toLowerCase();
    const result = await database.query(
      'SELECT id, username, email, password_hash FROM users WHERE username = $1 OR email = $1 LIMIT 1',
      [identity]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(String(body.password || ''), user.password_hash))) {
      sendJson(res, 401, { error: 'Invalid username/email or password' });
      return;
    }
    sendJson(res, 200, {
      user: { id: user.id, username: user.username, email: user.email },
      access_token: jwt.sign({ sub: String(user.id), username: user.username }, jwtSecret, { expiresIn: '15m' }),
      token_type: 'Bearer'
    });
    return;
  }

  if (url.pathname === '/api/v1/posts/upload-signature' && req.method === 'POST') {
    const user = await authenticate(req, res);
    if (!user) return;
    if (!requireServices(res, ['cloudinary'])) return;
    const timestamp = Math.floor(Date.now() / 1000);
    const folder = `instacloud/users/${user.sub}`;
    const transformation = 'c_limit,h_800,w_800,q_auto,f_auto';
    const signature = cloudinary.utils.api_sign_request({ folder, timestamp, transformation }, cloudConfig.api_secret);
    sendJson(res, 200, {
      cloud_name: cloudConfig.cloud_name,
      api_key: cloudConfig.api_key,
      timestamp,
      folder,
      transformation,
      signature
    });
    return;
  }

  if (url.pathname === '/api/v1/posts' && req.method === 'POST') {
    const user = await authenticate(req, res);
    if (!user) return;
    if (!requireServices(res, ['database', 'redis', 'cloudinary'])) return;
    const body = await readJson(req);
    const imageUrl = String(body.image_url || '');
    const caption = String(body.caption || '').trim();
    if (!isCloudinaryImage(imageUrl) || caption.length > 2200) {
      sendJson(res, 400, { error: 'Provide a Cloudinary image URL and a caption no longer than 2200 characters' });
      return;
    }
    const hashtags = extractHashtags(caption);
    const result = await database.query(
      'INSERT INTO posts (user_id, image_url, caption, hashtags) VALUES ($1, $2, $3, $4) RETURNING id, user_id, image_url, caption, hashtags, likes_count, created_at',
      [user.sub, imageUrl, caption, hashtags]
    );
    await redis.del('feed:latest');
    sendJson(res, 201, { post: result.rows[0] });
    return;
  }

  if (url.pathname === '/api/v1/feed' && req.method === 'GET') {
    const user = await authenticate(req, res);
    if (!user) return;
    if (!requireServices(res, ['database', 'redis'])) return;
    const cached = await redis.get('feed:latest');
    if (cached) {
      sendJson(res, 200, { posts: JSON.parse(cached), source: 'cache' });
      return;
    }
    const result = await database.query(
      `SELECT p.id, p.user_id, u.username, p.image_url, p.caption, p.hashtags, p.likes_count, p.created_at
       FROM posts p JOIN users u ON u.id = p.user_id
       ORDER BY p.created_at DESC, p.id DESC LIMIT 20`
    );
    await redis.set('feed:latest', JSON.stringify(result.rows), { EX: 30 });
    sendJson(res, 200, { posts: result.rows, source: 'database' });
    return;
  }

  sendJson(res, 404, { error: 'API route not found' });
}

async function initializeProviders() {
  if (database) {
    try {
      await database.query(schema);
      status.database = 'connected';
      console.log('PostgreSQL connected and schema is ready');
    } catch (error) {
      status.database = 'error';
      console.error('PostgreSQL initialization failed:', error.message);
    }
  }
  if (redis) {
    try {
      await redis.connect();
      status.redis = 'connected';
      console.log('Redis connected');
    } catch (error) {
      status.redis = 'error';
      console.error('Redis connection failed:', error.message);
    }
  }
  if (!database || !redis || !cloudConfig || !jwtSecret || jwtSecret.length < 32) {
    console.warn('Cloud API is not fully configured. See .env.example and SETUP_GUIDE.md.');
  }
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
      return;
    }
    if (url.pathname === '/health') {
      sendJson(res, 200, { status: 'ok', app: 'instacloud' });
      return;
    }
    const requested = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname);
    const file = path.resolve(root, `.${requested}`);
    if (!file.startsWith(root + path.sep) && file !== path.join(root, 'index.html')) {
      res.writeHead(403); res.end('Forbidden'); return;
    }
    fs.readFile(file, (err, body) => {
      if (err) { res.writeHead(404, { 'content-type':'text/plain; charset=utf-8' }); res.end('Not found'); return; }
      res.writeHead(200, { 'content-type':types[path.extname(file)] || 'application/octet-stream', 'x-content-type-options':'nosniff' });
      res.end(body);
    });
  } catch (error) {
    console.error('Request failed:', error.message);
    if (!res.headersSent) sendJson(res, error.statusCode || 500, { error: error.statusCode ? error.message : 'Internal server error' });
    else res.destroy();
  }
}).listen(port, '0.0.0.0', () => {
  console.log(`InstaCloud is ready on port ${port}`);
  initializeProviders().catch(error => console.error('Provider initialization failed:', error.message));
});
