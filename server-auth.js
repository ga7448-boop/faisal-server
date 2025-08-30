/**
 * Legal Video Uploader + Simple Auth — server-auth.js (Styled Version)
 * -------------------------------------------------------------------
 * - Adds CSS + background wallpaper
 * - All HTML pages now load style.css
 */

const express = require('express');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const mime = require('mime-types');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcrypt');
const session = require('express-session');

const app = express();
const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'videos.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

// ensure folders
for (const d of [DATA_DIR, UPLOAD_DIR]) if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify([]));
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, JSON.stringify([]));

// middleware
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'change_this_in_prod',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 24 }, // 1 day
}));

// serve static (for CSS + images)
app.use(express.static('public'));

// --- Users tiny DB ---
function readUsers() { try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return []; } }
function writeUsers(u){ fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2)); }

async function createUser(username, password) {
  const users = readUsers();
  if (users.find(u => u.username === username)) throw new Error('exists');
  const hash = await bcrypt.hash(password, 10);
  users.push({ id: uuidv4(), username, passwordHash: hash, createdAt: Date.now() });
  writeUsers(users);
}

async function verifyUser(username, password) {
  const users = readUsers();
  const u = users.find(x => x.username === username);
  if (!u) return null;
  const ok = await bcrypt.compare(password, u.passwordHash);
  return ok ? u : null;
}

// create default admin
(async () => {
  try {
    const users = readUsers();
    if (users.length === 0) {
      await createUser('admin', 'change_me_123');
      console.log('Created default user: admin (password: change_me_123) — change immediately');
    }
  } catch (e) { console.error(e); }
})();

// --- Multer (uploads) ---
const MAX_SIZE_BYTES = 2 * 1024 * 1024 * 1024;
const allowed = new Set(['video/mp4','video/webm','video/ogg','video/quicktime','video/x-msvideo','video/x-matroska']);
const storage = multer.diskStorage({ destination: UPLOAD_DIR, filename: (req,file,cb)=> cb(null, `${uuidv4()}.${mime.extension(file.mimetype)||'bin'}`) });
const upload = multer({ storage, limits:{ fileSize: MAX_SIZE_BYTES }, fileFilter: (req,file,cb)=> allowed.has(file.mimetype)?cb(null,true):cb(new Error('unsupported')) });

// --- Simple helpers for videos ---
function readDB(){ try { return JSON.parse(fs.readFileSync(DB_FILE,'utf8')); } catch { return []; } }
function writeDB(list){ fs.writeFileSync(DB_FILE, JSON.stringify(list, null, 2)); }

// --- Auth middleware ---
function requireAuth(req,res,next){ if (req.session && req.session.userId) return next(); res.redirect('/login'); }

// --- Routes: register/login/logout ---
app.get('/register', (req,res)=>{
  res.send(`<!doctype html>
<html>
<head><link rel="stylesheet" href="/style.css"></head>
<body>
  <h1>Register</h1>
  <form method="post" action="/register">
    <input name="username" required placeholder="username"/>
    <input name="password" type="password" required placeholder="password"/>
    <button>Create account</button>
  </form>
  <p><a href="/login">Already have account? Login</a></p>
</body></html>`);
});
app.post('/register', async (req,res)=>{
  try { await createUser(req.body.username, req.body.password); res.redirect('/login'); } catch (e){ res.status(400).send('Unable to create user'); }
});

app.get('/login', (req,res)=>{
  res.send(`<!doctype html>
<html>
<head><link rel="stylesheet" href="/style.css"></head>
<body>
  <h1>Login</h1>
  <form method="post" action="/login">
    <input name="username" required placeholder="username"/>
    <input name="password" type="password" required placeholder="password"/>
    <button>Login</button>
  </form>
  <p><a href="/register">Create new account</a></p>
</body></html>`);
});
app.post('/login', async (req,res)=>{
  const user = await verifyUser(req.body.username, req.body.password);
  if (!user) return res.status(401).send('Invalid');
  req.session.userId = user.id;
  req.session.username = user.username;
  res.redirect('/');
});
app.post('/logout', (req,res)=>{ req.session.destroy(()=>res.redirect('/')); });

// --- Home page ---
app.get('/', (req,res)=>{
  const list = readDB().sort((a,b)=>b.createdAt - a.createdAt);
  const user = req.session.username;
  res.send(`<!doctype html>
<html>
<head><link rel="stylesheet" href="/style.css"></head>
<body>
  <h1>My Legal Videos</h1>
  <p>
    ${user?`Logged in as <strong>${user}</strong> | 
    <form style="display:inline" method=post action=/logout><button>Logout</button></form>`:
    '<a href="/login">Login</a> | <a href="/register">Register</a>'}
  </p>

  <h2>Upload (protected)</h2>
  ${user?`<form method="post" action="/upload" enctype="multipart/form-data">
      <input name=title placeholder="title"/>
      <input type=file name=video required/>
      <button>Upload</button>
    </form>`:'<em>Login to upload</em>'}

  <h2>Library</h2>
  <ul>
    ${list.map(v=>`<li>${v.title||v.originalName} — 
      <a href=/watch/${v.id}>Play</a> | 
      <a href=/download/${v.id}>Download</a></li>`).join('')}
  </ul>
</body></html>`);
});

// --- Upload (protected) ---
app.post('/upload', (req,res,next)=>{
  if (!req.session.userId) return res.status(401).send('Login required');
  upload.single('video')(req,res, async (err)=>{
    if (err) return res.status(400).send('Upload error');
    const file = req.file;
    const list = readDB();
    const id = uuidv4();
    list.push({ id, title: (req.body.title||'').trim(), originalName: file.originalname, filename: path.basename(file.path), path: file.path, mimetype: file.mimetype, size: file.size, createdAt: Date.now(), owner: req.session.userId });
    writeDB(list);
    res.redirect('/');
  });
});

// --- Watch/Stream/Download ---
app.get('/watch/:id', (req,res)=>{
  const item = readDB().find(v=>v.id===req.params.id);
  if(!item) return res.status(404).send('Not found');
  res.send(`<!doctype html>
<html>
<head><link rel="stylesheet" href="/style.css"></head>
<body>
  <h1>${item.title||item.originalName}</h1>
  <video controls style="width:100%">
    <source src="/stream/${item.id}" type="${item.mimetype}">
  </video>
  <p><a href="/">Back</a></p>
</body></html>`);
});

app.get('/stream/:id', (req,res)=>{
  const item = readDB().find(v=>v.id===req.params.id);
  if(!item) return res.status(404).send('Not found');
  const stat=fs.statSync(item.path);
  const fileSize=stat.size;
  const range=req.headers.range;
  if (range) {
    const parts = range.replace(/bytes=/,'').split('-');
    const start=parseInt(parts[0],10);
    const end=parts[1]?parseInt(parts[1],10):fileSize-1;
    if(start>=fileSize||end>=fileSize){
      res.status(416).set({'Content-Range':`bytes */${fileSize}`}).end();
      return;
    }
    const chunkSize=end-start+1;
    const stream=fs.createReadStream(item.path,{start,end});
    res.writeHead(206, {
      'Content-Range':`bytes ${start}-${end}/${fileSize}`,
      'Accept-Ranges':'bytes',
      'Content-Length':chunkSize,
      'Content-Type':item.mimetype||'application/octet-stream'
    });
    stream.pipe(res);
  } else {
    res.writeHead(200, {
      'Content-Length':fileSize,
      'Content-Type':item.mimetype||'application/octet-stream',
      'Accept-Ranges':'bytes'
    });
    fs.createReadStream(item.path).pipe(res);
  }
});

app.get('/download/:id', (req,res)=>{
  const item = readDB().find(v=>v.id===req.params.id);
  if(!item) return res.status(404).send('Not found');
  res.download(item.path, item.originalName);
});

// --- Delete (owner-only) ---
app.delete('/video/:id', (req,res)=>{
  const list = readDB();
  const idx = list.findIndex(v=>v.id===req.params.id);
  if(idx===-1) return res.status(404).json({error:'not found'});
  if(list[idx].owner !== req.session.userId) return res.status(403).json({error:'forbidden'});
  try{ fs.unlinkSync(list[idx].path);}catch(e){}
  list.splice(idx,1); writeDB(list);
  res.json({ok:true});
});

app.listen(PORT, ()=>console.log(`Server with auth + styled UI running at http://localhost:${PORT}`));
