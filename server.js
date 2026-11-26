const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');

const app = express();
app.set('trust proxy', 1); // HTTPS terminates at the hosting proxy
const SESSION_SECRET = process.env.SESSION_SECRET;
if (process.env.NODE_ENV === 'production' && !SESSION_SECRET) {
  throw new Error('Set SESSION_SECRET in the hosting environment before production launch.');
}
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'eschool.sqlite'));
db.exec(`PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','teacher')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS materials (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 subject TEXT NOT NULL,
 grade TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'Матеріал',
 description TEXT NOT NULL,
 author_id INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tests (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 subject TEXT NOT NULL,
 grade TEXT NOT NULL,
 questions_json TEXT NOT NULL,
 author_id INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS test_attempts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 test_id INTEGER NOT NULL REFERENCES tests(id),
 student_id INTEGER NOT NULL REFERENCES users(id),
 score INTEGER NOT NULL,
 total INTEGER NOT NULL,
 submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);`);

app.use(express.json({ limit: '100kb' }));
app.use(session({
  name: 'eschool.sid',
  secret: SESSION_SECRET || 'development-only-secret-change-before-publishing',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const safeUser = u => ({ id: u.id, name: u.name, email: u.email, role: u.role });
function auth(req, res, next) { if (!req.session.user) return res.status(401).json({error:'Увійдіть у свій акаунт.'}); next(); }
function teacher(req, res, next) { if (!req.session.user || req.session.user.role !== 'teacher') return res.status(403).json({error:'Публікувати матеріали може вчитель.'}); next(); }

app.get('/api/me', (req,res) => res.json({user:req.session.user || null}));
app.post('/api/register', async (req,res) => {
  const {name,email,password,role='student'} = req.body || {};
  if (!name || !email || !password || String(name).trim().length < 2 || String(password).length < 8) return res.status(400).json({error:'Вкажіть ім’я, email і пароль щонайменше з 8 символів.'});
  if (!['student','teacher'].includes(role)) return res.status(400).json({error:'Неприпустима роль.'});
  try {
    const hash = await bcrypt.hash(String(password), 10);
    const result = db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)').run(String(name).trim().slice(0,80),String(email).trim().toLowerCase(),hash,role);
    const user = safeUser(db.prepare('SELECT id,name,email,role FROM users WHERE id=?').get(Number(result.lastInsertRowid)));
    req.session.user = user; res.json({user});
  } catch(e) { res.status(409).json({error:'Такий email уже зареєстрований.'}); }
});
app.post('/api/login', async (req,res) => {
  const {email,password} = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(String(email||'').trim().toLowerCase());
  if (!u || !(await bcrypt.compare(String(password||''),u.password_hash))) return res.status(401).json({error:'Неправильний email або пароль.'});
  req.session.user = safeUser(u); res.json({user:req.session.user});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/materials',(req,res)=>{
  const q = String(req.query.q||'').trim().slice(0,100);
  const rows = q ? db.prepare(`SELECT m.id,m.title,m.subject,m.grade,m.kind,m.description,m.created_at,u.name author FROM materials m JOIN users u ON u.id=m.author_id WHERE m.title LIKE ? OR m.subject LIKE ? OR m.description LIKE ? ORDER BY m.id DESC LIMIT 60`).all(`%${q}%`,`%${q}%`,`%${q}%`) : db.prepare(`SELECT m.id,m.title,m.subject,m.grade,m.kind,m.description,m.created_at,u.name author FROM materials m JOIN users u ON u.id=m.author_id ORDER BY m.id DESC LIMIT 60`).all();
  res.json({materials:rows});
});
app.post('/api/materials',teacher,(req,res)=>{
  const {title,subject,grade,kind='Матеріал',description=''} = req.body||{};
  if(!title||!subject||!grade||!description) return res.status(400).json({error:'Заповніть усі поля.'});
  const result=db.prepare('INSERT INTO materials(title,subject,grade,kind,description,author_id) VALUES(?,?,?,?,?,?)').run(String(title).trim().slice(0,150),String(subject).trim().slice(0,80),String(grade).trim().slice(0,20),String(kind).slice(0,40),String(description).trim().slice(0,3000),req.session.user.id);
  res.json({id:Number(result.lastInsertRowid),ok:true});
});
app.get('/api/tests',(req,res)=>res.json({tests:db.prepare('SELECT t.id,t.title,t.subject,t.grade,u.name author FROM tests t JOIN users u ON u.id=t.author_id ORDER BY t.id DESC LIMIT 50').all()}));
app.post('/api/tests',teacher,(req,res)=>{
 const {title,subject,grade,questions}=req.body||{};
 if(!title||!subject||!grade||!Array.isArray(questions)||questions.length<1||questions.length>30) return res.status(400).json({error:'Додайте назву та від 1 до 30 запитань.'});
 for(const item of questions){if(!item.question||!Array.isArray(item.options)||item.options.length<2||!Number.isInteger(item.answer)||item.answer<0||item.answer>=item.options.length)return res.status(400).json({error:'Перевірте формат запитань.'});}
 const result=db.prepare('INSERT INTO tests(title,subject,grade,questions_json,author_id) VALUES(?,?,?,?,?)').run(String(title).slice(0,150),String(subject).slice(0,80),String(grade).slice(0,20),JSON.stringify(questions),req.session.user.id);
 res.json({id:Number(result.lastInsertRowid),ok:true});
});
app.get('/api/tests/:id',(req,res)=>{const t=db.prepare('SELECT id,title,subject,grade,questions_json FROM tests WHERE id=?').get(Number(req.params.id));if(!t)return res.status(404).json({error:'Тест не знайдено.'});res.json({test:{...t,questions:JSON.parse(t.questions_json).map(({question,options})=>({question,options}))}})});
app.post('/api/tests/:id/submit',auth,(req,res)=>{
 const t=db.prepare('SELECT * FROM tests WHERE id=?').get(Number(req.params.id));if(!t)return res.status(404).json({error:'Тест не знайдено.'});
 const qs=JSON.parse(t.questions_json), answers=req.body.answers;
 if(!Array.isArray(answers)||answers.length!==qs.length)return res.status(400).json({error:'Надішліть відповіді на всі запитання.'});
 const score=qs.reduce((n,q,i)=>n+(Number(answers[i])===q.answer?1:0),0);
 db.prepare('INSERT INTO test_attempts(test_id,student_id,score,total) VALUES(?,?,?,?)').run(t.id,req.session.user.id,score,qs.length);
 res.json({score,total:qs.length});
});
app.get('/api/health',(req,res)=>res.json({ok:true,service:'E-School'}));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`E-School listening on ${PORT}`));
