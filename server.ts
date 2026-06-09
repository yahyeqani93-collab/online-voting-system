import express from 'express';
import nunjucks from 'nunjucks';
import sqlite3 from 'sqlite3';
import path from 'path';
import fs from 'fs';
import multer from 'multer';
import bcryptjs from 'bcryptjs';
import crypto from 'crypto';

const app = express();
const PORT = 3000;

// Setup directories
const uploadDir = path.join(process.cwd(), 'static', 'uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

// Ensure database file
const dbPath = path.join(process.cwd(), 'database.db');
const db = new sqlite3.Database(dbPath);

// Initialize SQLite Schema to match Flask's SQL EXACTLY
db.serialize(() => {
  // Students Table
  db.run(`
    CREATE TABLE IF NOT EXISTS students (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      student_id TEXT UNIQUE NOT NULL,
      faculty TEXT NOT NULL,
      department TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      voted INTEGER DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `);

  // Candidates Table
  db.run(`
    CREATE TABLE IF NOT EXISTS candidates (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      position TEXT NOT NULL,
      faculty TEXT NOT NULL,
      image TEXT,
      bio TEXT NOT NULL,
      manifesto TEXT NOT NULL
    )
  `);

  // Votes Table
  db.run(`
    CREATE TABLE IF NOT EXISTS votes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL,
      candidate_id INTEGER NOT NULL,
      vote_time TEXT NOT NULL,
      FOREIGN KEY (student_id) REFERENCES students(id),
      FOREIGN KEY (candidate_id) REFERENCES candidates(id)
    )
  `);

  // Admins Table
  db.run(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL
    )
  `);

  // System Config Table
  db.run(`
    CREATE TABLE IF NOT EXISTS system_config (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )
  `);

  // Seed default configurations
  db.run("INSERT OR IGNORE INTO system_config (key, value) VALUES ('status', 'active')");
  db.run("INSERT OR IGNORE INTO system_config (key, value) VALUES ('title', 'University General Election 2026')");
  db.run("INSERT OR IGNORE INTO system_config (key, value) VALUES ('announcements', 'Secure cryptographic voter tokens are now online. Review candidate bios and choose representative leaders.')");

  // Seed default admin account: admin / admin123
  db.get("SELECT * FROM admins WHERE username = 'admin'", (err, row) => {
    if (!row) {
      const hash = bcryptjs.hashSync('admin123', 10);
      db.run("INSERT INTO admins (username, password) VALUES ('admin', ?)", [hash]);
    }
  });
});

// Configure Nunjucks Template Engine with custom Flask/Jinja2 Jinja filters
const env = nunjucks.configure('templates', {
  autoescape: true,
  express: app,
  watch: false,
  noCache: true
});

// Register filter matches for python's format filter in our template codebase
env.addFilter('format', (val: any) => {
  const num = parseFloat(val);
  return isNaN(num) ? '0.0' : num.toFixed(1);
});

// Register filter matches for python's tojson filter in candidate data mapping
env.addFilter('tojson', (val: any) => {
  return JSON.stringify(val);
});

// Middleware setups
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use('/static', express.static(path.join(process.cwd(), 'static')));

// Define strict upload file filters
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const timestamp = Math.floor(Date.now() / 1000);
    const sanitizedFilename = file.originalname.replace(/[^a-zA-Z0-9.-]/g, '_');
    cb(null, `image_${timestamp}_${sanitizedFilename}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 } // 2MB Limit
});

// Secure Password Verification Compatible with Flask's Werkzeug formats
function verifyPassword(password: string, hash: string): boolean {
  if (hash.startsWith('$2y$') || hash.startsWith('$2b$') || hash.startsWith('$2a$')) {
    return bcryptjs.compareSync(password, hash);
  }
  
  if (hash.startsWith('pbkdf2:sha256:')) {
    try {
      const parts = hash.split(':');
      const innerParts = parts[2].split('$');
      const iterations = parseInt(innerParts[0], 10);
      const salt = innerParts[1];
      const originalHashHex = innerParts[2];
      
      const key = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
      return key.toString('hex') === originalHashHex;
    } catch (e) {
      console.error('PBKDF2 verification error', e);
      return false;
    }
  }

  if (hash.startsWith('scrypt:')) {
    try {
      const parts = hash.split(':');
      const sParams = parts[1].split('$');
      // scrypt:32768:8:1$salt$hash format
      const n = parseInt(sParams[0], 10) || 32768;
      const r = parseInt(sParams[1], 10) || 8;
      const p = parseInt(sParams[2], 10) || 1;
      
      const saltAndHash = parts[2].split('$');
      const salt = saltAndHash[0];
      const originalHashHex = saltAndHash[1];
      
      const key = crypto.scryptSync(password, salt, 32, { N: n, r, p });
      return key.toString('hex') === originalHashHex;
    } catch (e) {
      console.error('Scrypt verification error', e);
      return false;
    }
  }

  // Backup simple checks for sandbox ease
  return password === hash;
}

// Session Simulation setup (Avoids complex multi-dependencies and compiled libraries crashes)
const SESSION_CACHE: Record<string, any> = {};
app.use((req, res, next) => {
  // Read cookie
  const cookieHeader = req.headers.cookie || '';
  let sessionId = '';
  const match = cookieHeader.match(/session_id=([^;]+)/);
  if (match) {
    sessionId = match[1];
  } else {
    sessionId = 'sess_' + Math.random().toString(36).substring(2) + Date.now().toString(36);
    res.setHeader('Set-Cookie', `session_id=${sessionId}; Path=/; HttpOnly; SameSite=Lax`);
  }

  if (!SESSION_CACHE[sessionId]) {
    SESSION_CACHE[sessionId] = {};
  }

  // Bind session helper objects
  const sessionWrapper = {
    get: (key: string) => SESSION_CACHE[sessionId][key],
    set: (key: string, value: any) => {
      SESSION_CACHE[sessionId][key] = value;
    },
    clear: () => {
      SESSION_CACHE[sessionId] = {};
    }
  };

  (req as any).session = sessionWrapper;
  res.locals.session = SESSION_CACHE[sessionId]; // Expose to Nunjucks
  next();
});

// Flash system simulation helper to mirror Flask's get_flashed_messages
app.use((req, res, next) => {
  const session = (req as any).session;
  const flashes = session.get('_flash_messages') || [];
  
  // Clear read flashes
  session.set('_flash_messages', []);
  
  res.locals.get_flashed_messages = (options?: { with_categories?: boolean }) => {
    if (options?.with_categories) {
      return flashes; // array of [category, msg]
    }
    return flashes.map((f: any) => f[1]);
  };
  
  (req as any).flash = (msg: string, val: string = 'success') => {
    const activeFlashes = session.get('_flash_messages') || [];
    activeFlashes.push([val, msg]);
    session.set('_flash_messages', activeFlashes);
  };
  
  next();
});

// Global system configs context builder middleware
app.use((req, res, next) => {
  db.all("SELECT key, value FROM system_config", (err, rows) => {
    const election: Record<string, string> = {
      status: 'active',
      title: 'University General Election 2026',
      announcements: 'Standard verification protocols active.'
    };
    if (rows) {
      rows.forEach((row: any) => {
        election[row.key] = row.value;
      });
    }
    res.locals.election = election;
    next();
  });
});

// ==========================================
// PUBLIC GUEST ROUTES
// ==========================================

app.get('/', (req, res) => {
  const search = ((req.query.search as string) || '').trim();
  if (search) {
    db.all(
      "SELECT * FROM candidates WHERE name LIKE ? OR position LIKE ? OR faculty LIKE ?",
      [`%${search}%`, `%${search}%`, `%${search}%`],
      (err, candidates) => {
        res.render('home.html', { candidates, search_query: search });
      }
    );
  } else {
    db.all("SELECT * FROM candidates", (err, candidates) => {
      res.render('home.html', { candidates, search_query: search });
    });
  }
});

// ==========================================
// STUDENT SIGNUP & AUTH ROUTES
// ==========================================

app.get('/register', (req, res) => {
  const session = (req as any).session;
  if (session.get('student_id') || session.get('admin')) {
    return res.redirect('/');
  }
  res.render('register.html');
});

app.post('/register', (req, res) => {
  const { full_name, student_id, faculty, department, email, password, confirm_password } = req.body;
  const session = (req as any).session;

  if (!full_name || !student_id || !faculty || !department || !email || !password) {
    (req as any).flash('All registration fields are required.', 'error');
    return res.redirect('/register');
  }

  if (password !== confirm_password) {
    (req as any).flash('Passwords matching confirmation mismatch.', 'error');
    return res.redirect('/register');
  }

  const cleanEmail = email.toLowerCase().trim();

  // Check unique records
  db.get("SELECT id FROM students WHERE student_id = ? OR email = ?", [student_id, cleanEmail], (err, row) => {
    if (row) {
      (req as any).flash('Student ID or Email credentials already registered.', 'error');
      return res.redirect('/register');
    }

    const hashed = bcryptjs.hashSync(password, 10);
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';

    db.run(
      `INSERT INTO students (full_name, student_id, faculty, department, email, password, voted, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
      [full_name, student_id, faculty, department, cleanEmail, hashed, timestamp],
      function(this: any, err) {
        if (err) {
          (req as any).flash('Database registration error.', 'error');
          return res.redirect('/register');
        }
        (req as any).flash('Voter registration successful! Sign in to continue.', 'success');
        res.redirect('/login');
      }
    );
  });
});

app.get('/login', (req, res) => {
  const session = (req as any).session;
  if (session.get('student_id') || session.get('admin')) {
    return res.redirect('/');
  }
  res.render('login.html');
});

app.post('/login', (req, res) => {
  const { email, password } = req.body;
  const session = (req as any).session;

  if (!email || !password) {
    (req as any).flash('Email and Password references are required.', 'error');
    return res.redirect('/login');
  }

  const cleanEmail = email.toLowerCase().trim();

  db.get("SELECT * FROM students WHERE email = ?", [cleanEmail], (err, row: any) => {
    if (row && verifyPassword(password, row.password)) {
      session.set('student_id', row.id);
      session.set('student_name', row.full_name);
      session.set('student_matric', row.student_id);
      (req as any).flash(`Authentication verified. Welcome, ${row.full_name}!`, 'success');
      res.redirect('/');
    } else {
      (req as any).flash('Invalid credentials sign-on records.', 'error');
      res.redirect('/login');
    }
  });
});

// ==========================================
// VOTING PANEL ROUTES
// ==========================================

app.get('/vote', (req, res) => {
  const session = (req as any).session;
  if (!session.get('student_id')) {
    (req as any).flash('Unauthorized entry. Login as a student.', 'error');
    return res.redirect('/login');
  }

  db.get("SELECT voted FROM students WHERE id = ?", [session.get('student_id')], (err, student: any) => {
    if (student && student.voted === 1) {
      return res.render('vote.html', { student_has_voted: true });
    }

    db.get("SELECT value FROM system_config WHERE key = 'status'", (err, scRow: any) => {
      const status = scRow ? scRow.value : 'active';
      if (status !== 'active') {
        return res.render('vote.html', { election_not_active: true });
      }

      db.all("SELECT * FROM candidates", (err, candidates) => {
        res.render('vote.html', { candidates, student_has_voted: false });
      });
    });
  });
});

app.post('/vote', (req, res) => {
  const { candidate_id } = req.body;
  const session = (req as any).session;

  if (!session.get('student_id')) {
    return res.status(403).send('Forbidden');
  }

  if (!candidate_id) {
    (req as any).flash('Ballot empty. Choose a candidate representation.', 'error');
    return res.redirect('/vote');
  }

  db.get("SELECT voted FROM students WHERE id = ?", [session.get('student_id')], (err, student: any) => {
    if (student && student.voted === 1) {
      (req as any).flash('Dual record casting safeguard. You have voted.', 'error');
      return res.redirect('/vote');
    }

    db.get("SELECT value FROM system_config WHERE key = 'status'", (err, statusRow: any) => {
      if (statusRow && statusRow.value !== 'active') {
        (req as any).flash('Voting is suspended at this moment.', 'error');
        return res.redirect('/vote');
      }

      const voteTime = new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
      const token = `TLY${session.get('student_id')}${candidate_id}${Math.floor(Math.random() * 900 + 100)}`;

      db.run("INSERT INTO votes (student_id, candidate_id, vote_time) VALUES (?, ?, ?)", [session.get('student_id'), candidate_id, voteTime], (err) => {
        if (err) {
          (req as any).flash('Voting transaction database fault error.', 'error');
          return res.redirect('/vote');
        }

        db.run("UPDATE students SET voted = 1 WHERE id = ?", [session.get('student_id')], (err) => {
          session.set('vote_receipt', { time: voteTime, token });
          res.redirect('/success');
        });
      });
    });
  });
});

app.get('/success', (req, res) => {
  const session = (req as any).session;
  if (!session.get('student_id')) {
    return res.redirect('/login');
  }
  const receipt = session.get('vote_receipt');
  if (!receipt) {
    return res.redirect('/profile');
  }
  res.render('success.html', { vote_receipt: receipt });
});

app.get('/profile', (req, res) => {
  const session = (req as any).session;
  if (!session.get('student_id')) {
    (req as any).flash('Log in as a student to access profile cards.', 'error');
    return res.redirect('/login');
  }

  db.get("SELECT * FROM students WHERE id = ?", [session.get('student_id')], (err, studentRow: any) => {
    if (!studentRow) {
      return res.redirect('/logout');
    }

    let voteTime = '';
    if (studentRow.voted === 1) {
      db.get("SELECT vote_time FROM votes WHERE student_id = ? ORDER BY id DESC LIMIT 1", [studentRow.id], (err, vRow: any) => {
        if (vRow) {
          voteTime = vRow.vote_time;
        }
        res.render('profile.html', { student: studentRow, vote_time: voteTime });
      });
    } else {
      res.render('profile.html', { student: studentRow, vote_time: voteTime });
    }
  });
});

// ==========================================
// ADMINISTRATION SECURE ROUTINGS
// ==========================================

app.get('/admin/login', (req, res) => {
  const session = (req as any).session;
  if (session.get('admin')) {
    return res.redirect('/admin/dashboard');
  }
  res.render('admin_login.html');
});

app.post('/admin/login', (req, res) => {
  const { username, password } = req.body;
  const session = (req as any).session;

  db.get("SELECT * FROM admins WHERE username = ?", [username], (err, row: any) => {
    if (row && verifyPassword(password, row.password)) {
      session.set('admin', row.username);
      (req as any).flash('Administrative portal unlocked. Welcome Officer!', 'success');
      res.redirect('/admin/dashboard');
    } else {
      (req as any).flash('Invalid Administrative credentials.', 'error');
      res.redirect('/admin/login');
    }
  });
});

app.get('/admin/dashboard', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    (req as any).flash('Officer authorization key required.', 'error');
    return res.redirect('/admin/login');
  }

  db.get("SELECT COUNT(id) as count FROM students", (err, sCount: any) => {
    db.get("SELECT COUNT(id) as count FROM candidates", (err, cCount: any) => {
      db.get("SELECT COUNT(id) as count FROM votes", (err, vCount: any) => {
        const total_students = sCount?.count || 0;
        const total_candidates = cCount?.count || 0;
        const total_votes = vCount?.count || 0;
        const participation_pct = total_students > 0 ? (total_votes / total_students) * 100 : 0;

        const stats = {
          total_students,
          total_candidates,
          total_votes,
          participation_pct
        };

        db.all("SELECT student_id, vote_time FROM votes ORDER BY id DESC LIMIT 5", (err, recent: any[]) => {
          res.render('admin_dashboard.html', { stats, recent_votes: recent || [] });
        });
      });
    });
  });
});

app.post('/admin/status', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { status } = req.body;
  if (['active', 'paused', 'ended'].includes(status)) {
    db.run("UPDATE system_config SET value = ? WHERE key = 'status'", [status], (err) => {
      (req as any).flash(`General Election status modified to: ${status.toUpperCase()}`, 'success');
      res.redirect('/admin/dashboard');
    });
  } else {
    res.redirect('/admin/dashboard');
  }
});

app.get('/admin/candidates', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    (req as any).flash('Officer key required.', 'error');
    return res.redirect('/admin/login');
  }

  db.all("SELECT * FROM candidates ORDER BY position ASC, name ASC", (err, candidates) => {
    res.render('manage_candidates.html', { candidates: candidates || [] });
  });
});

app.post('/admin/candidates', upload.single('image'), (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { candidate_id, name, position, faculty, bio, manifesto } = req.body;
  const image = req.file ? req.file.filename : null;

  if (candidate_id) { // UPDATE
    if (image) {
      db.run(
        "UPDATE candidates SET name=?, position=?, faculty=?, image=?, bio=?, manifesto=? WHERE id=?",
        [name, position, faculty, image, bio, manifesto, candidate_id],
        (err) => {
          (req as any).flash('Candidate profile data saved successfully.', 'success');
          res.redirect('/admin/candidates');
        }
      );
    } else {
      db.run(
        "UPDATE candidates SET name=?, position=?, faculty=?, bio=?, manifesto=? WHERE id=?",
        [name, position, faculty, bio, manifesto, candidate_id],
        (err) => {
          (req as any).flash('Candidate profile data saved successfully.', 'success');
          res.redirect('/admin/candidates');
        }
      );
    }
  } else { // INSERT NEW
    db.run(
      "INSERT INTO candidates (name, position, faculty, image, bio, manifesto) VALUES (?, ?, ?, ?, ?, ?)",
      [name, position, faculty, image, bio, manifesto],
      (err) => {
        (req as any).flash('New candidate registered successfully to active ballot rolls.', 'success');
        res.redirect('/admin/candidates');
      }
    );
  }
});

app.post('/admin/candidates/delete', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { candidate_id } = req.body;
  
  // Fetch image path to delete it physically
  db.get("SELECT image FROM candidates WHERE id = ?", [candidate_id], (err, row: any) => {
    if (row && row.image) {
      const imgPath = path.join(uploadDir, row.image);
      fs.unlink(imgPath, (e) => {});
    }

    db.run("DELETE FROM candidates WHERE id = ?", [candidate_id], (err) => {
      // Clear votes cascaded matching this ID
      db.run("DELETE FROM votes WHERE candidate_id = ?", [candidate_id], (err) => {
        (req as any).flash('Candidate representation profile and corresponding tallies deleted.', 'success');
        res.redirect('/admin/candidates');
      });
    });
  });
});

app.get('/admin/students', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    (req as any).flash('Officer credentials verification required.', 'error');
    return res.redirect('/admin/login');
  }

  const search = ((req.query.search as string) || '').trim();
  const faculty = ((req.query.faculty as string) || '').trim();

  let query = "SELECT * FROM students WHERE 1=1";
  const params: any[] = [];

  if (search) {
    query += " AND (full_name LIKE ? OR student_id LIKE ? OR email LIKE ? OR department LIKE ?)";
    const term = `%${search}%`;
    params.push(term, term, term, term);
  }

  if (faculty) {
    query += " AND faculty = ?";
    params.push(faculty);
  }

  query += " ORDER BY full_name ASC";

  db.all(query, params, (err, students) => {
    res.render('manage_students.html', { students: students || [], search_query: search, select_faculty: faculty });
  });
});

app.post('/admin/students/delete', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { student_id } = req.body;
  // Truncate voter ballots safely
  db.run("DELETE FROM votes WHERE student_id = ?", [student_id], (err) => {
    db.run("DELETE FROM students WHERE id = ?", [student_id], (err) => {
      (req as any).flash('Student voter roll clearing was successful.', 'success');
      res.redirect('/admin/students');
    });
  });
});

app.get('/admin/results', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    (req as any).flash('Tally sheets restricted to Officers.', 'error');
    return res.redirect('/admin/login');
  }

  db.all("SELECT * FROM candidates", (err, candidatesList: any[]) => {
    db.all("SELECT candidate_id FROM votes", (err, votesList: any[]) => {
      
      const voteTallies: Record<number, number> = {};
      if (votesList) {
        votesList.forEach((v) => {
          voteTallies[v.candidate_id] = (voteTallies[v.candidate_id] || 0) + 1;
        });
      }

      const results_by_position: Record<string, any> = {};

      if (candidatesList) {
        candidatesList.forEach((cand) => {
          const pos = cand.position;
          const cid = cand.id;

          if (!results_by_position[pos]) {
            results_by_position[pos] = {
              candidates: [],
              total_votes: 0,
              winner: null
            };
          }

          const votesCount = voteTallies[cid] || 0;
          results_by_position[pos].total_votes += votesCount;

          results_by_position[pos].candidates.push({
            id: cand.id,
            name: cand.name,
            faculty: cand.faculty,
            image: cand.image,
            votes: votesCount,
            pct: 0.0
          });
        });
      }

      // Percentage and Winner selections
      Object.keys(results_by_position).forEach((pos) => {
        const data = results_by_position[pos];
        data.candidates.sort((a: any, b: any) => b.votes - a.votes);

        const tot = data.total_votes;
        data.candidates.forEach((cand: any) => {
          if (tot > 0) {
            cand.pct = (cand.votes / tot) * 100;
          }
        });

        if (data.candidates.length > 0) {
          data.winner = data.candidates[0];
        }
      });

      res.render('results.html', { results_by_position });
    });
  });
});

app.get('/admin/settings', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.redirect('/admin/login');
  }
  res.render('settings.html');
});

app.post('/admin/settings/password', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { current_password, new_password, confirm_new_password } = req.body;

  if (new_password !== confirm_new_password) {
    (req as any).flash('New master password confirmation pairing matches fail.', 'error');
    return res.redirect('/admin/settings');
  }

  db.get("SELECT * FROM admins WHERE username = ?", [session.get('admin')], (err, adminRow: any) => {
    if (adminRow && verifyPassword(current_password, adminRow.password)) {
      const hashedPw = bcryptjs.hashSync(new_password, 10);
      db.run("UPDATE admins SET password = ? WHERE id = ?", [hashedPw, adminRow.id], (err) => {
        (req as any).flash('Officer key password updated successfully.', 'success');
        res.redirect('/admin/settings');
      });
    } else {
      (req as any).flash('Invalid verification of your current password.', 'error');
      res.redirect('/admin/settings');
    }
  });
});

app.post('/admin/settings/config', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  const { election_title, announcements } = req.body;

  db.run("UPDATE system_config SET value = ? WHERE key = 'title'", [election_title], (err) => {
    db.run("UPDATE system_config SET value = ? WHERE key = 'announcements'", [announcements], (err) => {
      (req as any).flash('System notice board configuration saved successfully.', 'success');
      res.redirect('/admin/settings');
    });
  });
});

app.post('/admin/settings/purge-votes', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  db.run("DELETE FROM votes", (err) => {
    db.run("UPDATE students SET voted = 0", (err) => {
      (req as any).flash('Database vote tallies cleared. Student roster states preserved.', 'success');
      res.redirect('/admin/settings');
    });
  });
});

app.post('/admin/settings/reset', (req, res) => {
  const session = (req as any).session;
  if (!session.get('admin')) {
    return res.status(403).send('Forbidden');
  }

  db.run("DELETE FROM votes", (err) => {
    db.run("DELETE FROM students", (err) => {
      db.run("DELETE FROM candidates", (err) => {
        db.run("UPDATE system_config SET value = 'active' WHERE key = 'status'", (err) => {
          db.run("UPDATE system_config SET value = 'University General Election 2026' WHERE key = 'title'", (err) => {
            db.run("UPDATE system_config SET value = 'Secure cryptographic voter tokens are now online.' WHERE key = 'announcements'", (err) => {
              
              // Physically clear uploads
              fs.readdir(uploadDir, (err, files) => {
                if (files) {
                  files.forEach((file) => {
                    fs.unlink(path.join(uploadDir, file), () => {});
                  });
                }
              });

              (req as any).flash('Election database system fully formatted and reset to standard configs.', 'success');
              res.redirect('/admin/settings');
            });
          });
        });
      });
    });
  });
});

// Logout Helper
app.get('/logout', (req, res) => {
  const session = (req as any).session;
  session.clear();
  (req as any).flash('Sign-out completed successfully.', 'success');
  res.redirect('/');
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server successfully booted and listening at http://localhost:${PORT}`);
});
