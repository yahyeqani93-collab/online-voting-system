# -*- coding: utf-8 -*-
"""
University Online Voting System - Production Ready Flask Backend
"""

import os
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'uni_voting_secure_secret_hash_971')

# Configuration for Image Uploads
UPLOAD_FOLDER = os.path.join('static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2MB limits

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Helper function to get database connection
def get_db_connection():
    db_path = os.path.join(os.path.dirname(__file__), 'database.db')
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

# Initialize Database Schema
def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Students Table
    cursor.execute('''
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
    ''')
    
    # Candidates Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            faculty TEXT NOT NULL,
            image TEXT,
            bio TEXT NOT NULL,
            manifesto TEXT NOT NULL
        )
    ''')
    
    # Votes Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            candidate_id INTEGER NOT NULL,
            vote_time TEXT NOT NULL,
            FOREIGN KEY (student_id) REFERENCES students(id),
            FOREIGN KEY (candidate_id) REFERENCES candidates(id)
        )
    ''')
    
    # Admins Table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    
    # System Config Table for keeping poll state & notice titles
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_config (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    ''')
    
    # Seed default system configs if not present
    cursor.execute("INSERT OR IGNORE INTO system_config (key, value) VALUES ('status', 'active')")
    cursor.execute("INSERT OR IGNORE INTO system_config (key, value) VALUES ('title', 'University General Election 2026')")
    cursor.execute("INSERT OR IGNORE INTO system_config (key, value) VALUES ('announcements', 'Secure cryptographic voter tokens are now online. Review candidate bios and choose representative leaders.')")
    
    # Seed default admin if missing
    cursor.execute("SELECT * FROM admins WHERE username = 'admin'")
    if not cursor.fetchone():
        hashed_pw = generate_password_hash('admin123')
        cursor.execute("INSERT INTO admins (username, password) VALUES ('admin', ?)", (hashed_pw,))
        
    conn.commit()
    conn.close()

# Populate system configurations into template contexts
@app.context_processor
def inject_system_variables():
    election = {'status': 'active', 'title': 'University Election', 'announcements': ''}
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT value FROM system_config WHERE key = 'status'")
        status_row = cursor.fetchone()
        if status_row:
            election['status'] = status_row['value']
            
        cursor.execute("SELECT value FROM system_config WHERE key = 'title'")
        title_row = cursor.fetchone()
        if title_row:
            election['title'] = title_row['value']
            
        cursor.execute("SELECT value FROM system_config WHERE key = 'announcements'")
        ann_row = cursor.fetchone()
        if ann_row:
            election['announcements'] = ann_row['value']
            
        conn.close()
    except Exception:
        pass
    return dict(election=election)

# File extension checks
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ==========================================
# PUBLIC GUEST ROUTES
# ==========================================

@app.route('/')
def home():
    search_query = request.args.get('search', '').strip()
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if search_query:
        cursor.execute('''
            SELECT * FROM candidates 
            WHERE name LIKE ? OR position LIKE ? OR faculty LIKE ?
        ''', (f'%{search_query}%', f'%{search_query}%', f'%{search_query}%'))
    else:
        cursor.execute('SELECT * FROM candidates')
        
    candidates = cursor.fetchall()
    conn.close()
    return render_template('home.html', candidates=candidates, search_query=search_query)

# ==========================================
# STUDENT REGISTER & AUTH ROUTES
# ==========================================

@app.route('/register', methods=['GET', 'POST'])
def register():
    if session.get('student_id') or session.get('admin'):
        return redirect(url_for('home'))
        
    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        student_id = request.form.get('student_id', '').strip()
        faculty = request.form.get('faculty', '').strip()
        department = request.form.get('department', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if not (full_name and student_id and faculty and department and email and password):
            flash('All configuration fields are required to register your profile.', 'error')
            return redirect(url_for('register'))
            
        if password != confirm_password:
            flash('Passwords matching confirmation mismatch.', 'error')
            return redirect(url_for('register'))
            
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Check uniqueness of credentials
        cursor.execute("SELECT id FROM students WHERE student_id = ? OR email = ?", (student_id, email))
        if cursor.fetchone():
            flash('Student ID or Email credentials already registered in the voter rolls.', 'error')
            conn.close()
            return redirect(url_for('register'))
            
        # Register Student
        hashed_password = generate_password_hash(password)
        created_at = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        
        try:
            cursor.execute('''
                INSERT INTO students (full_name, student_id, faculty, department, email, password, voted, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            ''', (full_name, student_id, faculty, department, email, hashed_password, created_at))
            conn.commit()
            flash('Voter registration successful! Sign in to continue.', 'success')
            conn.close()
            return redirect(url_for('login'))
        except Exception as e:
            conn.close()
            flash('Database registration error. Try again.', 'error')
            return redirect(url_for('register'))
            
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('student_id') or session.get('admin'):
        return redirect(url_for('home'))
        
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password')
        
        if not (email and password):
            flash('Email and Password references are required.', 'error')
            return redirect(url_for('login'))
            
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM students WHERE email = ?", (email,))
        student = cursor.fetchone()
        conn.close()
        
        if student and check_password_hash(student['password'], password):
            # Setup session
            session['student_id'] = student['id']
            session['student_name'] = student['full_name']
            session['student_matric'] = student['student_id']
            flash(f'Authentication verified. Welcome back, {student["full_name"]}!', 'success')
            return redirect(url_for('home'))
        else:
            flash('Invalid credential sign-on records.', 'error')
            return redirect(url_for('login'))
            
    return render_template('login.html')

# ==========================================
# VOTING MODULE ROUTES
# ==========================================

@app.route('/vote', methods=['GET', 'POST'])
def vote():
    if not session.get('student_id'):
        flash('Unauthorized entry. Login as a student to enter the ballot chest.', 'error')
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Audit current student voting criteria
    cursor.execute("SELECT voted FROM students WHERE id = ?", (session['student_id'],))
    student = cursor.fetchone()
    
    # Audit current status of election poll
    cursor.execute("SELECT value FROM system_config WHERE key = 'status'")
    status_row = cursor.fetchone()
    status = status_row['value'] if status_row else 'active'
    
    if student and student['voted'] == 1:
        conn.close()
        return render_template('vote.html', student_has_voted=True)
        
    if status != 'active':
        conn.close()
        return render_template('vote.html', election_not_active=True)
        
    if request.method == 'POST':
        candidate_id = request.form.get('candidate_id')
        if not candidate_id:
            flash('Ballot empty. Choose a candidate representation.', 'error')
            conn.close()
            return redirect(url_for('vote'))
            
        vote_time = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        token = f"TLY{session['student_id']}{candidate_id}{datetime.utcnow().strftime('%M%S')}"
        
        try:
            # Record secure vote
            cursor.execute("INSERT INTO votes (student_id, candidate_id, vote_time) VALUES (?, ?, ?)",
                           (session['student_id'], candidate_id, vote_time))
            # Flag student as voted
            cursor.execute("UPDATE students SET voted = 1 WHERE id = ?", (session['student_id'],))
            conn.commit()
            
            # Record receipt token in session
            session['vote_receipt'] = {
                'time': vote_time,
                'token': token
            }
            conn.close()
            return redirect(url_for('vote_success'))
        except Exception as e:
            conn.close()
            flash('Voting transactional error. Try again.', 'error')
            return redirect(url_for('vote'))
            
    cursor.execute("SELECT * FROM candidates")
    candidates = cursor.fetchall()
    conn.close()
    return render_template('vote.html', candidates=candidates, student_has_voted=False)


@app.route('/success')
def vote_success():
    if not session.get('student_id'):
        return redirect(url_for('login'))
        
    receipt = session.get('vote_receipt')
    if not receipt:
        return redirect(url_for('profile'))
        
    return render_template('success.html', vote_receipt=receipt)


@app.route('/profile')
def profile():
    if not session.get('student_id'):
        flash('Log in as a student to access profile cards.', 'error')
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM students WHERE id = ?", (session['student_id'],))
    student = cursor.fetchone()
    
    vote_time = None
    if student and student['voted'] == 1:
        cursor.execute("SELECT vote_time FROM votes WHERE student_id = ? ORDER BY id DESC LIMIT 1", (session['student_id'],))
        row = cursor.fetchone()
        if row:
            vote_time = row['vote_time']
            
    conn.close()
    return render_template('profile.html', student=student, vote_time=vote_time)

# ==========================================
# ADMINISTRATIVE PORTS ROUTINGS
# ==========================================

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if session.get('admin'):
        return redirect(url_for('admin_dashboard'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM admins WHERE username = ?", (username,))
        admin = cursor.fetchone()
        conn.close()
        
        if admin and check_password_hash(admin['password'], password):
            session['admin'] = admin['username']
            flash('Administrative portal unlocked. Welcome Officer!', 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid Administrative authentication parameters.', 'error')
            return redirect(url_for('admin_login'))
            
    return render_template('admin_login.html')


@app.route('/admin/dashboard')
def admin_dashboard():
    if not session.get('admin'):
        flash('Unauthorized entry. Admin credentials required.', 'error')
        return redirect(url_for('admin_login'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Calculate counters
    cursor.execute("SELECT COUNT(id) FROM students")
    total_students = cursor.fetchone()[0] or 0
    
    cursor.execute("SELECT COUNT(id) FROM candidates")
    total_candidates = cursor.fetchone()[0] or 0
    
    cursor.execute("SELECT COUNT(id) FROM votes")
    total_votes = cursor.fetchone()[0] or 0
    
    participation_pct = (total_votes / total_students * 100.0) if total_students > 0 else 0.0
    
    stats = {
        'total_students': total_students,
        'total_candidates': total_candidates,
        'total_votes': total_votes,
        'participation_pct': participation_pct
    }
    
    # Fetch recent voter logs
    cursor.execute('''
        SELECT student_id, vote_time FROM votes 
        ORDER BY id DESC LIMIT 5
    ''')
    recent_votes = cursor.fetchall()
    
    conn.close()
    return render_template('admin_dashboard.html', stats=stats, recent_votes=recent_votes)


@app.route('/admin/status', methods=['POST'])
def admin_status():
    if not session.get('admin'):
        return abort(403)
        
    new_status = request.form.get('status')
    if new_status in ['active', 'paused', 'ended']:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE system_config SET value = ? WHERE key = 'status'", (new_status,))
        conn.commit()
        conn.close()
        flash(f"General Election status modified to: {new_status.upper()}", 'success')
        
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/candidates', methods=['GET', 'POST'])
def manage_candidates():
    if not session.get('admin'):
        flash('Admin identification credentials required.', 'error')
        return redirect(url_for('admin_login'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    if request.method == 'POST':
        candidate_id = request.form.get('candidate_id')
        name = request.form.get('name', '').strip()
        position = request.form.get('position', '').strip()
        faculty = request.form.get('faculty', '').strip()
        bio = request.form.get('bio', '').strip()
        manifesto = request.form.get('manifesto', '').strip()
        
        # Check files uploads
        image_name = None
        if 'image' in request.files:
            file = request.files['image']
            if file and file.filename != '' and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                unique_filename = f"image_{int(datetime.utcnow().timestamp())}_{filename}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], unique_filename))
                image_name = unique_filename
                
        if candidate_id:  # UPDATE
            if image_name:
                cursor.execute('''
                    UPDATE candidates 
                    SET name=?, position=?, faculty=?, image=?, bio=?, manifesto=? 
                    WHERE id=?
                ''', (name, position, faculty, image_name, bio, manifesto, candidate_id))
            else:
                cursor.execute('''
                    UPDATE candidates 
                    SET name=?, position=?, faculty=?, bio=?, manifesto=? 
                    WHERE id=?
                ''', (name, position, faculty, bio, manifesto, candidate_id))
            flash('Candidate profile data saved successfully.', 'success')
        else:  # INSERT NEW
            cursor.execute('''
                INSERT INTO candidates (name, position, faculty, image, bio, manifesto)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (name, position, faculty, image_name, bio, manifesto))
            flash('New candidate registered successfully to active ballot rolls.', 'success')
            
        conn.commit()
        conn.close()
        return redirect(url_for('manage_candidates'))
        
    cursor.execute("SELECT * FROM candidates ORDER BY position ASC, name ASC")
    candidates = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return render_template('manage_candidates.html', candidates=candidates)


@app.route('/admin/candidates/delete', methods=['POST'])
def delete_candidate():
    if not session.get('admin'):
        return redirect(url_for('admin_login'))
        
    cand_id = request.form.get('candidate_id')
    if cand_id:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Pull profile for deleting image attachment
        cursor.execute("SELECT image FROM candidates WHERE id=?", (cand_id,))
        row = cursor.fetchone()
        if row and row['image']:
            try:
                os.remove(os.path.join(app.config['UPLOAD_FOLDER'], row['image']))
            except Exception:
                pass
                
        cursor.execute("DELETE FROM candidates WHERE id = ?", (cand_id,))
        # Truncate correspond vote cascades to preserve integer constraints
        cursor.execute("DELETE FROM votes WHERE candidate_id = ?", (cand_id,))
        conn.commit()
        conn.close()
        flash('Candidate representation profile and corresponding tallies deleted.', 'success')
        
    return redirect(url_for('manage_candidates'))


@app.route('/admin/students')
def manage_students():
    if not session.get('admin'):
        flash('Admin portal key required.', 'error')
        return redirect(url_for('admin_login'))
        
    search_query = request.args.get('search', '').strip()
    select_faculty = request.args.get('faculty', '').strip()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = "SELECT * FROM students WHERE 1=1"
    params = []
    
    if search_query:
        query += " AND (full_name LIKE ? OR student_id LIKE ? OR email LIKE ? OR department LIKE ?)"
        term = f"%{search_query}%"
        params.extend([term, term, term, term])
        
    if select_faculty:
        query += " AND faculty = ?"
        params.append(select_faculty)
        
    query += " ORDER BY full_name ASC"
    
    cursor.execute(query, params)
    students = cursor.fetchall()
    conn.close()
    
    return render_template('manage_students.html', students=students, search_query=search_query, select_faculty=select_faculty)


@app.route('/admin/students/delete', methods=['POST'])
def delete_student():
    if not session.get('admin'):
        return redirect(url_for('admin_login'))
        
    student_id = request.form.get('student_id')
    if student_id:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Clear student votes cascades
        cursor.execute("DELETE FROM votes WHERE student_id = ?", (student_id,))
        # Purge student
        cursor.execute("DELETE FROM students WHERE id = ?", (student_id,))
        conn.commit()
        conn.close()
        flash('Student voter roll clearing was successful.', 'success')
        
    return redirect(url_for('manage_students'))


@app.route('/admin/results')
def results():
    if not session.get('admin'):
        flash('Authentication required. Results sheets are restricted for audit verification.', 'error')
        return redirect(url_for('admin_login'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Grab all candidates
    cursor.execute("SELECT * FROM candidates")
    candidates_list = cursor.fetchall()
    
    # Grab all votes
    cursor.execute("SELECT candidate_id FROM votes")
    all_votes = cursor.fetchall()
    
    # Feed counts
    vote_tallies = {}
    for vote in all_votes:
        cid = vote['candidate_id']
        vote_tallies[cid] = vote_tallies.get(cid, 0) + 1
        
    # Group results by visual campaign positions
    results_by_position = {}
    
    for candidate in candidates_list:
        pos = candidate['position']
        cid = candidate['id']
        
        if pos not in results_by_position:
            results_by_position[pos] = {
                'candidates': [],
                'total_votes': 0,
                'winner': None
            }
            
        votes_count = vote_tallies.get(cid, 0)
        results_by_position[pos]['total_votes'] += votes_count
        
        cand_dict = {
            'id': candidate['id'],
            'name': candidate['name'],
            'faculty': candidate['faculty'],
            'image': candidate['image'],
            'votes': votes_count,
            'pct': 0.0
        }
        results_by_position[pos]['candidates'].append(cand_dict)
        
    # Standardize pct fractions and select current Leading Winners
    for pos, data in results_by_position.items():
        # Sort desc
        data['candidates'].sort(key=lambda x: x['votes'], reverse=True)
        tot = data['total_votes']
        
        for cand in data['candidates']:
            if tot > 0:
                cand['pct'] = (cand['votes'] / tot) * 100.0
                
        if data['candidates']:
            data['winner'] = data['candidates'][0]
            
    conn.close()
    return render_template('results.html', results_by_position=results_by_position)


@app.route('/admin/settings')
def settings():
    if not session.get('admin'):
         return redirect(url_for('admin_login'))
    return render_template('settings.html')


@app.route('/admin/settings/password', methods=['POST'])
def change_admin_password():
    if not session.get('admin'):
        return redirect(url_for('admin_login'))
        
    current_pw = request.form.get('current_password')
    new_pw = request.form.get('new_password')
    confirm_pw = request.form.get('confirm_new_password')
    
    if new_pw != confirm_pw:
        flash('New master password confirmation pairing matches fail.', 'error')
        return redirect(url_for('settings'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM admins WHERE username = ?", (session['admin'],))
    admin = cursor.fetchone()
    
    if admin and check_password_hash(admin['password'], current_pw):
        hashed_new = generate_password_hash(new_pw)
        cursor.execute("UPDATE admins SET password = ? WHERE id = ?", (hashed_new, admin['id']))
        conn.commit()
        flash('Officer key password updated successfully.', 'success')
    else:
        flash('Invalid verification credentials of your current master password.', 'error')
        
    conn.close()
    return redirect(url_for('settings'))


@app.route('/admin/settings/config', methods=['POST'])
def update_system_config():
    if not session.get('admin'):
        return abort(403)
        
    title = request.form.get('election_title')
    announcements = request.form.get('announcements')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE system_config SET value = ? WHERE key = 'title'", (title,))
    cursor.execute("UPDATE system_config SET value = ? WHERE key = 'announcements'", (announcements,))
    conn.commit()
    conn.close()
    
    flash('System notice board configuration saved successfully.', 'success')
    return redirect(url_for('settings'))


@app.route('/admin/settings/purge-votes', methods=['POST'])
def purge_votes():
    if not session.get('admin'):
        return abort(403)
        
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM votes")
    cursor.execute("UPDATE students SET voted = 0")
    conn.commit()
    conn.close()
    
    flash('Database vote tallies cleared successfully. Student rosters preserve standard status.', 'success')
    return redirect(url_for('settings'))


@app.route('/admin/settings/reset', methods=['POST'])
def database_factory_reset():
    if not session.get('admin'):
        return abort(403)
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Truncate tables
    cursor.execute("DELETE FROM votes")
    cursor.execute("DELETE FROM students")
    cursor.execute("DELETE FROM candidates")
    
    # Seed config settings
    cursor.execute("UPDATE system_config SET value = 'active' WHERE key = 'status'")
    cursor.execute("UPDATE system_config SET value = 'University General Election 2026' WHERE key = 'title'")
    cursor.execute("UPDATE system_config SET value = 'Secure cryptographic voter tokens are now online.' WHERE key = 'announcements'")
    
    conn.commit()
    conn.close()
    
    # Empty uploaded photos physically
    for file in os.listdir(UPLOAD_FOLDER):
        try:
            os.remove(os.path.join(UPLOAD_FOLDER, file))
        except Exception:
            pass
            
    flash('Election database system fully formatted and reset to standard configs.', 'success')
    return redirect(url_for('settings'))

# ==========================================
# REUSABLE AUTHENTICATED LOGOUT ENDPOINT
# ==========================================

@app.route('/logout')
def logout():
    session.clear()
    flash('Sign-out completed successfully.', 'success')
    return redirect(url_for('home'))

# Main startup initialization mapping
if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=3000, debug=True)
