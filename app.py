from flask import Flask, request, jsonify, send_from_directory, session
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
import secrets, os, time

app = Flask(__name__)

# ── SECRET KEY ───────────────────────────────────────────
app.secret_key = secrets.token_hex(32)

# ── MYSQL CONFIG ─────────────────────────────────────────
app.config['MYSQL_HOST']        = 'localhost'
app.config['MYSQL_USER']        = 'root'
app.config['MYSQL_PASSWORD']    = 'artgwapo_12345'   # ← change this
app.config['MYSQL_DB']          = 'barangay_db'
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

mysql = MySQL(app)

# ── INIT DB ──────────────────────────────────────────────
def init_db():
    with app.app_context():
        cur = mysql.connection.cursor()
        cur.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                fullname   VARCHAR(150) NOT NULL,
                address    VARCHAR(255) NOT NULL,
                email      VARCHAR(150) NOT NULL UNIQUE,
                password   VARCHAR(255) NOT NULL,
                dob        DATE,
                age        INT DEFAULT 0,
                purok      VARCHAR(100),
                is_admin   TINYINT(1)   DEFAULT 0,
                created_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        try:
            cur.execute("ALTER TABLE users ADD COLUMN dob DATE")
        except:
            pass
        try:
            cur.execute("ALTER TABLE users ADD COLUMN age INT DEFAULT 0")
        except:
            pass
        try:
            cur.execute("ALTER TABLE users ADD COLUMN purok VARCHAR(100)")
        except:
            pass
        mysql.connection.commit()
        cur.execute('''
            CREATE TABLE IF NOT EXISTS login_sessions (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                user_id    INT NOT NULL,
                login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ip_address VARCHAR(50),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ''')
        cur.execute('''
            CREATE TABLE IF NOT EXISTS document_requests (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                user_id    INT NOT NULL,
                barangay   VARCHAR(100),
                doc_type   VARCHAR(150) NOT NULL,
                purpose    VARCHAR(255) NOT NULL,
                file_name  VARCHAR(255),
                status     VARCHAR(50)  DEFAULT "PENDING",
                updated_at TIMESTAMP    DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ''')
        cur.execute('''
            CREATE TABLE IF NOT EXISTS residents_list (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                fullname   VARCHAR(150) NOT NULL,
                address    VARCHAR(255) NOT NULL,
                age        INT NOT NULL,
                purok      VARCHAR(100),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cur.execute('''
            CREATE TABLE IF NOT EXISTS criminal_records (
                id          INT AUTO_INCREMENT PRIMARY KEY,
                resident_id INT NOT NULL,
                offense     VARCHAR(255) NOT NULL,
                case_number VARCHAR(100),
                date_filed  DATE,
                status      VARCHAR(50) DEFAULT 'Pending',
                remarks     TEXT,
                created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (resident_id) REFERENCES residents_list(id) ON DELETE CASCADE
            )
        ''')
        mysql.connection.commit()
        cur.close()

# ════════════════════════════════════════════════════════
# SERVE FRONTEND
# ════════════════════════════════════════════════════════

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(UPLOAD_FOLDER, filename)

# ════════════════════════════════════════════════════════
# AUTH
# ════════════════════════════════════════════════════════

@app.route('/me')
def me():
    if 'user_id' not in session:
        return jsonify({'logged_in': False})
    return jsonify({
        'logged_in': True,
        'id':        session['user_id'],
        'fullname':  session['user_name'],
        'is_admin':  session.get('is_admin', False)
    })

@app.route('/register', methods=['POST'])
def register():
    data     = request.get_json()
    fullname = data.get('fullname', '').strip()
    address  = data.get('address',  '').strip()
    email    = data.get('email',    '').strip()
    password = data.get('password', '').strip()
    dob      = data.get('dob',      None)
    age      = data.get('age',      0)
    purok    = data.get('purok',    '').strip()

    if not all([fullname, address, email, password]):
        return jsonify({'success': False, 'message': 'All fields are required.'}), 400
    if len(password) < 6:
        return jsonify({'success': False, 'message': 'Password must be at least 6 characters.'}), 400

    try:
        cur = mysql.connection.cursor()
        cur.execute(
            'INSERT INTO users (fullname, address, email, password, dob, age, purok) VALUES (%s, %s, %s, %s, %s, %s, %s)',
            (fullname, address, email, generate_password_hash(password), dob, age, purok)
        )
        mysql.connection.commit()
        cur.execute(
            'INSERT INTO residents_list (fullname, address, age, purok) VALUES (%s, %s, %s, %s)',
            (fullname, address, age, purok)
        )
        mysql.connection.commit()
        cur.close()
        return jsonify({'success': True, 'message': 'Account created! Please sign in.'}), 201
    except Exception as e:
        if 'Duplicate entry' in str(e):
            return jsonify({'success': False, 'message': 'Email already registered.'}), 409
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/login', methods=['POST'])
def login():
    data     = request.get_json()
    email    = data.get('email',    '').strip()
    password = data.get('password', '').strip()

    cur = mysql.connection.cursor()
    cur.execute('SELECT * FROM users WHERE email = %s', (email,))
    user = cur.fetchone()

    if not user or not check_password_hash(user['password'], password):
        cur.close()
        return jsonify({'success': False, 'message': 'Invalid email or password.'}), 401

    session['user_id']   = user['id']
    session['user_name'] = user['fullname']
    session['is_admin']  = bool(user.get('is_admin'))

    cur.execute(
        'INSERT INTO login_sessions (user_id, ip_address) VALUES (%s, %s)',
        (user['id'], request.remote_addr)
    )
    mysql.connection.commit()
    cur.close()

    return jsonify({
        'success': True,
        'message': 'Login successful!',
        'user': {
            'id':       user['id'],
            'fullname': user['fullname'],
            'email':    user['email'],
            'is_admin': bool(user.get('is_admin'))
        }
    })

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out.'})

# ════════════════════════════════════════════════════════
# RESIDENT — DOCUMENT REQUESTS
# ════════════════════════════════════════════════════════

@app.route('/submit_request', methods=['POST'])
def submit_request():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 401

    doc_type = request.form.get('doc_type', '').strip()
    purpose  = request.form.get('purpose',  '').strip()
    barangay = request.form.get('barangay', '').strip()
    file     = request.files.get('file')

    if not doc_type or not purpose or not barangay or not file:
        return jsonify({'success': False, 'message': 'All fields are required.'}), 400

    filename = f"{session['user_id']}_{int(time.time())}_{file.filename}"
    file.save(os.path.join(UPLOAD_FOLDER, filename))

    cur = mysql.connection.cursor()
    cur.execute(
        'INSERT INTO document_requests (user_id, barangay, doc_type, purpose, file_name) VALUES (%s, %s, %s, %s, %s)',
        (session['user_id'], barangay, doc_type, purpose, filename)
    )
    mysql.connection.commit()
    req_id = cur.lastrowid
    cur.close()
    return jsonify({'success': True, 'message': 'Request submitted!', 'id': req_id}), 201

@app.route('/my_requests')
def my_requests():
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 401

    cur = mysql.connection.cursor()
    cur.execute(
        '''SELECT id, doc_type, purpose, file_name, status,
           DATE_FORMAT(updated_at, "%%m/%%d/%%Y %%h:%%i %%p") AS updated_at
           FROM document_requests
           WHERE user_id = %s ORDER BY updated_at DESC''',
        (session['user_id'],)
    )
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'requests': rows})

@app.route('/cancel_request/<int:req_id>', methods=['DELETE'])
def cancel_request(req_id):
    if 'user_id' not in session:
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 401

    cur = mysql.connection.cursor()
    cur.execute(
        'DELETE FROM document_requests WHERE id = %s AND user_id = %s AND status = "PENDING"',
        (req_id, session['user_id'])
    )
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'Request cancelled.'})

# ════════════════════════════════════════════════════════
# ADMIN
# ════════════════════════════════════════════════════════

def admin_required():
    return 'user_id' in session and session.get('is_admin')

@app.route('/admin/me')
def admin_me():
    if not admin_required():
        return jsonify({'is_admin': False})
    return jsonify({'is_admin': True, 'id': session['user_id'], 'fullname': session['user_name']})

@app.route('/admin/stats')
def admin_stats():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    cur = mysql.connection.cursor()
    cur.execute('SELECT COUNT(*) AS c FROM users')
    total_users = cur.fetchone()['c']
    cur.execute('SELECT COUNT(*) AS c FROM document_requests')
    total_requests = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) AS c FROM document_requests WHERE status='PENDING'")
    pending = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) AS c FROM document_requests WHERE status='APPROVED'")
    approved = cur.fetchone()['c']
    cur.execute("SELECT COUNT(*) AS c FROM document_requests WHERE status='REJECTED'")
    rejected = cur.fetchone()['c']
    cur.execute('SELECT doc_type, COUNT(*) AS count FROM document_requests GROUP BY doc_type ORDER BY count DESC LIMIT 6')
    by_type = cur.fetchall()
    cur.close()

    return jsonify({
        'success': True,
        'total_users': total_users, 'total_requests': total_requests,
        'pending': pending, 'approved': approved, 'rejected': rejected,
        'by_type': by_type
    })

@app.route('/admin/requests')
def admin_requests():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    status_filter   = request.args.get('status', '')
    search          = request.args.get('search', '')
    barangay_filter = request.args.get('barangay', '')

    query = '''
        SELECT dr.id, dr.barangay, dr.doc_type, dr.purpose, dr.file_name, dr.status,
               DATE_FORMAT(dr.updated_at, "%%m/%%d/%%Y %%h:%%i %%p") AS updated_at,
               u.fullname, u.email, u.address
        FROM document_requests dr
        JOIN users u ON u.id = dr.user_id
        WHERE 1=1
    '''
    params = []
    if status_filter:
        query += ' AND dr.status = %s'; params.append(status_filter)
    if search:
        query += ' AND (u.fullname LIKE %s OR u.email LIKE %s OR dr.doc_type LIKE %s)'
        like = f'%{search}%'; params.extend([like, like, like])
    if barangay_filter:
        query += ' AND dr.barangay = %s'; params.append(barangay_filter)
    query += ' ORDER BY dr.updated_at DESC'

    cur = mysql.connection.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'requests': rows})

@app.route('/admin/requests/<int:req_id>/status', methods=['PATCH'])
def update_status(req_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    new_status = request.get_json().get('status', '').upper()
    if new_status not in ('APPROVED', 'REJECTED', 'PENDING'):
        return jsonify({'success': False, 'message': 'Invalid status.'}), 400

    cur = mysql.connection.cursor()
    cur.execute('UPDATE document_requests SET status = %s WHERE id = %s', (new_status, req_id))
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': f'Request marked as {new_status}.'})

@app.route('/admin/users')
def admin_users():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    cur = mysql.connection.cursor()
    cur.execute('''
        SELECT u.id, u.fullname, u.email, u.address,
               DATE_FORMAT(u.created_at, '%m/%d/%Y') AS joined,
               COUNT(dr.id) AS total_requests
        FROM users u
        LEFT JOIN document_requests dr ON dr.user_id = u.id
        GROUP BY u.id ORDER BY u.created_at DESC
    ''')
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'users': rows})

@app.route('/admin/users/<int:user_id>', methods=['DELETE'])
def delete_user(user_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    cur = mysql.connection.cursor()
    cur.execute('DELETE FROM users WHERE id = %s', (user_id,))
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'User deleted.'})

@app.route('/admin/barangay_residents')
def barangay_residents():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403

    cur = mysql.connection.cursor()
    cur.execute('''
        SELECT
            dr.barangay,
            u.id,
            u.fullname,
            u.email,
            DATE_FORMAT(u.created_at, '%m/%d/%Y') AS joined,
            COUNT(dr.id) AS total_requests
        FROM users u
        LEFT JOIN document_requests dr ON dr.user_id = u.id
        WHERE u.is_admin = 0
        GROUP BY dr.barangay, u.id
        ORDER BY dr.barangay ASC, u.fullname ASC
    ''')
    rows = cur.fetchall()
    cur.close()

    from collections import defaultdict
    groups = defaultdict(list)
    for r in rows:
        brgy = r['barangay'] or 'No Purok Assigned'
        groups[brgy].append({
            'id':             r['id'],
            'fullname':       r['fullname'],
            'email':          r['email'],
            'joined':         r['joined'],
            'total_requests': r['total_requests']
        })

    result = [{'barangay': k, 'residents': v} for k, v in groups.items()]
    return jsonify({'success': True, 'barangays': result})

# ════════════════════════════════════════════════════════
# RESIDENTS LIST
# ════════════════════════════════════════════════════════

@app.route('/admin/residents_list', methods=['GET'])
def residents_list():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    cur = mysql.connection.cursor()
    cur.execute('''
        SELECT id, fullname, address, age, purok,
               DATE_FORMAT(created_at, '%m/%d/%Y') AS created_at
        FROM residents_list ORDER BY fullname ASC
    ''')
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'residents': rows})

@app.route('/admin/residents_list', methods=['POST'])
def add_resident():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    data     = request.get_json()
    fullname = data.get('fullname', '').strip()
    address  = data.get('address',  '').strip()
    age      = data.get('age',      '')
    purok    = data.get('purok',    '').strip()
    if not fullname or not address or not age:
        return jsonify({'success': False, 'message': 'All fields are required.'}), 400
    try:
        age = int(age)
        if age < 1 or age > 120:
            raise ValueError
    except ValueError:
        return jsonify({'success': False, 'message': 'Please enter a valid age.'}), 400
    cur = mysql.connection.cursor()
    cur.execute(
        'INSERT INTO residents_list (fullname, address, age, purok) VALUES (%s, %s, %s, %s)',
        (fullname, address, age, purok)
    )
    mysql.connection.commit()
    new_id = cur.lastrowid
    cur.close()
    return jsonify({'success': True, 'message': 'Resident added.', 'id': new_id}), 201

@app.route('/admin/residents_list/<int:res_id>', methods=['PUT'])
def edit_resident(res_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    data     = request.get_json()
    fullname = data.get('fullname', '').strip()
    address  = data.get('address',  '').strip()
    age      = data.get('age',      '')
    purok    = data.get('purok',    '').strip()
    if not fullname or not address or not age:
        return jsonify({'success': False, 'message': 'All fields are required.'}), 400
    try:
        age = int(age)
        if age < 1 or age > 120:
            raise ValueError
    except ValueError:
        return jsonify({'success': False, 'message': 'Please enter a valid age.'}), 400
    cur = mysql.connection.cursor()
    cur.execute(
        'UPDATE residents_list SET fullname=%s, address=%s, age=%s, purok=%s WHERE id=%s',
        (fullname, address, age, purok, res_id)
    )
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'Resident updated.'})

@app.route('/admin/residents_list/<int:res_id>', methods=['DELETE'])
def delete_resident(res_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    cur = mysql.connection.cursor()
    cur.execute('DELETE FROM residents_list WHERE id = %s', (res_id,))
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'Resident deleted.'})


# ════════════════════════════════════════════════════════
# CRIMINAL RECORDS
# ════════════════════════════════════════════════════════

@app.route('/admin/criminal_records', methods=['GET'])
def get_all_criminal_records():
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    cur = mysql.connection.cursor()
    cur.execute('''
        SELECT cr.id, cr.offense, cr.case_number,
               DATE_FORMAT(cr.date_filed, '%m/%d/%Y') AS date_filed,
               cr.status, cr.remarks,
               DATE_FORMAT(cr.created_at, '%m/%d/%Y') AS created_at,
               rl.id AS resident_id, rl.fullname, rl.purok
        FROM criminal_records cr
        JOIN residents_list rl ON rl.id = cr.resident_id
        ORDER BY cr.created_at DESC
    ''')
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'records': rows})

@app.route('/admin/criminal_records/<int:res_id>', methods=['GET'])
def get_resident_criminal_records(res_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    cur = mysql.connection.cursor()
    cur.execute('''
        SELECT id, offense, case_number,
               DATE_FORMAT(date_filed, '%m/%d/%Y') AS date_filed,
               status, remarks,
               DATE_FORMAT(created_at, '%m/%d/%Y') AS created_at
        FROM criminal_records WHERE resident_id = %s ORDER BY created_at DESC
    ''', (res_id,))
    rows = cur.fetchall()
    cur.close()
    return jsonify({'success': True, 'records': rows})

@app.route('/admin/criminal_records/<int:res_id>', methods=['POST'])
def add_criminal_record(res_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    data        = request.get_json()
    offense     = data.get('offense', '').strip()
    case_number = data.get('case_number', '').strip()
    date_filed  = data.get('date_filed', None)
    status      = data.get('status', 'Pending').strip()
    remarks     = data.get('remarks', '').strip()
    if not offense:
        return jsonify({'success': False, 'message': 'Offense is required.'}), 400
    cur = mysql.connection.cursor()
    cur.execute(
        'INSERT INTO criminal_records (resident_id, offense, case_number, date_filed, status, remarks) VALUES (%s,%s,%s,%s,%s,%s)',
        (res_id, offense, case_number, date_filed or None, status, remarks)
    )
    mysql.connection.commit()
    new_id = cur.lastrowid
    cur.close()
    return jsonify({'success': True, 'message': 'Record added.', 'id': new_id}), 201

@app.route('/admin/criminal_records/entry/<int:rec_id>', methods=['PUT'])
def update_criminal_record(rec_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    data        = request.get_json()
    offense     = data.get('offense', '').strip()
    case_number = data.get('case_number', '').strip()
    date_filed  = data.get('date_filed', None)
    status      = data.get('status', 'Pending').strip()
    remarks     = data.get('remarks', '').strip()
    if not offense:
        return jsonify({'success': False, 'message': 'Offense is required.'}), 400
    cur = mysql.connection.cursor()
    cur.execute(
        'UPDATE criminal_records SET offense=%s, case_number=%s, date_filed=%s, status=%s, remarks=%s WHERE id=%s',
        (offense, case_number, date_filed or None, status, remarks, rec_id)
    )
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'Record updated.'})

@app.route('/admin/criminal_records/entry/<int:rec_id>', methods=['DELETE'])
def delete_criminal_record(rec_id):
    if not admin_required():
        return jsonify({'success': False, 'message': 'Unauthorized.'}), 403
    cur = mysql.connection.cursor()
    cur.execute('DELETE FROM criminal_records WHERE id = %s', (rec_id,))
    mysql.connection.commit()
    cur.close()
    return jsonify({'success': True, 'message': 'Record deleted.'})

# ════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════

if __name__ == '__main__':
    try:
        init_db()
        print("✓ Database initialized")
        print("✓ Running at http://127.0.0.1:5000")
        print()
        print("  To create an admin account, run this SQL once:")
        print("  UPDATE users SET is_admin=1 WHERE email='your@email.com';")
    except Exception as e:
        print("DB init error:", e)

    app.run(debug=True)