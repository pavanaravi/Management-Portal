import os
import sqlite3
from functools import wraps
from datetime import date
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, g, send_from_directory, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "change-this-secret-key"
)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_DIR = BASE_DIR / "uploads" / "documents"

INSTANCE_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

DATABASE = os.environ.get(
    "DATABASE_PATH", str(INSTANCE_DIR / "management.db")
)

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def column_exists(db, table, column):
    return any(
        row["name"] == column
        for row in db.execute(f"PRAGMA table_info({table})")
    )


def init_db():
    db = get_db()

    # Existing student table
    db.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            course TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Add new columns without deleting old student records
    additions = {
        "password_hash": "TEXT",
        "role": "TEXT DEFAULT 'student'",
        "phone": "TEXT",
        "dob": "TEXT",
        "address": "TEXT"
    }

    for column, definition in additions.items():
        if not column_exists(db, "students", column):
            db.execute(
                f"ALTER TABLE students ADD COLUMN {column} {definition}"
            )

    db.executescript("""
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS enrollments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            enrolled_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_id, course_id),
            FOREIGN KEY(student_id)
                REFERENCES students(id) ON DELETE CASCADE,
            FOREIGN KEY(course_id)
                REFERENCES courses(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            filename TEXT NOT NULL,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(student_id)
                REFERENCES students(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            attendance_date TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK(status IN ('Present', 'Absent')),
            UNIQUE(student_id, attendance_date),
            FOREIGN KEY(student_id)
                REFERENCES students(id) ON DELETE CASCADE
        );
    """)

    # Default courses
    if db.execute("SELECT COUNT(*) FROM courses").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO courses(name, description) VALUES (?, ?)",
            [
                ("MSc Data Science", "Postgraduate data science programme."),
                ("BTech Computer Science", "Computer science programme."),
                ("BCA", "Bachelor of Computer Applications."),
                ("MCA", "Master of Computer Applications.")
            ]
        )

    # Link existing students to matching courses
    old_students = db.execute(
        "SELECT id, course FROM students"
    ).fetchall()

    for student in old_students:
        if student["course"]:
            course = db.execute(
                "SELECT id FROM courses WHERE name = ?",
                (student["course"],)
            ).fetchone()

            if course:
                db.execute("""
                    INSERT OR IGNORE INTO enrollments(student_id, course_id)
                    VALUES (?, ?)
                """, (student["id"], course["id"]))

    # Create a local demo admin account if it does not exist
    admin_email = os.environ.get(
        "ADMIN_EMAIL", "admin@example.com"
    ).strip().lower()

    admin_password = os.environ.get(
        "ADMIN_PASSWORD", "Admin@123"
    )

    admin = db.execute(
        "SELECT id FROM students WHERE lower(email)=?",
        (admin_email,)
    ).fetchone()

    if not admin:
        db.execute("""
            INSERT INTO students
                (name, email, course, password_hash, role)
            VALUES (?, ?, ?, ?, 'admin')
        """, (
            "Portal Administrator",
            admin_email,
            "Administration",
            generate_password_hash(admin_password)
        ))
    else:
        db.execute("""
            UPDATE students
            SET role='admin'
            WHERE id=?
        """, (admin["id"],))

        # Set a password for an existing admin only if it has none
        existing = db.execute(
            "SELECT password_hash FROM students WHERE id=?",
            (admin["id"],)
        ).fetchone()

        if not existing["password_hash"]:
            db.execute("""
                UPDATE students SET password_hash=? WHERE id=?
            """, (generate_password_hash(admin_password), admin["id"]))

    db.commit()


@app.before_request
def prepare_database():
    if not getattr(app, "_database_initialized", False):
        init_db()
        app._database_initialized = True


# --------------------------------------------------
# AUTHENTICATION AND HELPERS
# --------------------------------------------------

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            abort(403)

        return view(*args, **kwargs)
    return wrapped


def current_user():
    if "user_id" not in session:
        return None

    return get_db().execute(
        "SELECT * FROM students WHERE id=?",
        (session["user_id"],)
    ).fetchone()


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
@login_required
def index():
    db = get_db()

    if session.get("role") == "admin":
        total_students = db.execute("""
            SELECT COUNT(*) FROM students WHERE role='student'
        """).fetchone()[0]

        total_courses = db.execute(
            "SELECT COUNT(*) FROM courses"
        ).fetchone()[0]

        total_documents = db.execute(
            "SELECT COUNT(*) FROM documents"
        ).fetchone()[0]

        recent_students = db.execute("""
            SELECT id, name, email, course, created_at
            FROM students
            WHERE role='student'
            ORDER BY id DESC LIMIT 5
        """).fetchall()

        return render_template(
            "index.html",
            total_students=total_students,
            total_courses=total_courses,
            total_documents=total_documents,
            recent_students=recent_students
        )

    student_id = session["user_id"]
    student = current_user()

    attendance_count = db.execute("""
        SELECT COUNT(*) FROM attendance
        WHERE student_id=? AND status='Present'
    """, (student_id,)).fetchone()[0]

    document_count = db.execute("""
        SELECT COUNT(*) FROM documents WHERE student_id=?
    """, (student_id,)).fetchone()[0]

    course_count = db.execute("""
        SELECT COUNT(*) FROM enrollments WHERE student_id=?
    """, (student_id,)).fetchone()[0]

    return render_template(
        "index.html",
        student=student,
        attendance_count=attendance_count,
        document_count=document_count,
        course_count=course_count
    )


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM students WHERE lower(email)=?",
            (email,)
        ).fetchone()

        if (
            user
            and user["password_hash"]
            and check_password_hash(user["password_hash"], password)
        ):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"] or "student"

            flash(f"Welcome, {user['name']}!", "success")
            return redirect(url_for("index"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")


# --------------------------------------------------
# STUDENT REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    db = get_db()

    courses = db.execute(
        "SELECT * FROM courses ORDER BY name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        course_id = request.form.get("course_id", type=int)

        course = db.execute(
            "SELECT * FROM courses WHERE id=?",
            (course_id,)
        ).fetchone()

        if not name or not email or len(password) < 6 or not course:
            flash(
                "Fill all details and use a password of at least 6 characters.",
                "danger"
            )
            return render_template("register.html", courses=courses)

        try:
            cursor = db.execute("""
                INSERT INTO students
                    (name, email, course, password_hash, role)
                VALUES (?, ?, ?, ?, 'student')
            """, (
                name,
                email,
                course["name"],
                generate_password_hash(password)
            ))

            student_id = cursor.lastrowid

            db.execute("""
                INSERT INTO enrollments(student_id, course_id)
                VALUES (?, ?)
            """, (student_id, course_id))

            db.commit()

            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            db.rollback()
            flash("This email is already registered.", "danger")

    return render_template("register.html", courses=courses)


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# --------------------------------------------------
# STUDENT MANAGEMENT - ADMIN
# --------------------------------------------------

@app.route("/students")
@admin_required
def students():
    rows = get_db().execute("""
        SELECT * FROM students
        WHERE role='student'
        ORDER BY id DESC
    """).fetchall()

    return render_template("students.html", students=rows)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    db = get_db()

    courses = db.execute(
        "SELECT * FROM courses ORDER BY name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        course_id = request.form.get("course_id", type=int)
        password = request.form.get("password", "")

        course = db.execute(
            "SELECT * FROM courses WHERE id=?",
            (course_id,)
        ).fetchone()

        if not name or not email or not course or len(password) < 6:
            flash("Fill all fields and enter a password of at least 6 characters.", "danger")
        else:
            try:
                cursor = db.execute("""
                    INSERT INTO students
                        (name, email, course, password_hash, role)
                    VALUES (?, ?, ?, ?, 'student')
                """, (
                    name,
                    email,
                    course["name"],
                    generate_password_hash(password)
                ))

                db.execute("""
                    INSERT INTO enrollments(student_id, course_id)
                    VALUES (?, ?)
                """, (cursor.lastrowid, course_id))

                db.commit()
                flash("Student added successfully.", "success")
                return redirect(url_for("students"))

            except sqlite3.IntegrityError:
                db.rollback()
                flash("That email is already registered.", "danger")

    return render_template(
        "edit_student.html",
        student=None,
        courses=courses,
        page_title="Add Student"
    )


@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_student(student_id):
    db = get_db()

    student = db.execute("""
        SELECT * FROM students
        WHERE id=? AND role='student'
    """, (student_id,)).fetchone()

    if not student:
        abort(404)

    courses = db.execute(
        "SELECT * FROM courses ORDER BY name"
    ).fetchall()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        course_id = request.form.get("course_id", type=int)
        password = request.form.get("password", "")

        course = db.execute(
            "SELECT * FROM courses WHERE id=?",
            (course_id,)
        ).fetchone()

        if not name or not email or not course:
            flash("Name, email and course are required.", "danger")

        elif password and len(password) < 6:
            flash("New password must contain at least 6 characters.", "danger")

        else:
            try:
                if password:
                    db.execute("""
                        UPDATE students
                        SET name=?, email=?, course=?, password_hash=?
                        WHERE id=?
                    """, (
                        name, email, course["name"],
                        generate_password_hash(password), student_id
                    ))
                else:
                    db.execute("""
                        UPDATE students
                        SET name=?, email=?, course=?
                        WHERE id=?
                    """, (name, email, course["name"], student_id))

                db.execute(
                    "DELETE FROM enrollments WHERE student_id=?",
                    (student_id,)
                )

                db.execute("""
                    INSERT INTO enrollments(student_id, course_id)
                    VALUES (?, ?)
                """, (student_id, course_id))

                db.commit()
                flash("Student details updated.", "success")
                return redirect(url_for("students"))

            except sqlite3.IntegrityError:
                db.rollback()
                flash("That email address is already in use.", "danger")

    return render_template(
        "edit_student.html",
        student=student,
        courses=courses,
        page_title="Edit Student"
    )


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@admin_required
def delete_student(student_id):
    db = get_db()

    if student_id == session["user_id"]:
        flash("You cannot delete the account currently in use.", "danger")
    else:
        # Remove uploaded files belonging to this student
        docs = db.execute(
            "SELECT filename FROM documents WHERE student_id=?",
            (student_id,)
        ).fetchall()

        for doc in docs:
            file_path = UPLOAD_DIR / doc["filename"]
            if file_path.exists():
                file_path.unlink()

        db.execute("""
            DELETE FROM students
            WHERE id=? AND role='student'
        """, (student_id,))

        db.commit()
        flash("Student deleted.", "success")

    return redirect(url_for("students"))


# --------------------------------------------------
# COURSES
# --------------------------------------------------

@app.route("/courses", methods=["GET", "POST"])
@login_required
def courses():
    db = get_db()

    if request.method == "POST":

        if session.get("role") == "admin":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()

            if name:
                try:
                    db.execute("""
                        INSERT INTO courses(name, description)
                        VALUES (?, ?)
                    """, (name, description))

                    db.commit()
                    flash("Course created.", "success")

                except sqlite3.IntegrityError:
                    flash("That course already exists.", "warning")
            else:
                flash("Course name is required.", "danger")

        else:
            course_id = request.form.get("course_id", type=int)

            exists = db.execute(
                "SELECT id FROM courses WHERE id=?",
                (course_id,)
            ).fetchone()

            if exists:
                try:
                    db.execute("""
                        INSERT INTO enrollments(student_id, course_id)
                        VALUES (?, ?)
                    """, (session["user_id"], course_id))

                    db.commit()
                    flash("You have enrolled in the course.", "success")

                except sqlite3.IntegrityError:
                    flash("You are already enrolled.", "info")

        return redirect(url_for("courses"))

    all_courses = db.execute(
        "SELECT * FROM courses ORDER BY name"
    ).fetchall()

    if session.get("role") == "admin":
        enrolled = db.execute("""
            SELECT
                e.id,
                s.name AS student_name,
                c.name AS course_name,
                e.enrolled_at
            FROM enrollments e
            JOIN students s ON s.id=e.student_id
            JOIN courses c ON c.id=e.course_id
            ORDER BY e.id DESC
        """).fetchall()

    else:
        enrolled = db.execute("""
            SELECT c.*
            FROM enrollments e
            JOIN courses c ON c.id=e.course_id
            WHERE e.student_id=?
            ORDER BY c.name
        """, (session["user_id"],)).fetchall()

    return render_template(
        "courses.html",
        courses=all_courses,
        enrolled=enrolled
    )


@app.route("/courses/<int:course_id>/delete", methods=["POST"])
@admin_required
def delete_course(course_id):
    db = get_db()

    db.execute(
        "DELETE FROM courses WHERE id=?",
        (course_id,)
    )

    db.commit()
    flash("Course deleted.", "success")

    return redirect(url_for("courses"))


# --------------------------------------------------
# DOCUMENTS
# --------------------------------------------------

@app.route("/documents", methods=["GET", "POST"])
@login_required
def documents():
    db = get_db()

    if request.method == "POST":

        if session.get("role") == "admin":
            student_id = request.form.get("student_id", type=int)
        else:
            student_id = session["user_id"]

        title = request.form.get("title", "").strip()
        uploaded = request.files.get("document")

        owner = db.execute("""
            SELECT id FROM students
            WHERE id=? AND role='student'
        """, (student_id,)).fetchone()

        if not owner or not title or not uploaded or not uploaded.filename:
            flash("Choose a student, enter a title and select a file.", "danger")

        elif not allowed_file(uploaded.filename):
            flash("Only PDF, PNG, JPG and JPEG files are allowed.", "danger")

        else:
            safe_name = secure_filename(uploaded.filename)
            stored_name = (
                f"{student_id}_{os.urandom(8).hex()}_{safe_name}"
            )

            uploaded.save(UPLOAD_DIR / stored_name)

            db.execute("""
                INSERT INTO documents(student_id, title, filename)
                VALUES (?, ?, ?)
            """, (student_id, title, stored_name))

            db.commit()
            flash("Document uploaded.", "success")

        return redirect(url_for("documents"))

    if session.get("role") == "admin":
        docs = db.execute("""
            SELECT d.*, s.name AS student_name
            FROM documents d
            JOIN students s ON s.id=d.student_id
            ORDER BY d.id DESC
        """).fetchall()

        student_options = db.execute("""
            SELECT id, name FROM students
            WHERE role='student'
            ORDER BY name
        """).fetchall()

    else:
        docs = db.execute("""
            SELECT * FROM documents
            WHERE student_id=?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

        student_options = []

    return render_template(
        "documents.html",
        documents=docs,
        student_options=student_options
    )


@app.route("/documents/<int:document_id>/download")
@login_required
def download_document(document_id):
    doc = get_db().execute(
        "SELECT * FROM documents WHERE id=?",
        (document_id,)
    ).fetchone()

    if not doc:
        abort(404)

    if (
        session.get("role") != "admin"
        and doc["student_id"] != session["user_id"]
    ):
        abort(403)

    return send_from_directory(
        UPLOAD_DIR,
        doc["filename"],
        as_attachment=True
    )


@app.route("/documents/<int:document_id>/delete", methods=["POST"])
@login_required
def delete_document(document_id):
    db = get_db()

    doc = db.execute(
        "SELECT * FROM documents WHERE id=?",
        (document_id,)
    ).fetchone()

    if not doc:
        abort(404)

    if (
        session.get("role") != "admin"
        and doc["student_id"] != session["user_id"]
    ):
        abort(403)

    file_path = UPLOAD_DIR / doc["filename"]

    if file_path.exists():
        file_path.unlink()

    db.execute(
        "DELETE FROM documents WHERE id=?",
        (document_id,)
    )

    db.commit()
    flash("Document deleted.", "success")

    return redirect(url_for("documents"))


# --------------------------------------------------
# ATTENDANCE
# --------------------------------------------------

@app.route("/attendance", methods=["GET", "POST"])
@login_required
def attendance():
    db = get_db()

    if request.method == "POST":
        if session.get("role") != "admin":
            abort(403)

        student_id = request.form.get("student_id", type=int)
        attendance_date = request.form.get("attendance_date", "").strip()
        status = request.form.get("status", "")

        if status not in ("Present", "Absent"):
            abort(400)

        student = db.execute("""
            SELECT id FROM students
            WHERE id=? AND role='student'
        """, (student_id,)).fetchone()

        if not student or not attendance_date:
            flash("Choose a valid student and date.", "danger")
        else:
            db.execute("""
                INSERT INTO attendance
                    (student_id, attendance_date, status)
                VALUES (?, ?, ?)
                ON CONFLICT(student_id, attendance_date)
                DO UPDATE SET status=excluded.status
            """, (student_id, attendance_date, status))

            db.commit()
            flash("Attendance saved.", "success")

        return redirect(url_for("attendance"))

    if session.get("role") == "admin":
        records = db.execute("""
            SELECT a.*, s.name AS student_name
            FROM attendance a
            JOIN students s ON s.id=a.student_id
            ORDER BY a.attendance_date DESC, s.name
        """).fetchall()

        student_options = db.execute("""
            SELECT id, name FROM students
            WHERE role='student'
            ORDER BY name
        """).fetchall()

    else:
        records = db.execute("""
            SELECT * FROM attendance
            WHERE student_id=?
            ORDER BY attendance_date DESC
        """, (session["user_id"],)).fetchall()

        student_options = []

    return render_template(
        "attendance.html",
        records=records,
        student_options=student_options,
        today=date.today().isoformat()
    )


# --------------------------------------------------
# PROFILE
# --------------------------------------------------

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    user = current_user()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        dob = request.form.get("dob", "").strip()
        address = request.form.get("address", "").strip()
        new_password = request.form.get("password", "")

        if not name:
            flash("Name cannot be empty.", "danger")

        elif new_password and len(new_password) < 6:
            flash("New password must contain at least 6 characters.", "danger")

        else:
            if new_password:
                db.execute("""
                    UPDATE students
                    SET name=?, phone=?, dob=?, address=?, password_hash=?
                    WHERE id=?
                """, (
                    name, phone, dob, address,
                    generate_password_hash(new_password),
                    user["id"]
                ))
            else:
                db.execute("""
                    UPDATE students
                    SET name=?, phone=?, dob=?, address=?
                    WHERE id=?
                """, (name, phone, dob, address, user["id"]))

            db.commit()
            session["name"] = name

            flash("Profile updated.", "success")
            return redirect(url_for("profile"))

    return render_template("profile.html", user=current_user())


# --------------------------------------------------
# API AND HEALTH CHECK
# --------------------------------------------------

@app.route("/api/students")
@admin_required
def api_students():
    rows = get_db().execute("""
        SELECT id, name, email, course, created_at
        FROM students
        WHERE role='student'
        ORDER BY id DESC
    """).fetchall()

    return {"students": [dict(row) for row in rows]}


@app.route("/health")
def health():
    return {"status": "ok"}


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to view this page."
    ), 403


@app.errorhandler(404)
def not_found(error):
    return render_template(
        "error.html",
        code=404,
        message="The page or item you requested was not found."
    ), 404


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5001,
        debug=True
    )