"""
How this file is organised
    1. Settings           - folders, limits, the Flask app
    2. Database           - tables and the small functions that talk to them
    3. Helper functions   - logging, prices, review formatting, image checks
    4. Security checks    - run before and after EVERY request
    5. Pages (routes)     - one function per web address
    6. Start-up
"""
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, send_from_directory, session, url_for)
from markupsafe import Markup, escape
from werkzeug.security import check_password_hash, generate_password_hash

# 1. SETTINGS
BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
DATA_FOLDER = os.path.join(BASE_FOLDER, "instance") 
UPLOAD_FOLDER = os.path.join(DATA_FOLDER, "uploads")
DATABASE = os.path.join(DATA_FOLDER, "shop.db")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

MAX_IMAGE_SIZE = 1024 * 1024      # product pictures can be 1 MB at most
KEEP_ACTIVITY_DAYS = 30           # analytics are deleted after 30 days
MAX_WRONG_PASSWORDS = 5           # the account locks after 5 wrong passwords
LOCK_MINUTES = 5                  # account locks for 5 minutes


def get_secret_key():
    """The secret key signs the login cookie and saved in a file."""
    key_file = os.path.join(DATA_FOLDER, "secret_key.txt")
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(secrets.token_hex(32))
    with open(key_file) as f:
        return f.read().strip()


app = Flask(__name__)
app.secret_key = get_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024        # refuse requests over 2 MB
app.config["SESSION_COOKIE_HTTPONLY"] = True              
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"             # not sent along with other sites' forms
app.config["SESSION_COOKIE_SECURE"] = False               # change to True if the site uses HTTPS
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)   # logged out after 30 idle minutes


# 2. DATABASE SQLite
TABLES = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',        -- user, seller or admin
    active INTEGER NOT NULL DEFAULT 1,        -- 1 = can log in, 0 = disabled
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seller_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price_pence INTEGER NOT NULL,             -- money is stored as whole pence
    image TEXT,
    active INTEGER NOT NULL DEFAULT 1,        -- 1 = shown in the shop, 0 = hidden
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (           -- the simulated purchases
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    total_pence INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    rating INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (user_id, product_id)              -- one review per person per product
);
CREATE TABLE IF NOT EXISTS audit_log (        -- what administrators did
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity_log (     -- small analytics for logged-in users
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def now():
    """The current date and time as text, e.g. 2026-11-25 10:30:00."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    """Open the database (once per request)."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row            # lets us write row["name"]
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, values=()):
    """Run a SELECT and return all rows.
    ALWAYS put user data in `values` (matching the ? marks) and never join it into
    the SQL text. That is what stops SQL injection."""
    return get_db().execute(sql, values).fetchall()


def query_one(sql, values=()):
    """Like query() but returns only the first row (or None)."""
    return get_db().execute(sql, values).fetchone()


def change(sql, values=()):
    """Run an INSERT, UPDATE or DELETE and save it. Returns the new row's id."""
    db = get_db()
    result = db.execute(sql, values)
    db.commit()
    return result.lastrowid


def hash_password(password):
    """Salted PBKDF2-SHA256 hash. The real password is never stored."""
    return generate_password_hash(password, method="pbkdf2:sha256")


def setup_database():
    """Create the tables and, the very first time, some fake test data."""
    get_db().executescript(TABLES)
    if query_one("SELECT id FROM users LIMIT 1") is None:
        # LOCAL TEST ACCOUNTS ONLY fake data for demonstration.
        change("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
               ("admin", hash_password("Admin#2026pass"), "admin", now()))
        seller_id = change("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                           ("seller", hash_password("Seller#2026pass"), "seller", now()))
        change("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
               ("customer", hash_password("Customer#2026pass"), "user", now()))
        demo_products = [
            ("Retro Desk Lamp", "A bright, adjustable desk lamp with a metal base.", 1999),
            ("Wireless Mouse", "Quiet clicks and a long battery life.", 1250),
            ("Stainless Water Bottle", "Keeps drinks cold for 24 hours. 750ml.", 1499),
            ("Notebook Pack (3)", "Three lined notebooks, A5 size.", 599),
            ("USB-C Charging Cable", "1 metre braided cable, fast charging.", 799),
            ("Canvas Backpack", "Roomy backpack with a laptop pocket.", 3499),
        ]
        for name, description, price in demo_products:
            change("INSERT INTO products (seller_id, name, description, price_pence, created_at) VALUES (?,?,?,?,?)",
                   (seller_id, name, description, price, now()))
    delete_old_activity()


def delete_old_activity():
    """Retention rule: analytics older than KEEP_ACTIVITY_DAYS days are deleted."""
    cutoff = datetime.now() - timedelta(days=KEEP_ACTIVITY_DAYS)
    change("DELETE FROM activity_log WHERE created_at < ?", (cutoff.strftime("%Y-%m-%d %H:%M:%S"),))


# 3. HELPER FUNCTIONS
def log_activity(action, detail=""):
    """Analytics for LOGGED-IN users only. We save who did what and which product.
    We never save IP addresses, browser details or the words someone searched for."""
    if g.user is not None:
        change("INSERT INTO activity_log (user_id, action, detail, created_at) VALUES (?,?,?,?)",
               (g.user["id"], action, detail, now()))


def write_audit(action, detail):
    """Record what an administrator did (who, what, when)."""
    change("INSERT INTO audit_log (admin_id, action, detail, created_at) VALUES (?,?,?,?)",
           (g.user["id"], action, detail, now()))


def pounds(pence):
    """1999 becomes £19.99 (used in the HTML pages)."""
    return "£{:.2f}".format(pence / 100)


def review_format(text):
    """Basic formatting for reviews WITHOUT allowing real HTML.
    Step 1: escape() turns < > & " into harmless text, so no <script> can survive.
    Step 2: only then do WE add our own tags for **bold**, *italic* and '- ' bullets."""
    html = ""
    in_list = False
    for line in str(text).splitlines():
        line = str(escape(line))                                        
        line = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", line)   
        line = re.sub(r"\*(.+?)\*", r"<em>\1</em>", line)           
        if line.startswith("- "):
            if not in_list:
                html += "<ul>"
                in_list = True
            html += "<li>" + line[2:] + "</li>"
        else:
            if in_list:
                html += "</ul>"
                in_list = False
            if line.strip() != "":
                html += "<p>" + line + "</p>"
    if in_list:
        html += "</ul>"
    return Markup(html)


def csrf_token():
    """The secret form token (used by every form in the HTML pages)."""
    return session["csrf_token"]


# Make these functions usable inside the HTML pages.
app.jinja_env.filters["pounds"] = pounds
app.jinja_env.filters["review_format"] = review_format
app.jinja_env.globals["csrf_token"] = csrf_token


def image_type(data):
    """Find the real picture type from the first bytes of the file (not from its name)."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "gif"
    return None


def save_image(uploaded_file):
    """Safely save an uploaded picture and return its new file name.
    Returns None if no file was chosen. Raises ValueError (with a friendly
    message) if the file is not safe."""
    if uploaded_file is None or uploaded_file.filename == "":
        return None
    data = uploaded_file.read(MAX_IMAGE_SIZE + 1)
    if len(data) > MAX_IMAGE_SIZE:
        raise ValueError("Image is too big (maximum 1 MB).")
    kind = image_type(data)
    if kind is None:
        raise ValueError("Only real PNG, JPG or GIF images are allowed.")
    # We ignore the name the user gave the file and make a random one.
    file_name = secrets.token_hex(16) + "." + kind
    with open(os.path.join(UPLOAD_FOLDER, file_name), "wb") as f:
        f.write(data)
    return file_name


def is_safe_image_name(file_name):
    """Our own image names look like 32 random letters/numbers + .png/.jpg/.gif"""
    return re.fullmatch(r"[0-9a-f]{32}\.(png|jpg|gif)", file_name) is not None


def delete_image(file_name):
    if file_name and is_safe_image_name(file_name):
        try:
            os.remove(os.path.join(UPLOAD_FOLDER, file_name))
        except OSError:
            pass


def read_product_form():
    """Check the product form. Returns (name, description, price_pence, error_message)."""
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price_text = request.form.get("price", "").strip()
    if len(name) < 2 or len(name) > 80:
        return None, None, None, "Name must be 2 to 80 characters."
    if len(description) < 5 or len(description) > 1000:
        return None, None, None, "Description must be 5 to 1000 characters."
    if re.fullmatch(r"[0-9]{1,4}(\.[0-9]{1,2})?", price_text) is None:
        return None, None, None, "Price must look like 12.99 (up to 9999.99)."
    price_pence = round(float(price_text) * 100)
    if price_pence < 1:
        return None, None, None, "Price must be more than 0."
    return name, description, price_pence, None


# 4. SECURITY CHECKS (run for every request)
@app.before_request
def before_each_request():
    # 1. Find out who is logged in. We read the user from the database on EVERY
    #    request, so if an admin disables or demotes someone it takes effect at
    #    once. The decision is made on the server, never in the browser.
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        g.user = query_one("SELECT * FROM users WHERE id = ? AND active = 1", (user_id,))
        if g.user is None:
            session.clear()

    # 2. Every visitor gets a secret CSRF token. Our forms send it back, and any
    #    POST without the right token is refused. This stops other websites
    #    from tricking a logged-in user into submitting our forms.
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    if request.method == "POST":
        sent_token = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent_token.encode(), session["csrf_token"].encode()):
            abort(400)


@app.after_request
def add_security_headers(response):
    # These headers tell the browser to be strict (see the report for details).
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'none'; "
        "object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.endpoint not in ("static", "uploaded_file"):
        response.headers["Cache-Control"] = "no-store"     # pages are not kept in caches
    return response


def check_access(*allowed_roles):
    """Call this at the top of a page that needs a login.
    With no roles: any logged-in user may continue.
    With roles, e.g. check_access("admin"): only those roles may continue.
    Returns a redirect if the person is not logged in, otherwise None."""
    if g.user is None:
        flash("Please log in first.")
        return redirect(url_for("login"))
    if len(allowed_roles) > 0 and g.user["role"] not in allowed_roles:
        abort(403)
    return None


ERROR_MESSAGES = {
    400: "Bad request (the form may have expired - go back, refresh and try again).",
    403: "You are not allowed to do that.",
    404: "Page not found.",
    405: "That page does not accept this action.",
    413: "That upload is too large.",
    500: "Something went wrong.",
}


def show_error(error):
    code = getattr(error, "code", 500)
    return render_template("error.html", code=code, message=ERROR_MESSAGES.get(code, "Something went wrong.")), code


for error_code in ERROR_MESSAGES:
    app.register_error_handler(error_code, show_error)


# 5. PAGES
# the shop: search, details, buy, review
@app.route("/")
def index():
    search = request.args.get("q", "").strip()[:100]
    sql = ("SELECT p.*, u.username AS seller FROM products p "
           "JOIN users u ON u.id = p.seller_id WHERE p.active = 1")
    values = ()
    if search != "":
        sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
        values = ("%" + search + "%", "%" + search + "%")
    products = query(sql + " ORDER BY p.id DESC", values)
    log_activity("search" if search != "" else "view_home")  
    return render_template("index.html", products=products, q=search)


@app.route("/product/<int:product_id>")
def product(product_id):
    item = query_one("SELECT p.*, u.username AS seller FROM products p "
                     "JOIN users u ON u.id = p.seller_id WHERE p.id = ? AND p.active = 1", (product_id,))
    if item is None:
        abort(404)
    reviews = query("SELECT r.*, u.username FROM reviews r JOIN users u ON u.id = r.user_id "
                    "WHERE r.product_id = ? ORDER BY r.id DESC", (product_id,))
    # The review form is only shown to people who bought it and have not reviewed it yet.
    can_review = False
    if g.user is not None:
        bought = query_one("SELECT id FROM orders WHERE user_id = ? AND product_id = ?",
                           (g.user["id"], product_id))
        reviewed = query_one("SELECT id FROM reviews WHERE user_id = ? AND product_id = ?",
                             (g.user["id"], product_id))
        can_review = bought is not None and reviewed is None
    log_activity("view_product", "product " + str(product_id))
    return render_template("product.html", p=item, reviews=reviews, can_review=can_review)


@app.route("/product/<int:product_id>/buy", methods=["POST"])
def buy(product_id):
    denied = check_access()
    if denied:
        return denied
    item = query_one("SELECT * FROM products WHERE id = ? AND active = 1", (product_id,))
    if item is None:
        abort(404)
    if item["seller_id"] == g.user["id"]:
        flash("You cannot buy your own product.")
        return redirect(url_for("product", product_id=product_id))
    try:
        quantity = int(request.form.get("quantity", "1"))
    except ValueError:
        quantity = 0
    if quantity < 1 or quantity > 10:
        flash("Quantity must be between 1 and 10.")
        return redirect(url_for("product", product_id=product_id))
    total = item["price_pence"] * quantity
    change("INSERT INTO orders (user_id, product_id, quantity, total_pence, created_at) VALUES (?,?,?,?,?)",
           (g.user["id"], product_id, quantity, total, now()))
    log_activity("purchase", "product " + str(product_id))
    flash("Order placed (simulated - no real payment).")
    return redirect(url_for("my_orders"))


@app.route("/orders")
def my_orders():
    denied = check_access()
    if denied:
        return denied
    orders = query("SELECT o.*, p.name FROM orders o JOIN products p ON p.id = o.product_id "
                   "WHERE o.user_id = ? ORDER BY o.id DESC", (g.user["id"],))
    return render_template("orders.html", orders=orders)


@app.route("/product/<int:product_id>/review", methods=["POST"])
def add_review(product_id):
    denied = check_access()
    if denied:
        return denied
    if query_one("SELECT id FROM products WHERE id = ? AND active = 1", (product_id,)) is None:
        abort(404)
    # only people with a recorded purchase may review.
    bought = query_one("SELECT id FROM orders WHERE user_id = ? AND product_id = ?", (g.user["id"], product_id))
    if bought is None:
        abort(403)
    reviewed = query_one("SELECT id FROM reviews WHERE user_id = ? AND product_id = ?", (g.user["id"], product_id))
    if reviewed is not None:
        flash("You have already reviewed this product.")
        return redirect(url_for("product", product_id=product_id))
    body = request.form.get("body", "").strip()
    try:
        rating = int(request.form.get("rating", ""))
    except ValueError:
        rating = 0
    if rating < 1 or rating > 5 or len(body) < 1 or len(body) > 1000:
        flash("Give a rating from 1 to 5 and a review of up to 1000 characters.")
        return redirect(url_for("product", product_id=product_id))
    change("INSERT INTO reviews (user_id, product_id, rating, body, created_at) VALUES (?,?,?,?,?)",
           (g.user["id"], product_id, rating, body, now()))
    log_activity("review", "product " + str(product_id))
    flash("Thank you for your review.")
    return redirect(url_for("product", product_id=product_id))


# accounts
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if re.fullmatch(r"[A-Za-z0-9_]{3,30}", username) is None:
            flash("Username: 3 to 30 letters, numbers or underscores.")
        elif len(password) < 8 or len(password) > 128 or not re.search("[A-Za-z]", password) or not re.search("[0-9]", password):
            flash("Password: 8 to 128 characters with at least one letter and one number.")
        elif query_one("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)) is not None:
            flash("That username is taken.")
        else:
            change("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                   (username, hash_password(password), "user", now()))
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = query_one("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,))
        if user is not None and user["active"] == 1:
            is_locked = user["locked_until"] is not None and user["locked_until"] > now()
            if not is_locked and check_password_hash(user["password_hash"], password):
                # Correct password. Reset the counter and start a new session
                # a new session stops "session fixation" attacks.
                change("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
                session.clear()
                session.permanent = True
                session["user_id"] = user["id"]
                g.user = user
                log_activity("login")
                flash("Welcome, " + user["username"] + ".")
                return redirect(url_for("index"))
            if not is_locked:
                # Wrong password: count it, and lock the account after too many.
                failures = user["failed_logins"] + 1
                locked_until = None
                if failures >= MAX_WRONG_PASSWORDS:
                    locked_until = (datetime.now() + timedelta(minutes=LOCK_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                    failures = 0
                change("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                       (failures, locked_until, user["id"]))
        flash("Invalid username or password (or the account is temporarily locked).")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("index"))


@app.route("/become-seller", methods=["POST"])
def become_seller():
    denied = check_access("user")
    if denied:
        return denied
    change("UPDATE users SET role = 'seller' WHERE id = ?", (g.user["id"],))
    flash("Your account is now a seller account.")
    return redirect(url_for("seller_dashboard"))


# sellers and the admins manage products
@app.route("/seller")
def seller_dashboard():
    denied = check_access("seller")
    if denied:
        return denied
    products = query("SELECT * FROM products WHERE seller_id = ? ORDER BY id DESC", (g.user["id"],))
    # Only sales of THIS seller's own products are shown.
    sales = query("SELECT o.*, p.name, u.username AS buyer FROM orders o "
                  "JOIN products p ON p.id = o.product_id JOIN users u ON u.id = o.user_id "
                  "WHERE p.seller_id = ? ORDER BY o.id DESC", (g.user["id"],))
    return render_template("seller.html", products=products, sales=sales)


def back_to_product_list():
    """After saving, sellers go to their dashboard and admins to the admin product list."""
    if g.user["role"] == "seller":
        return redirect(url_for("seller_dashboard"))
    return redirect(url_for("admin_products"))


def get_product_for_editing(product_id):
    """Ownership check: a seller may only change their OWN products. The admin may change any."""
    item = query_one("SELECT * FROM products WHERE id = ?", (product_id,))
    if item is None:
        abort(404)
    if g.user["role"] != "admin" and item["seller_id"] != g.user["id"]:
        abort(403)
    return item


@app.route("/products/new", methods=["GET", "POST"])
def product_new():
    denied = check_access("seller", "admin")
    if denied:
        return denied
    if request.method == "POST":
        name, description, price, error = read_product_form()
        image = None
        if error is None:
            try:
                image = save_image(request.files.get("image"))
            except ValueError as problem:
                error = str(problem)
        if error is not None:
            flash(error)
        else:
            new_id = change("INSERT INTO products (seller_id, name, description, price_pence, image, created_at) "
                            "VALUES (?,?,?,?,?,?)", (g.user["id"], name, description, price, image, now()))
            if g.user["role"] == "admin":
                write_audit("create_product", "product " + str(new_id))
            flash("Product listed.")
            return back_to_product_list()
    return render_template("product_form.html", p=None)


@app.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
def product_edit(product_id):
    denied = check_access("seller", "admin")
    if denied:
        return denied
    item = get_product_for_editing(product_id)
    if request.method == "POST":
        name, description, price, error = read_product_form()
        image = item["image"]
        if error is None:
            try:
                new_image = save_image(request.files.get("image"))
                if new_image is not None:
                    delete_image(item["image"])        # remove the old picture file
                    image = new_image
            except ValueError as problem:
                error = str(problem)
        if error is not None:
            flash(error)
        else:
            change("UPDATE products SET name = ?, description = ?, price_pence = ?, image = ? WHERE id = ?",
                   (name, description, price, image, product_id))
            if g.user["role"] == "admin":
                write_audit("edit_product", "product " + str(product_id))
            flash("Product updated.")
            return back_to_product_list()
    return render_template("product_form.html", p=item)


@app.route("/products/<int:product_id>/toggle", methods=["POST"])
def product_toggle(product_id):
    denied = check_access("seller", "admin")
    if denied:
        return denied
    item = get_product_for_editing(product_id)
    new_state = 0 if item["active"] == 1 else 1
    change("UPDATE products SET active = ? WHERE id = ?", (new_state, product_id))
    if g.user["role"] == "admin":
        write_audit("show_product" if new_state == 1 else "hide_product", "product " + str(product_id))
    flash("Product is now " + ("listed." if new_state == 1 else "hidden."))
    return back_to_product_list()


@app.route("/uploads/<file_name>")
def uploaded_file(file_name):
    # Only our own random file names are accepted  nothing like ../../secret.
    if not is_safe_image_name(file_name):
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, file_name)


# administrator
@app.route("/admin/users")
def admin_users():
    denied = check_access("admin")
    if denied:
        return denied
    users = query("SELECT id, username, role, active, created_at FROM users ORDER BY id")
    return render_template("admin_users.html", users=users)


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
def admin_set_role(user_id):
    denied = check_access("admin")
    if denied:
        return denied
    new_role = request.form.get("role", "")
    target = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if target is None:
        abort(404)
    if new_role not in ("user", "seller", "admin"):
        abort(400)
    if target["id"] == g.user["id"]:
        flash("You cannot change your own role.")
    else:
        change("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        write_audit("set_role", target["username"] + " -> " + new_role)
        flash("Role updated.")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/active", methods=["POST"])
def admin_set_active(user_id):
    denied = check_access("admin")
    if denied:
        return denied
    target = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if target is None:
        abort(404)
    if target["id"] == g.user["id"]:
        flash("You cannot disable your own account.")
    else:
        new_state = 0 if target["active"] == 1 else 1
        change("UPDATE users SET active = ? WHERE id = ?", (new_state, user_id))
        write_audit("enable_user" if new_state == 1 else "disable_user", target["username"])
        flash("Account " + ("enabled." if new_state == 1 else "disabled."))
    return redirect(url_for("admin_users"))


@app.route("/admin/products")
def admin_products():
    denied = check_access("admin")
    if denied:
        return denied
    products = query("SELECT p.*, u.username AS seller FROM products p "
                     "JOIN users u ON u.id = p.seller_id ORDER BY p.id DESC")
    return render_template("admin_products.html", products=products)


@app.route("/admin/audit")
def admin_audit():
    denied = check_access("admin")
    if denied:
        return denied
    rows = query("SELECT a.*, u.username FROM audit_log a JOIN users u ON u.id = a.admin_id "
                 "ORDER BY a.id DESC LIMIT 200")
    return render_template("admin_audit.html", rows=rows)


@app.route("/admin/activity")
def admin_activity():
    denied = check_access("admin")
    if denied:
        return denied
    delete_old_activity()
    rows = query("SELECT a.*, u.username FROM activity_log a JOIN users u ON u.id = a.user_id "
                 "ORDER BY a.id DESC LIMIT 200")
    summary = query("SELECT action, COUNT(*) AS total FROM activity_log GROUP BY action ORDER BY total DESC")
    return render_template("admin_activity.html", rows=rows, summary=summary, days=KEEP_ACTIVITY_DAYS)


# 6. START-UP
if __name__ == "__main__":
    with app.app_context():
        setup_database()
    port = int(os.environ.get("PORT", "8000"))  
    print()
    print("  Amazing Bargain Central is starting.")
    print("  Open this address in your browser:  http://127.0.0.1:%d" % port)
    print("  Test logins:  admin / Admin#2026pass   seller / Seller#2026pass   customer / Customer#2026pass")
    print("  Press CTRL+C to stop.")
    print()
    # debug=False because debug mode would let an attacker run code on your computer.
    app.run(host="127.0.0.1", port=port, debug=False)
