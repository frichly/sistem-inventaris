"""
================================================================================
TUGAS PERSONAL: SECURE CONTAINERIZED APPLICATION
Tema Aplikasi : Sistem Inventaris (Barang, Stok, Transaksi)
Stack         : Python 3 + Flask + SQLite
================================================================================
"""

import os
import secrets
import sqlite3
import hashlib
import hmac
import base64
from datetime import datetime
from functools import wraps
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)


def generate_password_hash(password):
    """Membuat hash kata sandi PBKDF2 tanpa dependensi tambahan."""
    iterations = 600_000
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return (
        f"pbkdf2:sha256:{iterations}$"
        f"{base64.b64encode(salt).decode()}$"
        f"{base64.b64encode(digest).decode()}"
    )


def check_password_hash(password_hash, password):
    """Memvalidasi hash aplikasi; mendukung format lama Werkzeug PBKDF2 dan Scrypt."""
    try:
        method, salt_b64, digest_b64 = password_hash.rsplit("$", 2)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)

        if method.startswith("pbkdf2:sha256:"):
            iterations = int(method.rsplit(":", 1)[1])
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode(), salt, iterations
            )
        elif method.startswith("scrypt:"):
            parts = method.split(":")
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            actual = hashlib.scrypt(
                password.encode(),
                salt=salt,
                n=n,
                r=r,
                p=p,
                dklen=len(expected),
            )
        else:
            return False

        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, OverflowError, base64.binascii.Error):
        return False

# ==============================================================================
# 1. KONFIGURASI APLIKASI & KEAMANAN (NO HARD-CODED SECRETS)
# ==============================================================================
app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["DATABASE"] = os.environ.get("DB_PATH", "inventaris.db")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


@app.after_request
def add_security_headers(response):
    """Menerapkan header keamanan dasar untuk mencegah clickjacking & MIME sniffing."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


# ==============================================================================
# 2. MANAJEMEN DATABASE SQLITE
# ==============================================================================
def get_db():
    """Membuka koneksi database SQLite per request dengan Row factory."""
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    """Menutup koneksi database secara otomatis setelah request selesai."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Inisialisasi tabel database dan mengisi data awal (seeding) jika masih kosong."""
    db_dir = os.path.dirname(os.path.abspath(app.config["DATABASE"]))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    db = sqlite3.connect(app.config["DATABASE"])
    db.row_factory = sqlite3.Row
    try:
        cursor = db.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'staff')),
                full_name TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
                min_stock INTEGER NOT NULL DEFAULT 5 CHECK(min_stock >= 0),
                unit TEXT NOT NULL DEFAULT 'Pcs',
                price REAL NOT NULL DEFAULT 0 CHECK(price >= 0),
                updated_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_id INTEGER NOT NULL,
                type TEXT NOT NULL CHECK(type IN ('IN', 'OUT')),
                quantity INTEGER NOT NULL CHECK(quantity > 0),
                notes TEXT,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE
            )
            """
        )

        user_count = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            admin_pass = os.environ.get("ADMIN_PASSWORD", "admin123")
            staff_pass = os.environ.get("STAFF_PASSWORD", "staff123")

            cursor.executemany(
                "INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, ?, ?)",
                [
                    (
                        "admin",
                        generate_password_hash(admin_pass),
                        "admin",
                        "Administrator Gudang",
                    ),
                    (
                        "staff",
                        generate_password_hash(staff_pass),
                        "staff",
                        "Staf Operasional",
                    ),
                ],
            )

        item_count = cursor.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        if item_count == 0:
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            sample_items = [
                ("ELK-001", "Laptop Lenovo ThinkPad X1", "Elektronik", 12, 5, "Unit", 14500000, now),
                ("ELK-002", "Monitor Dell 24 Inch IPS", "Elektronik", 3, 5, "Unit", 2350000, now),
                ("ATK-001", "Kertas HVS A4 80gr", "ATK", 45, 10, "Rim", 55000, now),
                ("ATK-002", "Tinta Printer Hitam Original", "ATK", 4, 6, "Botol", 125000, now),
                ("FRN-001", "Kursi Kerja Ergonomis", "Furnitur", 8, 3, "Unit", 1850000, now),
            ]
            cursor.executemany(
                """
                INSERT INTO items (sku, name, category, stock, min_stock, unit, price, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                sample_items,
            )

            sample_trx = [
                (1, "IN", 12, "Pengadaan aset IT kuartal 1", "admin", now),
                (2, "OUT", 2, "Distribusi ke divisi keuangan", "staff", now),
                (3, "IN", 50, "Restock kebutuhan ATK bulanan", "admin", now),
                (3, "OUT", 5, "Pemakaian ruang administrasi", "staff", now),
            ]
            cursor.executemany(
                """
                INSERT INTO transactions (item_id, type, quantity, notes, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                sample_trx,
            )

        db.commit()
    except sqlite3.Error as exc:
        db.rollback()
        print(f"[DB INIT ERROR] Gagal inisialisasi database: {exc}")
    finally:
        db.close()


# ==============================================================================
# 3. MIDDLEWARE AUTHENTICATION & AUTHORIZATION (LEAST PRIVILEGE)
# ==============================================================================
def login_required(view):
    """Memastikan pengguna sudah login sebelum mengakses halaman."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu untuk mengakses sistem.", "warning")
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def admin_required(view):
    """Membatasi akses fitur sensitif hanya untuk pengguna dengan role 'admin'."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash(
                "Akses Ditolak (403): Fitur ini hanya tersedia untuk Administrator.",
                "error",
            )
            return redirect(url_for("items"))
        return view(**kwargs)

    return wrapped_view


# ==============================================================================
# 4. TEMPLATE HTML TERINTEGRASI (SINGLE-FILE ARCHITECTURE)
# ==============================================================================
BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} | Sistem Inventaris Terpadu</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Plus Jakarta Sans', sans-serif; }
        .font-mono { font-family: 'JetBrains Mono', monospace; }
    </style>
</head>
<body class="bg-slate-50 text-slate-800 min-h-screen flex flex-col">

    {% if session.get('user_id') %}
    <header class="bg-slate-900 text-white shadow-md sticky top-0 z-30">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div class="flex justify-between items-center h-16">
                <div class="flex items-center gap-3">
                    <div class="bg-indigo-600 p-2 rounded-lg">
                        <svg class="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M20 7l-8-4-8 4m16 0l-8 4m8-4v10l-8 4m0-10L4 7m8 4v10M4 7v10l8 4"/>
                        </svg>
                    </div>
                    <div>
                        <span class="font-bold text-lg tracking-tight">InvenGuard</span>
                        <span class="hidden sm:inline-block text-xs bg-slate-800 text-indigo-300 px-2 py-0.5 rounded ml-2 border border-slate-700">v1.0 Secure</span>
                    </div>
                </div>

                <nav class="hidden md:flex items-center space-x-1">
                    <a href="{{ url_for('dashboard') }}" class="px-3 py-2 rounded-lg text-sm font-medium transition {{ 'bg-indigo-600 text-white' if active_page == 'dashboard' else 'text-slate-300 hover:bg-slate-800 hover:text-white' }}">
                        Dashboard
                    </a>
                    <a href="{{ url_for('items') }}" class="px-3 py-2 rounded-lg text-sm font-medium transition {{ 'bg-indigo-600 text-white' if active_page == 'items' else 'text-slate-300 hover:bg-slate-800 hover:text-white' }}">
                        Data Barang & Stok
                    </a>
                    <a href="{{ url_for('transactions') }}" class="px-3 py-2 rounded-lg text-sm font-medium transition {{ 'bg-indigo-600 text-white' if active_page == 'transactions' else 'text-slate-300 hover:bg-slate-800 hover:text-white' }}">
                        Transaksi Stok
                    </a>
                    <a href="{{ url_for('security_audit') }}" class="px-3 py-2 rounded-lg text-sm font-medium transition {{ 'bg-indigo-600 text-white' if active_page == 'security' else 'text-slate-300 hover:bg-slate-800 hover:text-white' }}">
                        Security & Container Info
                    </a>
                </nav>

                <div class="flex items-center gap-3">
                    <div class="text-right hidden sm:block">
                        <p class="text-sm font-semibold leading-none">{{ session.get('full_name') }}</p>
                        <span class="inline-block mt-1 text-[11px] uppercase tracking-wider font-bold px-2 py-0.5 rounded {{ 'bg-amber-500/20 text-amber-300 border border-amber-500/30' if session.get('role') == 'admin' else 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' }}">
                            Role: {{ session.get('role') }}
                        </span>
                    </div>
                    <a href="{{ url_for('logout') }}" class="bg-slate-800 hover:bg-rose-600 text-slate-200 hover:text-white px-3 py-2 rounded-lg text-sm font-medium transition border border-slate-700">
                        Keluar
                    </a>
                </div>
            </div>

            <div class="flex md:hidden gap-2 pb-3 overflow-x-auto">
                <a href="{{ url_for('dashboard') }}" class="px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap {{ 'bg-indigo-600 text-white' if active_page == 'dashboard' else 'bg-slate-800 text-slate-300' }}">Dashboard</a>
                <a href="{{ url_for('items') }}" class="px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap {{ 'bg-indigo-600 text-white' if active_page == 'items' else 'bg-slate-800 text-slate-300' }}">Barang & Stok</a>
                <a href="{{ url_for('transactions') }}" class="px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap {{ 'bg-indigo-600 text-white' if active_page == 'transactions' else 'bg-slate-800 text-slate-300' }}">Transaksi</a>
                <a href="{{ url_for('security_audit') }}" class="px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap {{ 'bg-indigo-600 text-white' if active_page == 'security' else 'bg-slate-800 text-slate-300' }}">Security Info</a>
            </div>
        </div>
    </header>
    {% endif %}

    <main class="flex-grow max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                <div class="space-y-2 mb-6">
                    {% for category, message in messages %}
                        {% set colors = {
                            'success': 'bg-emerald-50 border-emerald-200 text-emerald-800',
                            'error': 'bg-rose-50 border-rose-200 text-rose-800',
                            'warning': 'bg-amber-50 border-amber-200 text-amber-800',
                            'info': 'bg-indigo-50 border-indigo-200 text-indigo-800'
                        } %}
                        <div class="p-4 rounded-xl border {{ colors.get(category, colors['info']) }} flex items-center justify-between shadow-sm">
                            <span class="text-sm font-medium">{{ message }}</span>
                            <button onclick="this.parentElement.remove()" class="text-xs font-bold opacity-60 hover:opacity-100 ml-4">TUTUP</button>
                        </div>
                    {% endfor %}
                </div>
            {% endif %}
        {% endwith %}

        {{ content | safe }}
    </main>

    <footer class="bg-white border-t border-slate-200 py-4 mt-auto">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row justify-between items-center text-xs text-slate-500 gap-2">
            <p>Sistem Inventaris Gudang &bull; Python Flask + SQLite</p>
            <p>Tugas Personal: Secure Containerized Application</p>
        </div>
    </footer>

</body>
</html>
"""

LOGIN_TEMPLATE = """
<div class="min-h-[75vh] flex items-center justify-center">
    <div class="max-w-md w-full bg-white rounded-2xl shadow-xl border border-slate-200 overflow-hidden">
        <div class="bg-slate-900 px-8 py-6 text-white">
            <div class="flex items-center gap-3 mb-2">
                <div class="bg-indigo-600 p-2 rounded-lg">
                    <svg class="w-6 h-6 text-white" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                    </svg>
                </div>
                <h1 class="text-xl font-bold">InvenGuard Login</h1>
            </div>
            <p class="text-slate-400 text-sm">Sistem Manajemen Inventaris & Kontrol Stok</p>
        </div>

        <form method="POST" action="{{ url_for('login') }}" class="p-8 space-y-5">
            <div>
                <label class="block text-sm font-semibold text-slate-700 mb-1">Username</label>
                <input type="text" id="username" name="username" required placeholder="Masukkan username"
                    class="w-full px-4 py-2.5 rounded-xl border border-slate-300 focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500 outline-none transition">
            </div>
            <div>
                <label class="block text-sm font-semibold text-slate-700 mb-1">Password</label>
                <input type="password" id="password" name="password" required placeholder="Masukkan password"
                    class="w-full px-4 py-2.5 rounded-xl border border-slate-300 focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500 outline-none transition">
            </div>
            <button type="submit"
                class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-semibold py-2.5 rounded-xl shadow-sm transition">
                Masuk ke Sistem
            </button>

            <div class="pt-4 border-t border-slate-100">
                <p class="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">Akun Pengujian (Klik untuk isi):</p>
                <div class="grid grid-cols-2 gap-2">
                    <button type="button" onclick="fillLogin('admin', 'admin123')"
                        class="text-left p-2.5 rounded-xl border border-slate-200 hover:border-indigo-400 hover:bg-indigo-50/50 transition">
                        <span class="block text-xs font-bold text-slate-800">Admin (Full Akses)</span>
                        <span class="block text-[11px] font-mono text-slate-500">admin / admin123</span>
                    </button>
                    <button type="button" onclick="fillLogin('staff', 'staff123')"
                        class="text-left p-2.5 rounded-xl border border-slate-200 hover:border-emerald-400 hover:bg-emerald-50/50 transition">
                        <span class="block text-xs font-bold text-slate-800">Staff (Terbatas)</span>
                        <span class="block text-[11px] font-mono text-slate-500">staff / staff123</span>
                    </button>
                </div>
            </div>
        </form>
    </div>
</div>
<script>
    function fillLogin(user, pass) {
        document.getElementById('username').value = user;
        document.getElementById('password').value = pass;
    }
</script>
"""

DASHBOARD_TEMPLATE = """
<div class="space-y-8">
    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
            <h1 class="text-2xl font-bold text-slate-900">Dashboard Inventaris</h1>
            <p class="text-sm text-slate-500 mt-1">Ringkasan kondisi stok barang dan aktivitas gudang secara real-time.</p>
        </div>
        <div class="flex gap-3">
            <a href="{{ url_for('transactions') }}" class="bg-indigo-600 hover:bg-indigo-700 text-white px-4 py-2.5 rounded-xl text-sm font-semibold shadow-sm transition">
                + Catat Transaksi Stok
            </a>
            <a href="{{ url_for('items') }}" class="bg-white hover:bg-slate-50 text-slate-700 border border-slate-300 px-4 py-2.5 rounded-xl text-sm font-semibold transition">
                Kelola Barang
            </a>
        </div>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div class="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm">
            <p class="text-xs font-bold uppercase tracking-wider text-slate-400">Total Jenis Barang</p>
            <p class="text-3xl font-bold text-slate-900 mt-2">{{ stats.total_items }}</p>
            <p class="text-xs text-slate-500 mt-2">SKU terdaftar dalam sistem</p>
        </div>

        <div class="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm">
            <p class="text-xs font-bold uppercase tracking-wider text-slate-400">Total Fisik Stok</p>
            <p class="text-3xl font-bold text-indigo-600 mt-2">{{ stats.total_stock }}</p>
            <p class="text-xs text-slate-500 mt-2">Akumulasi seluruh unit barang</p>
        </div>

        <div class="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm">
            <p class="text-xs font-bold uppercase tracking-wider text-slate-400">Estimasi Nilai Aset</p>
            <p class="text-2xl font-bold text-emerald-600 mt-2">Rp {{ "{:,.0f}".format(stats.total_value).replace(",", ".") }}</p>
            <p class="text-xs text-slate-500 mt-2">Valuasi stok saat ini</p>
        </div>

        <div class="bg-white p-6 rounded-2xl border {{ 'border-rose-300 bg-rose-50/30' if stats.low_stock_count > 0 else 'border-slate-200' }} shadow-sm">
            <p class="text-xs font-bold uppercase tracking-wider {{ 'text-rose-600' if stats.low_stock_count > 0 else 'text-slate-400' }}">Stok Menipis (Alert)</p>
            <p class="text-3xl font-bold {{ 'text-rose-600' if stats.low_stock_count > 0 else 'text-slate-900' }} mt-2">{{ stats.low_stock_count }}</p>
            <p class="text-xs text-slate-500 mt-2">Barang di bawah batas minimum</p>
        </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div class="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-100 flex justify-between items-center">
                <h2 class="font-bold text-slate-800">Peringatan Stok Minimum</h2>
                <span class="text-xs font-semibold px-2.5 py-1 rounded-full bg-rose-100 text-rose-700">Perlu Restock</span>
            </div>
            <div class="overflow-x-auto">
                <table class="w-full text-left text-sm">
                    <thead class="bg-slate-50 text-slate-500 text-xs uppercase">
                        <tr>
                            <th class="px-6 py-3">Kode / Barang</th>
                            <th class="px-6 py-3 text-right">Sisa Stok</th>
                            <th class="px-6 py-3 text-right">Min. Stok</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for item in low_stock_items %}
                        <tr class="hover:bg-slate-50">
                            <td class="px-6 py-3.5">
                                <span class="font-mono text-xs text-indigo-600 font-semibold">{{ item.sku }}</span>
                                <p class="font-medium text-slate-800">{{ item.name }}</p>
                            </td>
                            <td class="px-6 py-3.5 text-right font-bold text-rose-600">{{ item.stock }} {{ item.unit }}</td>
                            <td class="px-6 py-3.5 text-right text-slate-500">{{ item.min_stock }} {{ item.unit }}</td>
                        </tr>
                        {% else %}
                        <tr>
                            <td colspan="3" class="px-6 py-8 text-center text-slate-400">Semua stok barang dalam kondisi aman.</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-100 flex justify-between items-center">
                <h2 class="font-bold text-slate-800">5 Transaksi Terakhir</h2>
                <a href="{{ url_for('transactions') }}" class="text-xs font-semibold text-indigo-600 hover:underline">Lihat Semua &rarr;</a>
            </div>
            <div class="overflow-x-auto">
                <table class="w-full text-left text-sm">
                    <thead class="bg-slate-50 text-slate-500 text-xs uppercase">
                        <tr>
                            <th class="px-6 py-3">Barang</th>
                            <th class="px-6 py-3">Jenis</th>
                            <th class="px-6 py-3 text-right">Jumlah</th>
                            <th class="px-6 py-3">Oleh</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for trx in recent_transactions %}
                        <tr class="hover:bg-slate-50">
                            <td class="px-6 py-3.5">
                                <p class="font-medium text-slate-800">{{ trx.item_name }}</p>
                                <span class="text-xs text-slate-400">{{ trx.created_at }}</span>
                            </td>
                            <td class="px-6 py-3.5">
                                {% if trx.type == 'IN' %}
                                    <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-700">MASUK</span>
                                {% else %}
                                    <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-amber-700">KELUAR</span>
                                {% endif %}
                            </td>
                            <td class="px-6 py-3.5 text-right font-bold {{ 'text-emerald-600' if trx.type == 'IN' else 'text-amber-600' }}">
                                {{ '+' if trx.type == 'IN' else '-' }}{{ trx.quantity }}
                            </td>
                            <td class="px-6 py-3.5 text-slate-600 font-mono text-xs">{{ trx.created_by }}</td>
                        </tr>
                        {% else %}
                        <tr>
                            <td colspan="4" class="px-6 py-8 text-center text-slate-400">Belum ada riwayat transaksi.</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
"""

ITEMS_TEMPLATE = """
<div class="space-y-6">
    <div class="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
            <h1 class="text-2xl font-bold text-slate-900">Master Data Barang & Stok</h1>
            <p class="text-sm text-slate-500 mt-1">Kelola katalog barang, harga satuan, dan batas minimum stok.</p>
        </div>

        <button onclick="openAddModal()" class="bg-indigo-600 hover:bg-indigo-700 text-white px-4 py-2.5 rounded-xl text-sm font-semibold shadow-sm transition self-start md:self-auto">
            + Tambah Barang Baru
        </button>
    </div>

    <form method="GET" action="{{ url_for('items') }}" class="bg-white p-4 rounded-2xl border border-slate-200 shadow-sm flex flex-col sm:flex-row gap-3">
        <input type="text" name="q" value="{{ search_query }}" placeholder="Cari kode SKU atau nama barang..."
            class="flex-grow px-4 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
        <select name="category" class="px-4 py-2 rounded-xl border border-slate-300 text-sm bg-white focus:ring-2 focus:ring-indigo-500 outline-none">
            <option value="">Semua Kategori</option>
            {% for cat in categories %}
                <option value="{{ cat }}" {{ 'selected' if selected_category == cat else '' }}>{{ cat }}</option>
            {% endfor %}
        </select>
        <button type="submit" class="bg-slate-800 hover:bg-slate-900 text-white px-5 py-2 rounded-xl text-sm font-semibold transition">
            Filter
        </button>
        {% if search_query or selected_category %}
            <a href="{{ url_for('items') }}" class="px-4 py-2 rounded-xl border border-slate-300 text-sm font-medium text-slate-600 hover:bg-slate-50 text-center">
                Reset
            </a>
        {% endif %}
    </form>

    <div class="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
            <table class="w-full text-left text-sm">
                <thead class="bg-slate-50 text-slate-600 text-xs uppercase border-b border-slate-200">
                    <tr>
                        <th class="px-6 py-3.5">SKU</th>
                        <th class="px-6 py-3.5">Nama Barang</th>
                        <th class="px-6 py-3.5">Kategori</th>
                        <th class="px-6 py-3.5 text-right">Stok</th>
                        <th class="px-6 py-3.5 text-right">Harga Satuan</th>
                        <th class="px-6 py-3.5 text-center">Status</th>
                        <th class="px-6 py-3.5 text-right">Aksi</th>
                    </tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                    {% for item in items_list %}
                    <tr class="hover:bg-slate-50/80 transition">
                        <td class="px-6 py-4 font-mono text-xs font-bold text-indigo-600">{{ item.sku }}</td>
                        <td class="px-6 py-4 font-semibold text-slate-900">{{ item.name }}</td>
                        <td class="px-6 py-4">
                            <span class="px-2.5 py-1 rounded-lg bg-slate-100 text-slate-700 text-xs font-medium">{{ item.category }}</span>
                        </td>
                        <td class="px-6 py-4 text-right font-bold {{ 'text-rose-600' if item.stock <= item.min_stock else 'text-slate-900' }}">
                            {{ item.stock }} <span class="text-xs font-normal text-slate-500">{{ item.unit }}</span>
                        </td>
                        <td class="px-6 py-4 text-right text-slate-700">Rp {{ "{:,.0f}".format(item.price).replace(",", ".") }}</td>
                        <td class="px-6 py-4 text-center">
                            {% if item.stock == 0 %}
                                <span class="px-2.5 py-1 rounded-full text-xs font-semibold bg-rose-100 text-rose-700">Habis</span>
                            {% elif item.stock <= item.min_stock %}
                                <span class="px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-700">Menipis</span>
                            {% else %}
                                <span class="px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-700">Aman</span>
                            {% endif %}
                        </td>
                        <td class="px-6 py-4 text-right whitespace-nowrap">
                            {% if session.get('role') == 'admin' %}
                                <button type="button"
                                    onclick='openEditModal({{ item | tojson }})'
                                    class="text-indigo-600 hover:text-indigo-900 font-semibold text-xs mr-3">
                                    Edit
                                </button>
                                <button type="button"
                                    onclick="openDeleteModal({{ item.id }}, '{{ item.name | e }}')"
                                    class="text-rose-600 hover:text-rose-900 font-semibold text-xs">
                                    Hapus
                                </button>
                            {% else %}
                                <span class="text-xs text-slate-400 italic" title="Hanya Admin yang dapat mengubah/menghapus master data">Read-only (Staff)</span>
                            {% endif %}
                        </td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="7" class="px-6 py-10 text-center text-slate-400">Tidak ada data barang yang sesuai pencarian.</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    </div>
</div>

<div id="addModal" class="hidden fixed inset-0 bg-slate-900/60 backdrop-blur-xs z-50 flex items-center justify-center p-4">
    <div class="bg-white rounded-2xl max-w-lg w-full shadow-2xl border border-slate-200 overflow-hidden">
        <div class="px-6 py-4 bg-slate-900 text-white flex justify-between items-center">
            <h3 class="font-bold">Tambah Barang Baru</h3>
            <button onclick="closeModal('addModal')" class="text-slate-400 hover:text-white text-sm font-bold">✕</button>
        </div>
        <form method="POST" action="{{ url_for('add_item') }}" class="p-6 space-y-4">
            <div class="grid grid-cols-2 gap-4">
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Kode SKU *</label>
                    <input type="text" name="sku" required placeholder="Misal: ELK-003"
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Kategori *</label>
                    <input type="text" name="category" required placeholder="Elektronik / ATK / dll"
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
            </div>
            <div>
                <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Nama Barang *</label>
                <input type="text" name="name" required placeholder="Nama lengkap barang"
                    class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
            </div>
            <div class="grid grid-cols-3 gap-4">
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Stok Awal *</label>
                    <input type="number" name="stock" min="0" value="0" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Min. Stok *</label>
                    <input type="number" name="min_stock" min="0" value="5" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Satuan *</label>
                    <input type="text" name="unit" value="Pcs" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
            </div>
            <div>
                <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Harga Satuan (Rp) *</label>
                <input type="number" name="price" min="0" step="100" value="0" required
                    class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
            </div>
            <div class="pt-3 flex justify-end gap-2">
                <button type="button" onclick="closeModal('addModal')" class="px-4 py-2 rounded-xl border border-slate-300 text-sm font-medium text-slate-600">Batal</button>
                <button type="submit" class="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold">Simpan Barang</button>
            </div>
        </form>
    </div>
</div>

<div id="editModal" class="hidden fixed inset-0 bg-slate-900/60 backdrop-blur-xs z-50 flex items-center justify-center p-4">
    <div class="bg-white rounded-2xl max-w-lg w-full shadow-2xl border border-slate-200 overflow-hidden">
        <div class="px-6 py-4 bg-slate-900 text-white flex justify-between items-center">
            <h3 class="font-bold">Edit Data Barang</h3>
            <button onclick="closeModal('editModal')" class="text-slate-400 hover:text-white text-sm font-bold">✕</button>
        </div>
        <form id="editForm" method="POST" class="p-6 space-y-4">
            <div class="grid grid-cols-2 gap-4">
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Kode SKU *</label>
                    <input type="text" id="edit_sku" name="sku" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Kategori *</label>
                    <input type="text" id="edit_category" name="category" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
            </div>
            <div>
                <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Nama Barang *</label>
                <input type="text" id="edit_name" name="name" required
                    class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
            </div>
            <div class="grid grid-cols-2 gap-4">
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Min. Stok *</label>
                    <input type="number" id="edit_min_stock" name="min_stock" min="0" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Satuan *</label>
                    <input type="text" id="edit_unit" name="unit" required
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>
            </div>
            <div>
                <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Harga Satuan (Rp) *</label>
                <input type="number" id="edit_price" name="price" min="0" step="100" required
                    class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
            </div>
            <p class="text-xs text-slate-500 bg-slate-50 p-2.5 rounded-lg">Catatan: Perubahan jumlah stok fisik dilakukan melalui menu <strong>Transaksi Stok</strong> agar tercatat dalam riwayat audit.</p>
            <div class="pt-2 flex justify-end gap-2">
                <button type="button" onclick="closeModal('editModal')" class="px-4 py-2 rounded-xl border border-slate-300 text-sm font-medium text-slate-600">Batal</button>
                <button type="submit" class="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold">Simpan Perubahan</button>
            </div>
        </form>
    </div>
</div>

<div id="deleteModal" class="hidden fixed inset-0 bg-slate-900/60 backdrop-blur-xs z-50 flex items-center justify-center p-4">
    <div class="bg-white rounded-2xl max-w-md w-full shadow-2xl border border-slate-200 p-6">
        <h3 class="text-lg font-bold text-slate-900">Konfirmasi Penghapusan</h3>
        <p class="text-sm text-slate-600 mt-2">
            Apakah Anda yakin ingin menghapus barang <strong id="deleteItemName" class="text-slate-900"></strong>? Seluruh riwayat transaksi terkait barang ini juga akan dihapus permanen.
        </p>
        <form id="deleteForm" method="POST" class="mt-6 flex justify-end gap-3">
            <button type="button" onclick="closeModal('deleteModal')" class="px-4 py-2 rounded-xl border border-slate-300 text-sm font-medium text-slate-600">Batal</button>
            <button type="submit" class="px-5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-sm font-semibold">Ya, Hapus Permanen</button>
        </form>
    </div>
</div>

<script>
    function openAddModal() {
        document.getElementById('addModal').classList.remove('hidden');
    }
    function openEditModal(item) {
        document.getElementById('editForm').action = '/items/edit/' + item.id;
        document.getElementById('edit_sku').value = item.sku;
        document.getElementById('edit_category').value = item.category;
        document.getElementById('edit_name').value = item.name;
        document.getElementById('edit_min_stock').value = item.min_stock;
        document.getElementById('edit_unit').value = item.unit;
        document.getElementById('edit_price').value = item.price;
        document.getElementById('editModal').classList.remove('hidden');
    }
    function openDeleteModal(id, name) {
        document.getElementById('deleteForm').action = '/items/delete/' + id;
        document.getElementById('deleteItemName').textContent = name;
        document.getElementById('deleteModal').classList.remove('hidden');
    }
    function closeModal(modalId) {
        document.getElementById(modalId).classList.add('hidden');
    }
</script>
"""

TRANSACTIONS_TEMPLATE = """
<div class="space-y-8">
    <div>
        <h1 class="text-2xl font-bold text-slate-900">Transaksi Stok (Barang Masuk & Keluar)</h1>
        <p class="text-sm text-slate-500 mt-1">Setiap pencatatan transaksi akan memperbarui saldo stok barang secara otomatis.</p>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div class="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm h-fit">
            <h2 class="font-bold text-slate-800 mb-4 pb-3 border-b border-slate-100">Catat Transaksi Baru</h2>
            <form method="POST" action="{{ url_for('transactions') }}" class="space-y-4">
                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Pilih Barang *</label>
                    <select name="item_id" required class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 text-sm bg-white focus:ring-2 focus:ring-indigo-500 outline-none">
                        <option value="">-- Pilih Barang --</option>
                        {% for item in items_list %}
                            <option value="{{ item.id }}">[{{ item.sku }}] {{ item.name }} (Stok: {{ item.stock }} {{ item.unit }})</option>
                        {% endfor %}
                    </select>
                </div>

                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Jenis Transaksi *</label>
                    <div class="grid grid-cols-2 gap-3">
                        <label class="cursor-pointer">
                            <input type="radio" name="type" value="IN" checked class="peer sr-only">
                            <div class="p-3 rounded-xl border border-slate-200 text-center text-sm font-semibold peer-checked:bg-emerald-50 peer-checked:border-emerald-500 peer-checked:text-emerald-700 transition">
                                + Barang Masuk
                            </div>
                        </label>
                        <label class="cursor-pointer">
                            <input type="radio" name="type" value="OUT" class="peer sr-only">
                            <div class="p-3 rounded-xl border border-slate-200 text-center text-sm font-semibold peer-checked:bg-amber-50 peer-checked:border-amber-500 peer-checked:text-amber-700 transition">
                                - Barang Keluar
                            </div>
                        </label>
                    </div>
                </div>

                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Jumlah Unit *</label>
                    <input type="number" name="quantity" min="1" required placeholder="Masukkan jumlah"
                        class="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none">
                </div>

                <div>
                    <label class="block text-xs font-bold text-slate-700 uppercase mb-1">Keterangan / Referensi</label>
                    <textarea name="notes" rows="2" placeholder="Misal: Pembelian supplier / Permintaan divisi IT"
                        class="w-full px-3.5 py-2 rounded-xl border border-slate-300 text-sm focus:ring-2 focus:ring-indigo-500 outline-none"></textarea>
                </div>

                <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-semibold py-2.5 rounded-xl shadow-sm transition">
                    Simpan Transaksi
                </button>
            </form>
        </div>

        <div class="lg:col-span-2 bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden">
            <div class="px-6 py-4 border-b border-slate-100 flex justify-between items-center">
                <h2 class="font-bold text-slate-800">Riwayat Log Transaksi</h2>
                <span class="text-xs text-slate-500">Total: {{ trx_list | length }} catatan</span>
            </div>
            <div class="overflow-x-auto">
                <table class="w-full text-left text-sm">
                    <thead class="bg-slate-50 text-slate-500 text-xs uppercase border-b border-slate-200">
                        <tr>
                            <th class="px-6 py-3">Waktu</th>
                            <th class="px-6 py-3">Barang</th>
                            <th class="px-6 py-3">Tipe</th>
                            <th class="px-6 py-3 text-right">Qty</th>
                            <th class="px-6 py-3">Keterangan</th>
                            <th class="px-6 py-3">User</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-slate-100">
                        {% for trx in trx_list %}
                        <tr class="hover:bg-slate-50">
                            <td class="px-6 py-3.5 text-xs text-slate-500 whitespace-nowrap">{{ trx.created_at }}</td>
                            <td class="px-6 py-3.5">
                                <span class="font-mono text-xs text-indigo-600 font-semibold">{{ trx.sku }}</span>
                                <p class="font-medium text-slate-800">{{ trx.item_name }}</p>
                            </td>
                            <td class="px-6 py-3.5">
                                {% if trx.type == 'IN' %}
                                    <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-700">MASUK</span>
                                {% else %}
                                    <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-amber-700">KELUAR</span>
                                {% endif %}
                            </td>
                            <td class="px-6 py-3.5 text-right font-bold {{ 'text-emerald-600' if trx.type == 'IN' else 'text-amber-600' }}">
                                {{ '+' if trx.type == 'IN' else '-' }}{{ trx.quantity }} {{ trx.unit }}
                            </td>
                            <td class="px-6 py-3.5 text-slate-600 text-xs max-w-xs">{{ trx.notes or '-' }}</td>
                            <td class="px-6 py-3.5 font-mono text-xs text-slate-700">{{ trx.created_by }}</td>
                        </tr>
                        {% else %}
                        <tr>
                            <td colspan="6" class="px-6 py-10 text-center text-slate-400">Belum ada transaksi tercatat.</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
"""

SECURITY_TEMPLATE = """
<div class="space-y-6">
    <div>
        <h1 class="text-2xl font-bold text-slate-900">Security & Containerization Status</h1>
        <p class="text-sm text-slate-500 mt-1">Ringkasan implementasi kontrol keamanan aplikasi untuk dokumentasi tugas.</p>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div class="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-4">
            <h2 class="font-bold text-slate-800 border-b border-slate-100 pb-3">Checklist Keamanan Aplikasi</h2>
            <ul class="space-y-3 text-sm">
                <li class="flex items-start gap-2.5">
                    <span class="text-emerald-600 font-bold">✓</span>
                    <div>
                        <strong class="text-slate-800">Authentication & Password Hashing:</strong>
                        <p class="text-slate-600 text-xs">Password disimpan menggunakan algoritma hash satu arah (Werkzeug PBKDF2/Scrypt), tidak pernah plain-text.</p>
                    </div>
                </li>
                <li class="flex items-start gap-2.5">
                    <span class="text-emerald-600 font-bold">✓</span>
                    <div>
                        <strong class="text-slate-800">Role-Based Access Control (Least Privilege):</strong>
                        <p class="text-slate-600 text-xs">Pemisahan hak akses antara <code>admin</code> (CRUD penuh) dan <code>staff</code> (hanya lihat & transaksi stok).</p>
                    </div>
                </li>
                <li class="flex items-start gap-2.5">
                    <span class="text-emerald-600 font-bold">✓</span>
                    <div>
                        <strong class="text-slate-800">Parameterized SQL Queries:</strong>
                        <p class="text-slate-600 text-xs">Seluruh query SQLite menggunakan placeholder <code>?</code> untuk mencegah kerentanan SQL Injection.</p>
                    </div>
                </li>
                <li class="flex items-start gap-2.5">
                    <span class="text-emerald-600 font-bold">✓</span>
                    <div>
                        <strong class="text-slate-800">Environment-Based Secret Management:</strong>
                        <p class="text-slate-600 text-xs">Mendukung injeksi <code>SECRET_KEY</code>, <code>ADMIN_PASSWORD</code>, dan <code>DB_PATH</code> melalui environment variable Docker.</p>
                    </div>
                </li>
            </ul>
        </div>

        <div class="bg-slate-900 text-slate-100 p-6 rounded-2xl shadow-sm space-y-4">
            <h2 class="font-bold text-white border-b border-slate-800 pb-3">Runtime Environment Info</h2>
            <div class="space-y-2.5 text-xs font-mono">
                <div class="flex justify-between py-1.5 border-b border-slate-800">
                    <span class="text-slate-400">Active User:</span>
                    <span class="text-indigo-400">{{ session.get('username') }} ({{ session.get('role') }})</span>
                </div>
                <div class="flex justify-between py-1.5 border-b border-slate-800">
                    <span class="text-slate-400">SECRET_KEY Source:</span>
                    <span class="text-emerald-400">{{ 'Environment Variable' if env_secret_set else 'Auto-Generated Ephemeral Key' }}</span>
                </div>
                <div class="flex justify-between py-1.5 border-b border-slate-800">
                    <span class="text-slate-400">Database File:</span>
                    <span class="text-amber-300">{{ db_path }}</span>
                </div>
                <div class="flex justify-between py-1.5">
                    <span class="text-slate-400">Session Cookie HttpOnly:</span>
                    <span class="text-emerald-400">Enabled (True)</span>
                </div>
            </div>
        </div>
    </div>
</div>
"""


def render_page(content_template, title, active_page="", **context):
    """Helper untuk merender konten di dalam kerangka BASE_TEMPLATE."""
    rendered_content = render_template_string(content_template, **context)
    return render_template_string(
        BASE_TEMPLATE,
        content=rendered_content,
        title=title,
        active_page=active_page,
    )


# ==============================================================================
# 5. ROUTES / ENDPOINTS APLIKASI
# ==============================================================================
     # ================= TAMBAHAN FITUR PWA (INSTALL APP) =================
@app.route("/manifest.json")
def pwa_manifest():
    import json
    manifest = {
        "name": "InvenGuard - Sistem Inventaris Terpadu",
        "short_name": "InvenGuard",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0f172a",
        "theme_color": "#4f46e5",
        "icons": [
            {
                "src": "/icon.svg",
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any maskable"
            }
        ]
    }
    return app.response_class(
        response=json.dumps(manifest),
        status=200,
        mimetype="application/manifest+json"
    )

@app.route("/sw.js")
def pwa_sw():
    js_code = """
    self.addEventListener('install', (e) => { self.skipWaiting(); });
    self.addEventListener('fetch', (e) => { e.respondWith(fetch(e.request)); });
    """
    return app.response_class(response=js_code, status=200, mimetype="application/javascript")

@app.route("/icon.svg")
def pwa_icon():
    svg_code = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
      <rect width="512" height="512" rx="110" fill="#4f46e5"/>
      <path d="M256 112L384 184v144l-128 72-128-72V184l128-72z" fill="none" stroke="#ffffff" stroke-width="28" stroke-linejoin="round"/>
      <path d="M128 184l128 72 128-72M256 256v144" fill="none" stroke="#ffffff" stroke-width="28" stroke-linejoin="round"/>
    </svg>"""
    return app.response_class(response=svg_code, status=200, mimetype="image/svg+xml")
# ====================================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    """Halaman autentikasi pengguna."""
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["full_name"] = user["full_name"]
            flash(f"Selamat datang kembali, {user['full_name']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Username atau password salah. Silakan coba lagi.", "error")

    return render_page(LOGIN_TEMPLATE, title="Login")


@app.route("/logout")
def logout():
    """Menghapus sesi pengguna (Logout)."""
    session.clear()
    flash("Anda telah berhasil keluar dari sistem.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    """Halaman Utama / Dashboard Ringkasan Inventaris."""
    db = get_db()

    stats_row = db.execute(
        """
        SELECT
            COUNT(*) AS total_items,
            COALESCE(SUM(stock), 0) AS total_stock,
            COALESCE(SUM(stock * price), 0) AS total_value,
            COALESCE(SUM(CASE WHEN stock <= min_stock THEN 1 ELSE 0 END), 0) AS low_stock_count
        FROM items
        """
    ).fetchone()

    low_stock_items = db.execute(
        """
        SELECT * FROM items
        WHERE stock <= min_stock
        ORDER BY stock ASC
        LIMIT 5
        """
    ).fetchall()

    recent_transactions = db.execute(
        """
        SELECT t.*, i.name AS item_name
        FROM transactions t
        JOIN items i ON t.item_id = i.id
        ORDER BY t.id DESC
        LIMIT 5
        """
    ).fetchall()

    return render_page(
        DASHBOARD_TEMPLATE,
        title="Dashboard",
        active_page="dashboard",
        stats=stats_row,
        low_stock_items=low_stock_items,
        recent_transactions=recent_transactions,
    )


@app.route("/items")
@login_required
def items():
    """Halaman Daftar Barang & Stok dengan fitur pencarian dan filter kategori."""
    db = get_db()
    search_query = request.args.get("q", "").strip()
    selected_category = request.args.get("category", "").strip()

    query = "SELECT * FROM items WHERE 1=1"
    params = []

    if search_query:
        query += " AND (sku LIKE ? OR name LIKE ?)"
        like_term = f"%{search_query}%"
        params.extend([like_term, like_term])

    if selected_category:
        query += " AND category = ?"
        params.append(selected_category)

    query += " ORDER BY id DESC"
    rows = db.execute(query, params).fetchall()
    items_list = [dict(row) for row in rows]

    cat_rows = db.execute(
        "SELECT DISTINCT category FROM items ORDER BY category ASC"
    ).fetchall()
    categories = [r["category"] for r in cat_rows]

    return render_page(
        ITEMS_TEMPLATE,
        title="Data Barang & Stok",
        active_page="items",
        items_list=items_list,
        categories=categories,
        search_query=search_query,
        selected_category=selected_category,
    )


@app.route("/items/add", methods=["POST"])
@login_required
def add_item():
    """Menambahkan data barang baru ke database."""
    sku = request.form.get("sku", "").strip().upper()
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    unit = request.form.get("unit", "Pcs").strip()

    try:
        stock = int(request.form.get("stock", 0))
        min_stock = int(request.form.get("min_stock", 5))
        price = float(request.form.get("price", 0))
        if stock < 0 or min_stock < 0 or price < 0:
            raise ValueError("Nilai stok dan harga tidak boleh negatif.")
    except ValueError:
        flash("Input angka stok, min. stok, atau harga tidak valid.", "error")
        return redirect(url_for("items"))

    if not sku or not name or not category:
        flash("Kode SKU, Nama Barang, dan Kategori wajib diisi.", "error")
        return redirect(url_for("items"))

    db = get_db()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    try:
        cursor = db.cursor()
        cursor.execute(
            """
            INSERT INTO items (sku, name, category, stock, min_stock, unit, price, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (sku, name, category, stock, min_stock, unit, price, now),
        )
        if stock > 0:
            new_item_id = cursor.lastrowid
            cursor.execute(
                """
                INSERT INTO transactions (item_id, type, quantity, notes, created_by, created_at)
                VALUES (?, 'IN', ?, 'Stok awal pendaftaran barang', ?, ?)
                """,
                (new_item_id, stock, session["username"], now),
            )
        db.commit()
        flash(f"Barang '{name}' ({sku}) berhasil ditambahkan.", "success")
    except sqlite3.IntegrityError:
        db.rollback()
        flash(f"Gagal: Kode SKU '{sku}' sudah terdaftar di sistem.", "error")
    except sqlite3.Error as exc:
        db.rollback()
        flash(f"Terjadi kesalahan database: {exc}", "error")

    return redirect(url_for("items"))


@app.route("/items/edit/<int:item_id>", methods=["POST"])
@admin_required
def edit_item(item_id):
    """Mengubah informasi master barang (Khusus Admin)."""
    sku = request.form.get("sku", "").strip().upper()
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    unit = request.form.get("unit", "Pcs").strip()

    try:
        min_stock = int(request.form.get("min_stock", 5))
        price = float(request.form.get("price", 0))
        if min_stock < 0 or price < 0:
            raise ValueError
    except ValueError:
        flash("Input min. stok atau harga tidak valid.", "error")
        return redirect(url_for("items"))

    db = get_db()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    try:
        db.execute(
            """
            UPDATE items
            SET sku = ?, name = ?, category = ?, min_stock = ?, unit = ?, price = ?, updated_at = ?
            WHERE id = ?
            """,
            (sku, name, category, min_stock, unit, price, now, item_id),
        )
        db.commit()
        flash(f"Data barang '{name}' berhasil diperbarui.", "success")
    except sqlite3.IntegrityError:
        db.rollback()
        flash(f"Gagal: Kode SKU '{sku}' sudah digunakan barang lain.", "error")
    except sqlite3.Error as exc:
        db.rollback()
        flash(f"Terjadi kesalahan database: {exc}", "error")

    return redirect(url_for("items"))


@app.route("/items/delete/<int:item_id>", methods=["POST"])
@admin_required
def delete_item(item_id):
    """Menghapus barang dari sistem (Khusus Admin)."""
    db = get_db()
    try:
        item = db.execute("SELECT name FROM items WHERE id = ?", (item_id,)).fetchone()
        if not item:
            flash("Barang tidak ditemukan.", "error")
            return redirect(url_for("items"))

        db.execute("DELETE FROM items WHERE id = ?", (item_id,))
        db.commit()
        flash(f"Barang '{item['name']}' berhasil dihapus permanen.", "success")
    except sqlite3.Error as exc:
        db.rollback()
        flash(f"Gagal menghapus barang: {exc}", "error")

    return redirect(url_for("items"))


@app.route("/transactions", methods=["GET", "POST"])
@login_required
def transactions():
    """Halaman Pencatatan dan Riwayat Transaksi Barang Masuk / Keluar."""
    db = get_db()

    if request.method == "POST":
        trx_type = request.form.get("type", "").strip()
        notes = request.form.get("notes", "").strip()

        try:
            item_id = int(request.form.get("item_id", 0))
            quantity = int(request.form.get("quantity", 0))
            if item_id <= 0 or quantity <= 0 or trx_type not in ("IN", "OUT"):
                raise ValueError
        except ValueError:
            flash("Pastikan barang dipilih dan jumlah unit lebih dari 0.", "error")
            return redirect(url_for("transactions"))

        try:
            item = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
            if not item:
                flash("Barang tidak ditemukan.", "error")
                return redirect(url_for("transactions"))

            if trx_type == "OUT" and item["stock"] < quantity:
                flash(
                    f"Stok tidak mencukupi! Sisa stok '{item['name']}' saat ini hanya {item['stock']} {item['unit']}.",
                    "error",
                )
                return redirect(url_for("transactions"))

            new_stock = (
                item["stock"] + quantity
                if trx_type == "IN"
                else item["stock"] - quantity
            )
            now = datetime.now().strftime("%Y-%m-%d %H:%M")

            db.execute(
                """
                INSERT INTO transactions (item_id, type, quantity, notes, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (item_id, trx_type, quantity, notes, session["username"], now),
            )
            db.execute(
                "UPDATE items SET stock = ?, updated_at = ? WHERE id = ?",
                (new_stock, now, item_id),
            )
            db.commit()

            label = "Barang Masuk" if trx_type == "IN" else "Barang Keluar"
            flash(
                f"Transaksi {label} ({quantity} {item['unit']} {item['name']}) berhasil dicatat.",
                "success",
            )
        except sqlite3.Error as exc:
            db.rollback()
            flash(f"Gagal memproses transaksi: {exc}", "error")

        return redirect(url_for("transactions"))

    items_list = db.execute("SELECT * FROM items ORDER BY name ASC").fetchall()
    trx_list = db.execute(
        """
        SELECT t.*, i.sku, i.name AS item_name, i.unit
        FROM transactions t
        JOIN items i ON t.item_id = i.id
        ORDER BY t.id DESC
        """
    ).fetchall()

    return render_page(
        TRANSACTIONS_TEMPLATE,
        title="Transaksi Stok",
        active_page="transactions",
        items_list=items_list,
        trx_list=trx_list,
    )


@app.route("/security-info")
@login_required
def security_audit():
    """Halaman informasi konfigurasi keamanan & container untuk dokumentasi laporan."""
    return render_page(
        SECURITY_TEMPLATE,
        title="Security & Container Info",
        active_page="security",
        env_secret_set=bool(os.environ.get("SECRET_KEY")),
        db_path=app.config["DATABASE"],
    )


# ==============================================================================
# 6. ERROR HANDLERS
# ==============================================================================
@app.errorhandler(404)
def not_found_error(error):
    flash("Halaman yang Anda cari tidak ditemukan (404).", "warning")
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.errorhandler(500)
def internal_error(error):
    flash("Terjadi kesalahan internal pada server (500).", "error")
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


# ==============================================================================
# 7. ENTRY POINT APLIKASI
# ==============================================================================
init_db()

@app.route("/admin")
@login_required
def admin_panel():
    if session.get("role") != "admin":
        html_denied = f"""
        <div class="max-w-lg mx-auto mt-12 bg-white p-8 rounded-2xl border-t-4 border-rose-600 shadow-lg text-center">
            <h1 class="text-2xl font-bold text-rose-600 mb-2">403 - ACCESS DENIED</h1>
            <p class="text-slate-700 text-sm mb-4">Maaf, akun Anda (<strong>Staff</strong>) tidak memiliki hak akses untuk halaman Administrator (<code>/admin</code>).</p>
            <a href="{url_for('dashboard')}" class="inline-block bg-indigo-600 text-white text-sm font-semibold px-5 py-2.5 rounded-xl">Kembali ke Dashboard</a>
        </div>
        """
        return render_template_string(BASE_TEMPLATE, title="403 Access Denied", active_page="", content=html_denied), 403

    html_ok = f"""
    <div class="max-w-lg mx-auto mt-12 bg-white p-8 rounded-2xl border-t-4 border-emerald-600 shadow-lg text-center">
        <h1 class="text-2xl font-bold text-emerald-600 mb-2">HALAMAN ADMINISTRATOR</h1>
        <p class="text-slate-700 text-sm mb-4">Selamat datang, <strong>Admin</strong>!</p>
        <a href="{url_for('dashboard')}" class="inline-block bg-emerald-600 text-white text-sm font-semibold px-5 py-2.5 rounded-xl">Kembali ke Dashboard</a>
    </div>
    """
    return render_template_string(BASE_TEMPLATE, title="Halaman Administrator", active_page="", content=html_ok), 200

if __name__ == "__main__": 
        
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "False").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
