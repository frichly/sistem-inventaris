# Sistem Inventaris (InvenGuard) — Secure Containerized Application

Aplikasi web manajemen inventaris (**Barang, Stok, dan Transaksi**) berbasis **Python + Flask + SQLite** yang dirancang dengan standar keamanan dasar (*Authentication*, *Role-Based Access Control*, *No Hard-Coded Secrets*, dan *Non-Root Docker Container*).

## 1. Cara Menjalankan Secara Lokal (Tanpa Docker)

```bash
pip install -r requirements.txt
python app.py
```
Buka browser dan akses: `http://127.0.0.1:5000`

## 2. Cara Build & Run Menggunakan Docker Desktop

```bash
docker build -t sistem-inventaris:v1 .

docker run -d \
  -p 5000:5000 \
  -e SECRET_KEY="kunci_rahasia_inventaris_2026" \
  -e ADMIN_PASSWORD="admin123" \
  -e STAFF_PASSWORD="staff123" \
  --name inventaris-container \
  sistem-inventaris:v1
```
Buka browser dan akses: `http://localhost:5000`
