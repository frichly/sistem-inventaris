# Menggunakan base image Python resmi versi slim agar ukuran image ringan & minim celah keamanan
FROM python:3.11-slim

# Mencegah Python membuat file .pyc dan memastikan log langsung tampil di stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Menetapkan lokasi default database SQLite di dalam folder khusus /app/data
ENV DB_PATH=/app/data/inventaris.db

# Menetapkan direktori kerja di dalam container
WORKDIR /app

# Menyalin dan menginstal dependensi terlebih dahulu (memanfaatkan layer caching Docker)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Menyalin kode aplikasi utama
COPY app.py .

# Security Hardening (Prinsip Least Privilege):
# Membuat folder data, membuat non-root user 'appuser', dan memberikan hak milik direktori /app
RUN mkdir -p /app/data && \
    useradd -m -u 1000 appuser && \
    chown -R appuser:appuser /app

# Beralih dari root ke non-root user
USER appuser

# Membuka port aplikasi Flask/Gunicorn
EXPOSE 5000

# Menjalankan aplikasi menggunakan production WSGI server (Gunicorn)
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "app:app"]
