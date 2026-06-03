FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    build-essential \
    nmap \
    gobuster \
    hydra \
    sqlmap \
    dirb \
    perl \
    libnet-ssleay-perl \
    libio-socket-ssl-perl \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Nikto no está en los repos de Trixie — clonar desde GitHub
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && NIKTO=$(find /opt/nikto -name "nikto.pl" | head -1) \
    && chmod +x "$NIKTO" \
    && ln -s "$NIKTO" /usr/local/bin/nikto

COPY requirements.txt .

# Instalar torch CPU-only primero (~200MB vs ~2GB con CUDA)
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu

# Instalar el resto (torch ya satisfecho, no se re-descarga con CUDA)
RUN pip install --no-cache-dir -r requirements.txt

# Instalar passlib con soporte bcrypt para hash cracking
RUN pip install --no-cache-dir passlib[bcrypt]

# Crear directorio de wordlists
RUN mkdir -p /opt/wordlists

# Copiar wordlist de endpoints de API
COPY ../wordlists/api-endpoints.txt /opt/wordlists/api-endpoints.txt

COPY . .

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "7860"]
