# ---------- ដំណាក់កាល 1៖ Build zsign សម្រាប់ Linux (binary លើ Mac ប្រើលើ Server មិនបានទេ) ----------
FROM debian:bookworm-slim AS zsign-build
ARG ZSIGN_REF=9299685bab7ef99827e06e5dfda93af747386590
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates g++ make pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/zhlynn/zsign.git /zsign \
 && cd /zsign && git checkout "$ZSIGN_REF" \
 && cd build/linux && make clean && make

# ---------- ដំណាក់កាល 2៖ កម្មវិធីពិត ----------
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --from=zsign-build /zsign/bin/zsign /usr/local/bin/zsign
COPY . .

ENV PYTHONUNBUFFERED=1 \
    ZSIGN_BIN=/usr/local/bin/zsign \
    CHEK_DATA_DIR=/data \
    CHEK_TEMP_DIR=/tmp/chek_signer_work \
    CHEK_TRUST_PROXY=1
RUN mkdir -p /data
# Railway/Render ផ្តល់អថេរ PORT ដោយស្វ័យប្រវត្តិ → server ស្តាប់ 0.0.0.0 ដោយខ្លួនឯង
CMD ["python", "server.py"]
