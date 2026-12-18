FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg tesseract-ocr tesseract-ocr-eng && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir -r requirements.txt
COPY app app
ENV DATA_DIR=/data
RUN mkdir /data && chown nobody /data
VOLUME /data
USER nobody
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
