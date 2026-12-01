FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt geoip2
COPY . .
RUN python -m scripts.train
ENV PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=9000 DEMO_MODE=1
EXPOSE 9000
CMD ["python", "run_all.py"]
