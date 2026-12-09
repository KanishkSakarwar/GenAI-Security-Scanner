FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin user
WORKDIR /home/user/app

COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=1000:1000 app ./app
COPY --chown=1000:1000 static ./static

USER 1000
EXPOSE 7860
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","7860"]
