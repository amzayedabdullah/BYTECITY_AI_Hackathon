FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --no-create-home nightwatch
COPY night_watch/ night_watch/
COPY BYTECITY_AIHackathon_RUET_CSEFEST_2K27/problem_set/Night_Watch_Rule_Language.pdf BYTECITY_AIHackathon_RUET_CSEFEST_2K27/problem_set/

USER nightwatch
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/health', timeout=2).close()"
CMD ["sh", "-c", "exec python -m uvicorn night_watch.api:app --host 0.0.0.0 --port \"$PORT\" --workers 1"]
