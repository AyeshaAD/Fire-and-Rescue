# Fire Station Management System — Lahore Fire & Rescue Service
# Owner: Ayesha Fatima (SAP 70187440), University of Lahore.
# Serves on port 5006 with gunicorn (see README "Run with Docker").
FROM python:3.12-slim


WORKDIR /app

COPY requirements.txt .
# Dependencies install OFFLINE from a vendored wheelhouse (vendor/*.whl),
# built on the host with `python3 -m pip wheel -w vendor -r requirements.txt`.
# Why offline: this VM cannot give build containers a network — dockerd
# runs --bridge=none (the VM has no NET_ADMIN, so no bridge and no
# --network host), so pip inside a build cannot reach PyPI. The wheelhouse
# is built by the Jenkins Test stage (and by hand before `docker build`);
# it is git-ignored and never committed. Same packages, same versions —
# only the download step moves out of the image build.
COPY vendor/ /tmp/vendor/
RUN pip install --no-cache-dir --no-index --find-links=/tmp/vendor -r requirements.txt

COPY app.py schema.sql seed.py README.md ./
COPY templates/ ./templates/
COPY static/ ./static/

# NOTE: the SQLite database (fire_station.db) is NOT baked into this image.
# The live database file is committed to the repository as a record, but the
# container starts empty. The app only auto-creates tables when run as
# `python3 app.py` (init_db() is called in the __main__ block); under
# gunicorn it does not. After starting the container, create/seed the DB
# with the documented manual step (see README "Run with Docker"):
#   docker exec <container> python seed.py
# Until then, requests that touch the database (including GET /) fail.
ENV PYTHONUNBUFFERED=1

EXPOSE 5006

CMD ["gunicorn", "--bind", "0.0.0.0:5006", "--workers", "1", "app:app"]
