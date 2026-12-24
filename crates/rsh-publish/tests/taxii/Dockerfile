# The OASIS TAXII 2.1 client and reference server, for tests/taxii_conformance.rs.
# Build with build.sh, which fetches the pinned wheels first (a build container needs no
# network then).
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY wheelhouse/ /wheelhouse/
RUN pip install --no-cache-dir --no-index --find-links /wheelhouse \
    taxii2-client==2.3.0 medallion==3.0.0 && rm -rf /wheelhouse
