# The public Space: QLever over the publication-filtered graph, the read-only SPARQL endpoint, the prepared
# views and the live agent (ADR 0024, ADR 0028). Build context: the repository root, as assembled by
# scripts/deploy-space.sh. Locally: podman compose up (compose.yaml).
FROM docker.io/adfreiburg/qlever:latest
USER root
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir "rdflib==7.6.0" "huggingface_hub>=0.30"
WORKDIR /app
COPY src /app/src
COPY ontology /app/ontology
COPY scripts/qlever.sh /app/scripts/qlever.sh
COPY space/start.sh /app/start.sh
COPY site /app/site
RUN chmod 755 /app/start.sh /app/scripts/qlever.sh && mkdir -p /data && chmod 777 /data
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/app/src PYTHONUNBUFFERED=1 HOME=/data \
    CYBERKG_DATA=/data CYBERKG_SITE=/app/site CYBERKG_LOGS=/data/logs CYBERKG_LOGOS=/data/public/logos PORT=7860
# Hugging Face runs Spaces as uid 1000
USER 1000
EXPOSE 7860
ENTRYPOINT ["/app/start.sh"]
