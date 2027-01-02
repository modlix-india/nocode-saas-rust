# The sealed Python an agent's scripts run in (crates/agents, unit agents-box).
#
# Nothing here is trusted and nothing here is secret: no keys, no addresses, no platform token.
# agents-box starts it with no network, a read-only root and a small /work and /files in memory.
#   docker build -t modlix-agent-python:local crates/agents/image
FROM python:3.12-slim

# The approved programs, at the versions clis.toml names. Nothing is installed at run time.
ARG TARGETARCH
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl jq ca-certificates \
    && curl -fsSL "https://github.com/cli/cli/releases/download/v2.63.2/gh_2.63.2_linux_${TARGETARCH}.tar.gz" \
       | tar -xz -C /usr/local --strip-components=1 --wildcards '*/bin/gh' \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
      pandas==2.2.3 numpy==2.1.3 openpyxl==3.1.5 matplotlib==3.9.3 pypdf==5.1.0 tabulate==0.9.0 python-dateutil==2.9.0.post0 \
      requests==2.32.3 cryptography==44.0.0 certifi \
    && pip uninstall -y pip \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent

COPY modlix.py modlix_files.py modlix_net.py runner.py /opt/modlix/

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/work MPLCONFIGDIR=/work/.mpl MPLBACKEND=Agg TZ=UTC
WORKDIR /work
USER 10001
# The first process only waits and reaps; each script is a `docker exec` of runner.py. It survives
# the `kill(-1)` that ends a script, because the kernel keeps SIGKILL from a container's process 1.
CMD ["python", "-I", "-c", "import signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\nwhile True: signal.pause()"]
