# Reproducible lab for the rabbitmq-c findings.
# Builds the vulnerable library from source and runs both PoCs.
#
#   docker build -t rabbitmq-c-research .
#   docker run --rm rabbitmq-c-research
#
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      git cmake ninja-build gcc make ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY poc/ /work/poc/
COPY scripts/ /work/scripts/
RUN chmod +x /work/scripts/*.sh

# CVE-2026-61547 was fixed in 0.17.0; GHSA-5fp7 in 0.18.0.
# v0.16.0 is vulnerable to both, so both PoCs reproduce on one checkout.
RUN git clone --depth 1 --branch v0.16.0 https://github.com/alanxz/rabbitmq-c.git /work/rabbitmq-c

ENTRYPOINT ["/work/scripts/run_all.sh"]
