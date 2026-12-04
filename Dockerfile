FROM python:3.14-slim-trixie AS dependencies

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc git libc6-dev libldap2-dev libsasl2-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /build/requirements.txt
RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir -r /build/requirements.txt \
    && /opt/venv/bin/python -m pip check

FROM python:3.14-slim-trixie

WORKDIR /opt/app
ENV PATH="/opt/venv/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends libldap2 libldap-common libsasl2-modules \
    && rm -rf /var/lib/apt/lists/*
COPY --from=dependencies /opt/venv /opt/venv

# Conditionally trust the custom DataHub *Dev/Test-only* Certificate Authority (CA) for iRODS-SSL-connections
ADD ssl-dev/test_only_dev_irods_dh_ca_cert.pem /tmp/test_only_dev_irods_dh_ca_cert.pem
ARG SSL_ENV=prod
# Note: Python docker image is Debian-based. So, 'dash' as /bin/sh.
#       Strict POSIX-compliant.
RUN if [ "${SSL_ENV}" != "acc" ] && [ "${SSL_ENV}" != "prod" ]; then \
        echo "Adding custom DataHub iRODS-CA-certificate to the CA-rootstore (FOR DEV & TEST ONLY!)..." ; \
        cp /tmp/test_only_dev_irods_dh_ca_cert.pem /usr/local/share/ca-certificates/test_only_dev_irods_dh_ca_cert.crt ; \
        update-ca-certificates ; \
    else \
        echo "Not in dev environment: Skipping update of the CA-rootstore" ; \
    fi \
 && rm -f /tmp/test_only_dev_irods_dh_ca_cert.pem

# /dh_is_ready.sh will print READY if sram-sync has run at least once
ADD dh_is_ready.sh /dh_is_ready.sh

# This keeps track of the amount of runs, which is used for the development is_ready.sh script
RUN touch /var/run/sram-syncs
RUN chmod a+w /var/run/sram-syncs

# Application code
COPY *.py /opt/app/

# Entry point
ADD bootstrap.sh /opt
RUN chmod +x /opt/bootstrap.sh

VOLUME ["/input", "/output"]
ENTRYPOINT [ "/opt/bootstrap.sh" ]
