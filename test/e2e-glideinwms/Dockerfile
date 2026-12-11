# Every role in the GlideinWMS end-to-end test, as build targets of one file:
#
#   pool      central manager, access point, and the outside htc-ccb
#   frontend  GlideinWMS VO frontend
#   factory   GlideinWMS factory
#   site      the site's CE (a plain schedd) and its worker node
#   squid     the site's HTTP proxy
#
# Build context is the repository root, so htc-ccb and the harness are built
# from the working tree.

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /out/htc-ccb ./cmd/htc-ccb \
 && CGO_ENABLED=0 go test -tags glideinwmse2e -c -o /out/glideinwms-e2e.test ./test/e2e-glideinwms/

# EL9 with the OSG 25 repositories. GlideinWMS 3.11 is in osg-upcoming; its
# python3-rrdtool dependency is in CRB.
FROM almalinux:9 AS osg
RUN dnf -y install dnf-plugins-core epel-release \
      https://repo.osg-htc.org/osg/25-main/osg-25-main-el9-release-latest.rpm \
 && dnf config-manager --set-enabled crb \
 && dnf -y install iproute procps-ng nmap-ncat bind-utils which \
 && dnf clean all
COPY test/e2e-glideinwms/scripts/common.sh /opt/e2e/common.sh

FROM osg AS site
RUN dnf -y --enablerepo=osg-upcoming install condor && dnf clean all \
 && useradd --uid 2000 gfactory
COPY test/e2e-glideinwms/scripts/site.sh test/e2e-glideinwms/scripts/worker.sh /opt/e2e/
CMD ["/bin/bash", "/opt/e2e/site.sh"]

FROM osg AS factory
RUN dnf -y --enablerepo=osg-upcoming install glideinwms-factory && dnf clean all \
 # Plain HTTP serves the glidein files; mod_ssl would need a certificate.
 && rm -f /etc/httpd/conf.d/ssl.conf
# The glideins run this HTCondor. OUTBOUND_CCB_ADDRESS needs 25.14 or later.
ARG GLIDEIN_CONDOR_VERSION=26.1.0
RUN arch=$(uname -m) \
 && curl -fsSL -o /var/lib/gwms-factory/condor/condor-glidein.tar.gz \
      "https://htcss-downloads.chtc.wisc.edu/tarball/${GLIDEIN_CONDOR_VERSION%.*.*}.x/${GLIDEIN_CONDOR_VERSION}/release/condor-${GLIDEIN_CONDOR_VERSION}-${arch}_AlmaLinux9-stripped.tar.gz"
COPY --chown=gfactory:gfactory test/e2e-glideinwms/config/glideinWMS.xml /etc/gwms-factory/glideinWMS.xml
COPY test/e2e-glideinwms/scripts/factory.sh /opt/e2e/
CMD ["/bin/bash", "/opt/e2e/factory.sh"]

FROM osg AS frontend
RUN dnf -y --enablerepo=osg-upcoming install glideinwms-vofrontend-standalone && dnf clean all \
 && rm -f /etc/httpd/conf.d/ssl.conf
COPY --from=build /out/htc-ccb /opt/e2e/htc-ccb
COPY contrib/glideinwms/htc_ccb_setup.sh test/e2e-glideinwms/scripts/glidein_fast_updates.sh /opt/e2e/
COPY --chown=frontend:frontend test/e2e-glideinwms/config/frontend.xml /etc/gwms-frontend/frontend.xml
COPY test/e2e-glideinwms/scripts/frontend.sh /opt/e2e/
CMD ["/bin/bash", "/opt/e2e/frontend.sh"]

# The pool and the access point run an HTCondor that can reach a startd behind
# a nested contact (26.0.1 or later; see ap.sh). The RPMs supply its shared libraries and the
# condor account; build-ap-condor.sh supplies the tarball.
FROM osg AS pool
RUN dnf -y --enablerepo=osg-upcoming install condor && dnf clean all
COPY test/e2e-glideinwms/.ap-condor/condor-ap.tar.gz /tmp/condor-ap.tar.gz
RUN tar -C /usr/local -xzf /tmp/condor-ap.tar.gz && rm /tmp/condor-ap.tar.gz \
 && useradd --uid 3000 alice
ENV PATH=/usr/local/condor/bin:/usr/local/condor/sbin:$PATH
# htc-ccb as its RPM lays it out.
COPY --from=build /out/htc-ccb /usr/sbin/htc-ccb
COPY packaging/htc-ccb.conf /etc/condor/config.d/50-htc-ccb.conf
COPY --from=build /out/glideinwms-e2e.test /usr/local/bin/glideinwms-e2e.test
COPY test/e2e-glideinwms/scripts/pool.sh test/e2e-glideinwms/scripts/ap.sh /opt/e2e/
CMD ["/bin/bash", "/opt/e2e/pool.sh"]

FROM debian:12-slim AS squid
RUN apt-get update \
 && apt-get install -y --no-install-recommends squid \
 && rm -rf /var/lib/apt/lists/*
COPY test/e2e-glideinwms/config/squid.conf /etc/squid/squid.conf
COPY test/e2e-squid/squid-entrypoint.sh /usr/local/bin/squid-entrypoint.sh
RUN chmod +x /usr/local/bin/squid-entrypoint.sh
CMD ["/usr/local/bin/squid-entrypoint.sh"]
