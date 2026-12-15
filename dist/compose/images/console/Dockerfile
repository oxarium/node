# The console image of the docker compose self-host: the backend binary and the dashboard files
# it serves, one image. (Mounting a dashboard image as a `type: image` volume instead does not
# survive a dockerd restart on Docker 29: the backend then cannot start.)
# Context: a directory holding the CI-built static oxarium-backend; DASHBOARD: the dashboard image
# (its files under /dashboard) by digest.
ARG DASHBOARD
FROM ${DASHBOARD} AS dashboard
FROM scratch
COPY --from=dashboard /dashboard /dashboard
COPY oxarium-backend /oxarium-backend
USER 65532:65532
ENV BIND_ADDR=0.0.0.0:8080 AGENT_BIND_ADDR=0.0.0.0:8443 LOG_FORMAT=json DASHBOARD_DIR=/dashboard
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 CMD ["/oxarium-backend", "healthcheck"]
ENTRYPOINT ["/oxarium-backend"]
CMD ["serve"]
