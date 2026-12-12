# Static site: the files of the output directory (the build context) on the
# platform's static server (`static_base` of the build spec).
ARG STATIC_BASE

FROM ${STATIC_BASE} AS runtime
COPY . /srv/
ARG PORT=8080
ENV PORT=${PORT}
EXPOSE ${PORT}
