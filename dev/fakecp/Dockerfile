FROM debian:trixie-slim
COPY dev/.bin/paas-fakecp /usr/local/bin/paas-fakecp
RUN chmod 0755 /usr/local/bin/paas-fakecp && mkdir -p /data
ENTRYPOINT ["/usr/local/bin/paas-fakecp"]
