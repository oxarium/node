FROM debian:trixie-slim
COPY dev/.bin/oxarium-fakecp /usr/local/bin/oxarium-fakecp
RUN chmod 0755 /usr/local/bin/oxarium-fakecp && mkdir -p /data
ENTRYPOINT ["/usr/local/bin/oxarium-fakecp"]
