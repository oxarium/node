# Everything that a layer can say about the one below it.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache libcap-setcap libcap-getcap
RUN mkdir -p /d/sub /e /f/deep && echo old > /d/old && echo kept > /d/sub/kept && echo one > /e/one && ln -s one /e/link && ln /e/one /e/hard \
    && chown 1234:4321 /e/one && chmod 4755 /e/one && mkfifo /f/pipe && echo in > /f/deep/in
# A folder that is replaced: nothing of the old one may come back.
RUN rm -rf /d && mkdir /d && echo new > /d/new
# A link that becomes a folder, a file with another name.
RUN rm /e/link && mkdir /e/link && mv /e/one /e/two
# A folder with another name, and one more file in it.
RUN mv /f /g && echo more > /g/more
RUN cp /bin/busybox /e/tool && setcap cap_net_raw+ep /e/tool
# Replaced once more, with a folder of the same name in it.
RUN rm -rf /g && mkdir -p /g/deep && echo last > /g/deep/last && chmod 1777 /g/deep && chown 77:88 /g/deep
CMD ["true"]
