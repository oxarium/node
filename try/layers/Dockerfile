# Everything that a layer can say about the one below it.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache libcap-setcap libcap-getcap
RUN mkdir -p /d/sub /e /f/deep/er /h && echo old > /d/old && echo kept > /d/sub/kept && echo one > /e/one && ln -s one /e/link && ln /e/one /e/hard \
    && chown 1234:4321 /e/one && chmod 4755 /e/one && mkfifo /h/pipe && echo in > /f/deep/in && ln -s ../deep/in /f/link && seq 1 400000 > /f/large
# A folder that is replaced: nothing of the old one may come back.
RUN rm -rf /d && mkdir /d && echo new > /d/new
# A link that becomes a folder, a file with another name.
RUN rm /e/link && mkdir /e/link && mv /e/one /e/two
# A folder with another name, and one more file in it.
RUN sha256sum /f/large > /e/sum && mv /f /g && echo more > /g/more && sed -i s,/f/,/g/, /e/sum
RUN cp /bin/busybox /e/tool && setcap cap_net_raw+ep /e/tool
RUN sha256sum -c /e/sum && mkdir -p /g/deep/other && mv /g/deep/er /g/deep/other/ && chown -R 55:66 /g/deep && chmod -R go-r /g/deep && touch -d '2001-02-03 04:05:06' /g/deep/in
# Replaced once more, with a folder of the same name in it, in one step and in two.
RUN mv /g /i && rm -rf /d && mkdir -p /g/deep /d && echo last > /g/deep/last && chmod 1777 /g/deep && chown 77:88 /g/deep
RUN rm -rf /h/* && rm -rf /i/deep/other
RUN mkdir /i/deep/other && truncate -s 1M /i/large && cp -a /i /h/copy
CMD ["true"]
