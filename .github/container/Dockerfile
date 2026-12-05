FROM scratch
ARG TARGETARCH
COPY --chmod=0555 linux/${TARGETARCH}/www /usr/local/bin/www
COPY --chown=10001:10001 home/ /home/
ENV HOME=/home/www
WORKDIR /srv
EXPOSE 8000
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/www"]
