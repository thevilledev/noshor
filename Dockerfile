FROM scratch
ARG TARGETARCH
ADD rootfs-${TARGETARCH}.tar /
ENV HOME=/home/noshor USER=noshor LOGNAME=noshor SHELL=/bin/sh PATH=/usr/bin:/bin
USER 65532:65532
WORKDIR /home/noshor
ENTRYPOINT ["/usr/bin/noshor"]
CMD ["--help"]
