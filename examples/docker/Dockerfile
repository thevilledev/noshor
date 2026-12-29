FROM alpine:3.25 AS build
RUN apk add --no-cache build-base openssl-dev zlib-dev
WORKDIR /src
ADD https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.7p2.tar.gz openssh.tar.gz
RUN echo '16f91007ae0b9730bafaa2d5f2ecf085e03e815d2c4283c325b4bfbb20d12460  openssh.tar.gz' | sha256sum -c - \
    && tar -xzf openssh.tar.gz --strip-components=1 \
    && ./configure \
    && make -j4 ssh ssh-keygen

FROM alpine:3.25
RUN apk add --no-cache libcrypto3 zlib
COPY --from=build /src/ssh /src/ssh-keygen /usr/local/bin/
USER nobody
