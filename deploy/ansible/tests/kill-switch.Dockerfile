# Image of deploy/ansible/tests/kill-switch-test.sh: nftables and ansible-core.
# Alpine removes superseded package versions, so apk versions are not pinned
# (DL3018); the base image is pinned by digest.
# hadolint global ignore=DL3018
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache nftables python3 ansible-core bash coreutils \
    && mkdir -p /usr/sbin && { [ -x /usr/sbin/nft ] || ln -s "$(command -v nft)" /usr/sbin/nft; }
