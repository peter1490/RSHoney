# Image of deploy/ansible/tests/kill-switch-test.sh: nftables and ansible-core.
FROM alpine:3
RUN apk add --no-cache nftables python3 ansible-core bash coreutils \
    && mkdir -p /usr/sbin && { [ -x /usr/sbin/nft ] || ln -s "$(command -v nft)" /usr/sbin/nft; }
