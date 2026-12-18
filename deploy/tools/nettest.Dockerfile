# Small network-test image for deploy/ (about 20 MB): nft syntax checks of the
# generated rulesets and the twin-egress containment test. Built locally by
# deploy/validate.sh as rsh-deploy-nettest:local; never pushed.
# Alpine removes superseded package versions, so apk versions are not pinned
# (DL3018); the base image is pinned by digest.
# hadolint global ignore=DL3018
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache bash nftables iproute2 conntrack-tools iputils-ping busybox-extras \
 && adduser -S -H -s /sbin/nologin rsh-fakenet \
 && adduser -S -H -s /sbin/nologin tinyproxy
ENTRYPOINT ["/bin/bash"]
