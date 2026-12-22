# Test image of tests/netns.sh: the tools that install redirect rules inside the test
# container's own network namespace. Not part of any deployment.
FROM alpine:3
RUN apk add --no-cache iptables ip6tables iproute2
