# Test image of tests/netns.sh: iproute2 to create veth and VLAN interfaces, and nft to read
# back the sensor's table, inside the test
# container's own network namespace. Not part of any deployment.
FROM alpine:3
RUN apk add --no-cache iproute2 nftables
