# Image for the OS-detection run of tests/linux_stack.rs: nmap and p0f from Alpine.
# Built by hand (the tests never build or pull):
#
#   docker build -t rsh-netstack-scan:lab - < crates/rsh-netstack/scripts/scan.Dockerfile
FROM alpine:3
RUN apk add --no-cache nmap nmap-scripts p0f
