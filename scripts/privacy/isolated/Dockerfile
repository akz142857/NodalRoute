FROM debian:13-slim
RUN apt-get -o Acquire::Retries=1 update && apt-get install --no-install-recommends -y iproute2 nftables python3 python3-dnspython wireguard-tools openssl ca-certificates tcpdump curl dnsutils && apt-get clean
