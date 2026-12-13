# Cliente VPN de teste no host (precisa de --cap-add NET_ADMIN --device /dev/net/tun)
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends openvpn iproute2 iputils-ping netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /vpn
ENTRYPOINT ["openvpn"]
