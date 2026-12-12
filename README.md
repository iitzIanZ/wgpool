# wgpool

An ultralight WireGuard proxy pool, deployed with a single shell script.

Each WireGuard profile gets its own HTTP proxy port with HTTP forwarding and HTTPS CONNECT support. One Docker container runs all the tunnels. Clients can select a specific port or rotate through the endpoint list.

## Quick start

You need Bash, a running Docker Engine or Docker Desktop, and BuildKit with Dockerfile heredoc support. The first build requires internet access. Place the script next to the directory containing your WireGuard profiles.

```text
wgpool/
├── wgpool.sh
└── credentials/
    ├── 01-hk.conf
    └── 02-jp.conf
```

Run these commands from the script directory.

```bash
chmod +x wgpool.sh
./wgpool.sh deploy
./wgpool.sh status
cat endpoints.txt
```

The script sorts filenames in C locale order and assigns consecutive ports starting at `START_PORT`. Use zero-padded prefixes to keep the order predictable. The two profiles above produce these lines in `endpoints.txt`.

```text
http://127.0.0.1:18881
http://127.0.0.1:18882
```

To check the public IP of each exit, send an HTTPS request through each proxy.

```bash
while IFS= read -r proxy; do
    printf '%s  ' "$proxy"
    curl --noproxy '' --proxy "$proxy" --max-time 20 -fsS https://checkip.amazonaws.com/
done < endpoints.txt
```

## Commands

| Command | What it does |
| --- | --- |
| `./wgpool.sh deploy` | Build the image and start the service. Run again after updating the script. |
| `./wgpool.sh up` | Start the service, building the image if needed. Skip if already running. |
| `./wgpool.sh down` | Stop the container and delete the endpoint list. Keep the image and profiles. |
| `./wgpool.sh restart` | Rescan profiles, apply environment settings, recreate the container and refresh the endpoint list. |
| `./wgpool.sh status` | Show container state and the proxy address for each profile. |
| `./wgpool.sh remove` | Remove the container, local service image and endpoint list. Keep the profiles. |

Run `restart` after adding, removing or renaming profiles. Changes in sort order can shift port assignments. Replacing the container briefly interrupts connections. Docker uses the `unless-stopped` restart policy.

## Configuration

Edit the defaults at the top of the script or export environment variables in your shell. Relative paths start at the script directory. Use the same settings for subsequent commands.

| Variable | Default | Purpose |
| --- | --- | --- |
| `START_PORT` | `18881` | First host port. The whole consecutive range must be available. |
| `BIND_IP` | `127.0.0.1` | Host IPv4 address. The proxies require no authentication and listen on loopback by default. |
| `CREDENTIALS_DIR` | `./credentials` | Directory mounted read-only into the container. |
| `ENDPOINTS_FILE` | `./endpoints.txt` | Dedicated .txt file. Startup overwrites it and shutdown deletes it. |
| `CONTAINER_NAME` | `wgpool` | Docker container name and local image tag. |

To start the port range at 20001, run the following commands.

```bash
export START_PORT=20001
./wgpool.sh restart
```

## WireGuard profiles and troubleshooting

- Each non-hidden `*.conf` file needs one `[Interface]` with `PrivateKey`, `Address` and `DNS`, and one `[Peer]` with `PublicKey`, `Endpoint` and `AllowedIPs`. Use DNS server IPs reachable through the tunnel. Optional fields include `PresharedKey`, `PersistentKeepalive` and `MTU` (default 1280). Use distinct credentials for simultaneous connections.
- For full internet access, include `0.0.0.0/0` in `AllowedIPs` for IPv4 and add `::/0` for dual stack. The container resolves WireGuard endpoint hostnames at startup. Each proxy sends destination DNS queries and TCP traffic through its own userspace network stack. Requests on that port fail if the tunnel goes down.
- The script sends the embedded Dockerfile and Go source to Docker over standard input. The container runs with the caller's UID and GID, so that user needs read access to the mounted profiles. The runtime image uses `scratch` and requires neither `NET_ADMIN` nor `/dev/net/tun`.
- Successful startup means all listeners are ready. WireGuard initiates a handshake when traffic arrives. Use the curl loop above to test connectivity. If startup fails, check the profile format, endpoint DNS resolution and host port availability. For the default container, run `docker logs wgpool`.
