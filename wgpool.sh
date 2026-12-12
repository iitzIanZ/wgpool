#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd -- "$(dirname -- "$0")"

# Defaults can also be overridden with environment variables.
START_PORT=${START_PORT:-18881}
BIND_IP=${BIND_IP:-127.0.0.1}
CREDENTIALS_DIR=${CREDENTIALS_DIR:-./credentials}
ENDPOINTS_FILE=${ENDPOINTS_FILE:-./endpoints.txt}
CONTAINER_NAME=${CONTAINER_NAME:-wgpool}
IMAGE="wgpool-local:$CONTAINER_NAME"
LABEL=io.wgpool.managed

fail() { echo "wgpool: $*" >&2; exit 1; }

build_image() {
    # Only this Dockerfile reaches the builder. Credentials stay on the host.
    docker build -t "$IMAGE" - <<'DOCKERFILE'
FROM golang:1.25-alpine AS builder
WORKDIR /build
RUN go mod init wgpool && go get golang.zx2c4.com/wireguard/tun/netstack@v0.0.0-20250521234502-f333402bd9cb
RUN go get gopkg.in/ini.v1@v1.67.0 golang.zx2c4.com/wireguard/device@v0.0.0-20250521234502-f333402bd9cb
COPY <<'GO' main.go
package main

import (
    "context"
    "encoding/base64"
    "fmt"
    "io"
    "log"
    "net"
    "net/http"
    "net/http/httputil"
    "net/netip"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "time"

    "golang.zx2c4.com/wireguard/conn"
    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
    "gopkg.in/ini.v1"
)

func key(value string) string {
    raw, err := base64.StdEncoding.DecodeString(value)
    if err != nil || len(raw) != 32 {
        log.Fatal("invalid WireGuard key")
    }
    return fmt.Sprintf("%x", raw)
}

func addresses(section *ini.Section, field string) []netip.Addr {
    var result []netip.Addr
    for _, item := range section.Key(field).Strings(",") {
        addr, err := netip.ParseAddr(strings.SplitN(item, "/", 2)[0])
        if err != nil {
            log.Fatalf("invalid %s IP", field)
        }
        result = append(result, addr)
    }
    if len(result) == 0 {
        log.Fatalf("missing %s", field)
    }
    return result
}

func tunnel(path string) *netstack.Net {
    cfg, err := ini.LoadSources(ini.LoadOptions{AllowNonUniqueSections:true, AllowShadows:true}, path)
    if err != nil {
        log.Fatal("cannot read WireGuard configuration")
    }
    peers, err := cfg.SectionsByName("Peer")
    if err != nil || len(peers) != 1 {
        log.Fatal("expected one [Peer]")
    }
    iface, peer := cfg.Section("Interface"), peers[0]
    mtu, err := iface.Key("MTU").Int()
    if iface.Key("MTU").String() == "" {
        mtu = 1280
    } else if err != nil || mtu < 1280 || mtu > 9000 {
        log.Fatal("invalid MTU")
    }
    endpoint, err := net.ResolveUDPAddr("udp", peer.Key("Endpoint").String())
    if err != nil || endpoint.IP == nil || endpoint.Port == 0 {
        log.Fatal("cannot resolve WireGuard endpoint")
    }
    config := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\n",
        key(iface.Key("PrivateKey").String()), key(peer.Key("PublicKey").String()), endpoint)
    if value := peer.Key("PresharedKey").String(); value != "" {
        config += "preshared_key=" + key(value) + "\n"
    }
    if value := peer.Key("PersistentKeepalive").String(); value != "" {
        config += "persistent_keepalive_interval=" + value + "\n"
    }
    routes := peer.Key("AllowedIPs").StringsWithShadows(",")
    if len(routes) == 0 {
        log.Fatal("missing AllowedIPs")
    }
    for _, route := range routes {
        config += "allowed_ip=" + route + "\n"
    }
    tun, network, err := netstack.CreateNetTUN(addresses(iface,"Address"), addresses(iface,"DNS"), mtu)
    if err != nil {
        log.Fatal("cannot create network stack")
    }
    wg := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
    if wg.IpcSet(config) != nil || wg.Up() != nil {
        log.Fatal("cannot configure WireGuard")
    }
    return network
}

func proxy(network *netstack.Net) http.Handler {
    // Both proxy modes dial only through this profile's virtual network.
    dial := func(ctx context.Context, protocol, addr string) (net.Conn, error) {
        ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
        defer cancel()
        return network.DialContext(ctx, protocol, addr)
    }
    forward := &httputil.ReverseProxy{
        Rewrite: func(p *httputil.ProxyRequest) {
            p.Out.Header.Del("Proxy-Authorization")
        },
        Transport: &http.Transport{DialContext: dial, IdleConnTimeout: 60*time.Second,
            ResponseHeaderTimeout: 60*time.Second, DisableCompression:true},
    }
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if r.Method != http.MethodConnect {
            if r.URL.Scheme != "http" || r.URL.Host == "" {
                http.Error(w, "expected a proxy request", 400)
                return
            }
            forward.ServeHTTP(w,r)
            return
        }
        upstream, err := dial(r.Context(), "tcp", r.Host)
        if err != nil {
            http.Error(w, "tunnel dial failed", 502)
            return
        }
        defer upstream.Close()
        client, buf, err := w.(http.Hijacker).Hijack()
        if err != nil {
            return
        }
        defer client.Close()
        if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
            return
        }
        go func() {
            io.Copy(upstream, buf.Reader)
            if half, ok := upstream.(interface{ CloseWrite() error }); ok {
                half.CloseWrite()
            } else {
                upstream.Close()
            }
        }()
        io.Copy(client, upstream)
    })
}

func main() {
    matches, err := filepath.Glob("/credentials/*.conf")
    var paths []string
    for _, path := range matches {
        if !strings.HasPrefix(filepath.Base(path), ".") {
            paths = append(paths, path)
        }
    }
    if err != nil || len(paths) == 0 || len(paths) != len(os.Args)-1 {
        log.Fatal("credential list changed, run restart")
    }
    for i, path := range paths {
        if filepath.Base(path) != os.Args[i+1] {
            log.Fatal("credential names changed, run restart")
        }
        port := strconv.Itoa(10000+i)
        log.Printf("loading %s on %s", filepath.Base(path), port)
        server := &http.Server{Handler:proxy(tunnel(path)), ReadHeaderTimeout:15*time.Second,
            IdleTimeout:60*time.Second}
        listener, err := net.Listen("tcp4", ":"+port)
        if err != nil {
            log.Fatal(err)
        }
        go func() { log.Fatal(server.Serve(listener)) }()
    }
    fmt.Println("wgpool ready")
    select {}
}
GO
RUN --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /wgpool .
FROM scratch
COPY --from=builder /wgpool /wgpool
ENTRYPOINT ["/wgpool"]
DOCKERFILE
}

# Refuse to manage a same-named container owned by another deployment.
inspect_service() {
    docker version --format "{{.Server.Version}}" >/dev/null
    state=absent
    local details
    if details=$(docker container inspect --format '{{index .Config.Labels "io.wgpool.managed"}} {{.State.Status}}' "$CONTAINER_NAME" 2>/dev/null); then
        [[ $details == "$PWD "* ]] || fail "container name already in use"
        state=${details##* }
    fi
}

start_service() {
    [[ $START_PORT =~ ^[1-9][0-9]{0,4}$ ]] || fail "invalid START_PORT"
    [[ $BIND_IP =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "expected IPv4 BIND_IP"
    local dir file port address last
    dir=$(cd "$CREDENTIALS_DIR" && pwd -P) || fail "missing credentials folder"
    shopt -s nullglob
    local files=("$dir"/*.conf)
    local names=()
    (( ${#files[@]} > 0 )) || fail "no .conf files in $dir"
    last=$((START_PORT + ${#files[@]} - 1))
    (( last <= 65535 && ${#files[@]} <= 55536 )) || fail "port range exceeds 65535"
    address=$BIND_IP
    if [[ $address == 0.0.0.0 ]]; then address=127.0.0.1; fi
    temp=$(mktemp "$ENDPOINTS_FILE.XXXXXX")
    trap 'rm -f -- "$temp"' EXIT
    port=$START_PORT
    for file in "${files[@]}"; do
        [[ -f $file && -r $file && ! -L $file ]] || fail "expected readable file: $file"
        [[ $file != *$'\n'* ]] || fail "unexpected newline in filename"
        names+=("${file##*/}")
        printf 'http://%s:%s\n' "$address" "$port" >> "$temp"
        port=$((port + 1))
    done

    local candidate ready=no
    candidate=$(docker create --user "$(id -u):$(id -g)" --label "$LABEL=$PWD" --read-only --cap-drop ALL \
        --security-opt no-new-privileges --mount "type=bind,src=$dir,dst=/credentials,readonly" \
        -p "$BIND_IP:$START_PORT-$last:10000-$((9999 + ${#files[@]}))" \
        "$IMAGE" "${names[@]}")
    if [[ $state == running || $state == restarting ]]; then docker stop "$CONTAINER_NAME" >/dev/null; fi
    if docker start "$candidate" >/dev/null; then
        for ((attempt=0; attempt<60; attempt++)); do
            if docker logs "$candidate" 2>/dev/null | grep -qx 'wgpool ready'; then
                ready=yes
                break
            fi
            [[ $(docker inspect -f '{{.State.Running}}' "$candidate") == true ]] || break
            sleep 0.5
        done
    fi
    if [[ $ready != yes ]]; then
        docker logs "$candidate" >&2
        docker rm -f "$candidate" >/dev/null
        if [[ $state == running ]]; then docker start "$CONTAINER_NAME" >/dev/null; fi
        fail "startup failed"
    fi
    if [[ $state != absent ]]; then docker rm "$CONTAINER_NAME" >/dev/null; fi
    docker rename "$candidate" "$CONTAINER_NAME"
    docker update --restart unless-stopped "$CONTAINER_NAME" >/dev/null
    mv -f -- "$temp" "$ENDPOINTS_FILE"
    trap - EXIT
    echo "$CONTAINER_NAME running. Endpoints in $ENDPOINTS_FILE"
    cat "$ENDPOINTS_FILE"
}

[[ $CONTAINER_NAME =~ ^[a-z0-9][a-z0-9_.-]*$ ]] || fail "invalid CONTAINER_NAME"
[[ $ENDPOINTS_FILE == *.txt && ! -d $ENDPOINTS_FILE ]] || fail "expected a .txt output path"
case ${1:-} in
    deploy|up|restart)
        inspect_service
        if [[ $1 == up && $state == running ]]; then
            echo "$CONTAINER_NAME already running"
            exit 0
        fi
        if [[ $1 == deploy ]] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
            build_image
        fi
        start_service
        ;;
    down|remove)
        inspect_service
        if [[ $state != absent ]]; then
            docker stop "$CONTAINER_NAME"
            if [[ $1 == remove ]]; then docker rm "$CONTAINER_NAME"; fi
        fi
        rm -f -- "$ENDPOINTS_FILE"
        if [[ $1 == remove ]] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
            docker image rm "$IMAGE"
        fi
        ;;
    status)
        inspect_service
        echo "$CONTAINER_NAME: $state"
        if [[ $state == running ]]; then
            port=10000
            while IFS= read -r profile; do
                printf '%s  http://%s\n' "$profile" "$(docker port "$CONTAINER_NAME" "$port/tcp")"
                port=$((port + 1))
            done < <(docker inspect -f '{{range .Args}}{{println .}}{{end}}' "$CONTAINER_NAME" | grep .)
        fi
        ;;
    *) fail "usage: $0 {deploy|up|down|restart|status|remove}" ;;
esac
