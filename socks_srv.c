#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
    SOCKS5_VERSION = 0x05,
    AUTH_VERSION = 0x01,
    METHOD_USERPASS = 0x02,
    METHOD_NO_ACCEPTABLE = 0xff,
};

enum {
    CMD_CONNECT = 0x01,
};

enum {
    ATYP_IPV4 = 0x01,
    ATYP_DOMAIN = 0x03,
};

enum {
    REP_SUCCEEDED = 0x00,
    REP_GENERAL_FAILURE = 0x01,
    REP_CONNECTION_NOT_ALLOWED = 0x02,
    REP_NETWORK_UNREACHABLE = 0x03,
    REP_HOST_UNREACHABLE = 0x04,
    REP_CONNECTION_REFUSED = 0x05,
    REP_TTL_EXPIRED = 0x06,
    REP_COMMAND_NOT_SUPPORTED = 0x07,
    REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08,
};

static const int HANDSHAKE_TIMEOUT_MS = 10 * 1000;
static const int CONNECT_TIMEOUT_MS = 10 * 1000;
static const int DNS_TIMEOUT_MS = 3 * 1000;

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

static int connect_ipv4_with_timeout(const struct in_addr *addr, uint16_t port_net, int timeout_ms);

struct config {
    struct in_addr listen_addr;
    uint16_t listen_port; /* host order */
    char username[256];
    char password[256];
    bool verbose;
    bool use_custom_dns;
    struct in_addr dns_server;
    bool dns_tcp;
};

struct client_ctx {
    int client_fd;
    struct sockaddr_in client_addr;
    struct config cfg;
};

static int64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void log_msg(bool verbose_enabled, const char *level, const char *fmt, ...)
{
    if (!verbose_enabled && strcmp(level, "DEBUG") == 0) {
        return;
    }

    pthread_mutex_lock(&g_log_lock);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);

    fprintf(stderr, "%s %s: ", ts, level);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    pthread_mutex_unlock(&g_log_lock);
}

static int set_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static int set_nonblocking(int fd, bool nb)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (nb) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return fcntl(fd, F_SETFL, flags);
}

static int wait_fd(int fd, short events, int timeout_ms)
{
    struct pollfd pfd = {.fd = fd, .events = events, .revents = 0};
    for (;;) {
        int r = poll(&pfd, 1, timeout_ms);
        if (r == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) {
            errno = EIO;
            return -1;
        }
        if (pfd.revents & POLLHUP) {
            errno = ECONNRESET;
            return -1;
        }
        if (pfd.revents & events) {
            return 0;
        }
    }
}

static int read_full(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    int64_t deadline = (timeout_ms < 0) ? 0 : (now_ms() + timeout_ms);

    while (off < len) {
        int remaining;
        if (timeout_ms < 0) {
            remaining = -1;
        } else {
            int64_t diff = deadline - now_ms();
            if (diff <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            remaining = (diff > INT32_MAX) ? INT32_MAX : (int)diff;
        }

        if (wait_fd(fd, POLLIN, remaining) != 0) {
            return -1;
        }

        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r == 0) {
            errno = ECONNRESET;
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int64_t deadline = (timeout_ms < 0) ? 0 : (now_ms() + timeout_ms);

    while (off < len) {
        int remaining;
        if (timeout_ms < 0) {
            remaining = -1;
        } else {
            int64_t diff = deadline - now_ms();
            if (diff <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            remaining = (diff > INT32_MAX) ? INT32_MAX : (int)diff;
        }

        if (wait_fd(fd, POLLOUT, remaining) != 0) {
            return -1;
        }

        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static uint8_t errno_to_rep(int err)
{
    switch (err) {
    case ECONNREFUSED:
        return REP_CONNECTION_REFUSED;
    case ENETUNREACH:
        return REP_NETWORK_UNREACHABLE;
    case EHOSTUNREACH:
        return REP_HOST_UNREACHABLE;
    case ETIMEDOUT:
        return REP_TTL_EXPIRED;
    case EACCES:
    case EPERM:
        return REP_CONNECTION_NOT_ALLOWED;
    default:
        return REP_GENERAL_FAILURE;
    }
}

static bool system_dns_configured(void)
{
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) {
        return false;
    }

    char line[256];
    while (fgets(line, (int)sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0' || *p == '\n' || *p == '#' || *p == ';') {
            continue;
        }
        if (strncmp(p, "nameserver", 10) == 0 && isspace((unsigned char)p[10])) {
            fclose(fp);
            return true;
        }
    }
    fclose(fp);
    return false;
}

static int hosts_lookup_ipv4(const char *name, struct in_addr *out_addr)
{
    FILE *fp = fopen("/etc/hosts", "r");
    if (!fp) {
        return -1;
    }

    char line[1024];
    while (fgets(line, (int)sizeof(line), fp)) {
        char *hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
        }

        char *saveptr = NULL;
        char *ip_str = strtok_r(line, " \t\r\n", &saveptr);
        if (!ip_str) {
            continue;
        }

        struct in_addr addr;
        if (inet_pton(AF_INET, ip_str, &addr) != 1) {
            continue;
        }

        for (char *host = strtok_r(NULL, " \t\r\n", &saveptr); host; host = strtok_r(NULL, " \t\r\n", &saveptr)) {
            if (strcasecmp(host, name) == 0) {
                *out_addr = addr;
                fclose(fp);
                return 0;
            }
        }
    }

    fclose(fp);
    errno = ENOENT;
    return -1;
}

static int dns_skip_name(const uint8_t *msg, size_t msg_len, size_t *off)
{
    size_t i = *off;
    size_t steps = 0;

    while (i < msg_len) {
        uint8_t len = msg[i];
        if (len == 0) {
            i++;
            *off = i;
            return 0;
        }
        if ((len & 0xC0) == 0xC0) {
            if (i + 1 >= msg_len) {
                errno = EPROTO;
                return -1;
            }
            i += 2;
            *off = i;
            return 0;
        }
        if ((len & 0xC0) != 0) {
            errno = EPROTO;
            return -1;
        }

        i++;
        if (i + len > msg_len) {
            errno = EPROTO;
            return -1;
        }
        i += len;

        if (++steps > 255) {
            errno = EPROTO;
            return -1;
        }
    }

    errno = EPROTO;
    return -1;
}

static int dns_build_query(uint8_t *buf, size_t cap, uint16_t id, const char *domain, size_t *out_len)
{
    if (!buf || cap < 12 || !domain || !out_len) {
        errno = EINVAL;
        return -1;
    }

    size_t dlen = strlen(domain);
    while (dlen > 0 && domain[dlen - 1] == '.') {
        dlen--;
    }
    if (dlen == 0) {
        errno = EINVAL;
        return -1;
    }

    size_t off = 0;
    buf[off++] = (uint8_t)(id >> 8);
    buf[off++] = (uint8_t)(id & 0xff);
    buf[off++] = 0x01; /* RD=1 */
    buf[off++] = 0x00;
    buf[off++] = 0x00;
    buf[off++] = 0x01; /* QDCOUNT=1 */
    buf[off++] = 0x00;
    buf[off++] = 0x00; /* ANCOUNT */
    buf[off++] = 0x00;
    buf[off++] = 0x00; /* NSCOUNT */
    buf[off++] = 0x00;
    buf[off++] = 0x00; /* ARCOUNT */

    const char *p = domain;
    const char *end = domain + dlen;
    while (p < end) {
        const char *dot = memchr(p, '.', (size_t)(end - p));
        const char *label_end = dot ? dot : end;
        size_t label_len = (size_t)(label_end - p);
        if (label_len == 0 || label_len > 63) {
            errno = EINVAL;
            return -1;
        }
        if (off + 1 + label_len >= cap) {
            errno = EOVERFLOW;
            return -1;
        }
        buf[off++] = (uint8_t)label_len;
        memcpy(&buf[off], p, label_len);
        off += label_len;

        p = label_end + (dot ? 1 : 0);
        if (dot && p == end) {
            errno = EINVAL;
            return -1;
        }
    }

    if (off + 1 + 4 > cap) {
        errno = EOVERFLOW;
        return -1;
    }

    buf[off++] = 0x00; /* root */
    buf[off++] = 0x00;
    buf[off++] = 0x01; /* QTYPE=A */
    buf[off++] = 0x00;
    buf[off++] = 0x01; /* QCLASS=IN */

    *out_len = off;
    return 0;
}

static int dns_parse_a_response(const uint8_t *msg, size_t msg_len, uint16_t expected_id, bool *out_truncated,
                                struct in_addr *out_addr)
{
    if (!msg || msg_len < 12 || !out_addr) {
        errno = EPROTO;
        return -1;
    }

    uint16_t id = (uint16_t)((msg[0] << 8) | msg[1]);
    if (id != expected_id) {
        errno = EPROTO;
        return -1;
    }

    uint16_t flags = (uint16_t)((msg[2] << 8) | msg[3]);
    if ((flags & 0x8000u) == 0) {
        errno = EPROTO;
        return -1;
    }

    if (out_truncated) {
        *out_truncated = ((flags & 0x0200u) != 0);
    }

    uint8_t rcode = (uint8_t)(flags & 0x000fu);
    if (rcode != 0) {
        errno = EHOSTUNREACH;
        return -1;
    }

    uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t ancount = (uint16_t)((msg[6] << 8) | msg[7]);

    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (dns_skip_name(msg, msg_len, &off) != 0) {
            return -1;
        }
        if (off + 4 > msg_len) {
            errno = EPROTO;
            return -1;
        }
        off += 4; /* QTYPE+QCLASS */
    }

    for (uint16_t i = 0; i < ancount; i++) {
        if (dns_skip_name(msg, msg_len, &off) != 0) {
            return -1;
        }
        if (off + 10 > msg_len) {
            errno = EPROTO;
            return -1;
        }

        uint16_t type = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        uint16_t class_ = (uint16_t)((msg[off + 2] << 8) | msg[off + 3]);
        off += 8; /* TYPE+CLASS+TTL */
        uint16_t rdlen = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        off += 2;

        if (off + rdlen > msg_len) {
            errno = EPROTO;
            return -1;
        }

        if (type == 1 && class_ == 1 && rdlen == 4) {
            memcpy(&out_addr->s_addr, &msg[off], 4);
            return 0;
        }

        off += rdlen;
    }

    errno = EHOSTUNREACH;
    return -1;
}

static uint16_t dns_make_id(void)
{
    uint64_t v = (uint64_t)now_ms();
    v ^= (uint64_t)(uintptr_t)pthread_self();
    v ^= ((uint64_t)getpid() << 16);
    return (uint16_t)(v & 0xffffu);
}

static int dns_exchange_udp(const struct in_addr *dns_server, const uint8_t *query, size_t query_len, uint8_t *resp,
                            size_t resp_cap, size_t *out_len)
{
    if (!dns_server || !query || query_len == 0 || !resp || resp_cap == 0 || !out_len) {
        errno = EINVAL;
        return -1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        return -1;
    }
    (void)set_cloexec(fd);
    if (set_nonblocking(fd, true) != 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr = *dns_server;
    sa.sin_port = htons(53);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }

    for (;;) {
        ssize_t w = send(fd, query, query_len, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd(fd, POLLOUT, DNS_TIMEOUT_MS) != 0) {
                    close(fd);
                    return -1;
                }
                continue;
            }
            close(fd);
            return -1;
        }
        if ((size_t)w != query_len) {
            errno = EIO;
            close(fd);
            return -1;
        }
        break;
    }

    if (wait_fd(fd, POLLIN, DNS_TIMEOUT_MS) != 0) {
        close(fd);
        return -1;
    }

    for (;;) {
        ssize_t n = recv(fd, resp, resp_cap, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd(fd, POLLIN, DNS_TIMEOUT_MS) != 0) {
                    close(fd);
                    return -1;
                }
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            errno = ECONNRESET;
            close(fd);
            return -1;
        }
        *out_len = (size_t)n;
        close(fd);
        return 0;
    }
}

static int dns_exchange_tcp(const struct in_addr *dns_server, const uint8_t *query, size_t query_len, uint8_t **out_msg,
                            size_t *out_len)
{
    if (!dns_server || !query || query_len == 0 || query_len > 65535 || !out_msg || !out_len) {
        errno = EINVAL;
        return -1;
    }

    int fd = connect_ipv4_with_timeout(dns_server, htons(53), DNS_TIMEOUT_MS);
    if (fd < 0) {
        return -1;
    }

    uint16_t qn = htons((uint16_t)query_len);
    if (write_full(fd, &qn, sizeof(qn), DNS_TIMEOUT_MS) != 0 || write_full(fd, query, query_len, DNS_TIMEOUT_MS) != 0) {
        close(fd);
        return -1;
    }

    uint16_t rn;
    if (read_full(fd, &rn, sizeof(rn), DNS_TIMEOUT_MS) != 0) {
        close(fd);
        return -1;
    }
    size_t rlen = ntohs(rn);
    if (rlen == 0 || rlen > 4096) {
        errno = EOVERFLOW;
        close(fd);
        return -1;
    }

    uint8_t *msg = malloc(rlen);
    if (!msg) {
        close(fd);
        return -1;
    }
    if (read_full(fd, msg, rlen, DNS_TIMEOUT_MS) != 0) {
        free(msg);
        close(fd);
        return -1;
    }

    close(fd);
    *out_msg = msg;
    *out_len = rlen;
    return 0;
}

static int resolve_domain_ipv4_custom(const struct config *cfg, const char *domain, struct in_addr *out_addr)
{
    if (!cfg || !domain || !out_addr) {
        errno = EINVAL;
        return -1;
    }

    /* Accept dotted IPv4 even if client sent ATYP_DOMAIN. */
    if (inet_pton(AF_INET, domain, out_addr) == 1) {
        return 0;
    }

    /* Try /etc/hosts first for local names (e.g. localhost). */
    if (hosts_lookup_ipv4(domain, out_addr) == 0) {
        return 0;
    }

    uint8_t query[512];
    uint16_t id = dns_make_id();
    size_t qlen = 0;
    if (dns_build_query(query, sizeof(query), id, domain, &qlen) != 0) {
        return -1;
    }

    if (!cfg->dns_tcp) {
        uint8_t resp[512];
        size_t rlen = 0;
        if (dns_exchange_udp(&cfg->dns_server, query, qlen, resp, sizeof(resp), &rlen) != 0) {
            return -1;
        }
        bool truncated = false;
        if (dns_parse_a_response(resp, rlen, id, &truncated, out_addr) == 0) {
            return 0;
        }
        if (!truncated) {
            return -1;
        }
    }

    uint8_t *msg = NULL;
    size_t msg_len = 0;
    if (dns_exchange_tcp(&cfg->dns_server, query, qlen, &msg, &msg_len) != 0) {
        return -1;
    }
    int pr = dns_parse_a_response(msg, msg_len, id, NULL, out_addr);
    free(msg);
    return pr;
}

static int resolve_domain_ipv4_system(const char *domain, struct in_addr *out_addr)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    int gr = getaddrinfo(domain, NULL, &hints, &res);
    if (gr != 0 || !res) {
        errno = EHOSTUNREACH;
        return -1;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    *out_addr = sin->sin_addr;
    freeaddrinfo(res);
    return 0;
}

static int resolve_domain_ipv4(const struct config *cfg, const char *domain, struct in_addr *out_addr)
{
    if (cfg->use_custom_dns) {
        return resolve_domain_ipv4_custom(cfg, domain, out_addr);
    }
    return resolve_domain_ipv4_system(domain, out_addr);
}

static int socks5_send_reply(int client_fd, uint8_t rep, const struct in_addr *bnd_addr, uint16_t bnd_port_net)
{
    uint8_t reply[10];
    reply[0] = SOCKS5_VERSION;
    reply[1] = rep;
    reply[2] = 0x00;
    reply[3] = ATYP_IPV4;
    uint32_t addr_net = bnd_addr ? bnd_addr->s_addr : htonl(INADDR_ANY);
    memcpy(&reply[4], &addr_net, 4);
    memcpy(&reply[8], &bnd_port_net, 2);
    return write_full(client_fd, reply, sizeof(reply), HANDSHAKE_TIMEOUT_MS);
}

static int socks5_authenticate(int client_fd, const struct config *cfg)
{
    uint8_t hdr[2];
    if (read_full(client_fd, hdr, sizeof(hdr), HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    if (hdr[0] != SOCKS5_VERSION) {
        errno = EPROTO;
        return -1;
    }

    uint8_t nmethods = hdr[1];
    if (nmethods == 0) {
        errno = EPROTO;
        return -1;
    }

    uint8_t methods[255];
    if (read_full(client_fd, methods, nmethods, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }

    bool has_userpass = false;
    for (uint8_t i = 0; i < nmethods; i++) {
        if (methods[i] == METHOD_USERPASS) {
            has_userpass = true;
            break;
        }
    }

    uint8_t method_reply[2] = {SOCKS5_VERSION, has_userpass ? METHOD_USERPASS : METHOD_NO_ACCEPTABLE};
    if (write_full(client_fd, method_reply, sizeof(method_reply), HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    if (!has_userpass) {
        errno = EACCES;
        return -1;
    }

    /* RFC1929: VER, ULEN, UNAME, PLEN, PASSWD */
    uint8_t auth_ver;
    if (read_full(client_fd, &auth_ver, 1, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    if (auth_ver != AUTH_VERSION) {
        errno = EPROTO;
        return -1;
    }

    uint8_t ulen;
    if (read_full(client_fd, &ulen, 1, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    char uname[256];
    if (read_full(client_fd, uname, ulen, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    uname[ulen] = '\0';

    uint8_t plen;
    if (read_full(client_fd, &plen, 1, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    char passwd[256];
    if (read_full(client_fd, passwd, plen, HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }
    passwd[plen] = '\0';

    bool ok = (strcmp(uname, cfg->username) == 0) && (strcmp(passwd, cfg->password) == 0);
    if (cfg->verbose) {
        log_msg(true, "DEBUG", "auth user=%s ok=%s", uname, ok ? "yes" : "no");
    }

    uint8_t auth_reply[2] = {AUTH_VERSION, ok ? 0x00 : 0x01};
    (void)write_full(client_fd, auth_reply, sizeof(auth_reply), HANDSHAKE_TIMEOUT_MS);
    if (!ok) {
        errno = EACCES;
        return -1;
    }

    return 0;
}

static int connect_ipv4_with_timeout(const struct in_addr *addr, uint16_t port_net, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return -1;
    }
    (void)set_cloexec(fd);

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    if (set_nonblocking(fd, true) != 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr = *addr;
    sa.sin_port = port_net;

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        return fd;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    if (wait_fd(fd, POLLOUT, timeout_ms) != 0) {
        close(fd);
        return -1;
    }

    int soerr = 0;
    socklen_t slen = sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0) {
        close(fd);
        return -1;
    }
    if (soerr != 0) {
        errno = soerr;
        close(fd);
        return -1;
    }
    return fd;
}

static int socks5_handle_connect(int client_fd, const struct config *cfg, int *out_remote_fd)
{
    *out_remote_fd = -1;

    uint8_t hdr[4];
    if (read_full(client_fd, hdr, sizeof(hdr), HANDSHAKE_TIMEOUT_MS) != 0) {
        return -1;
    }

    uint8_t ver = hdr[0];
    uint8_t cmd = hdr[1];
    /* hdr[2] is RSV */
    uint8_t atyp = hdr[3];

    if (ver != SOCKS5_VERSION) {
        errno = EPROTO;
        return -1;
    }

    if (cmd != CMD_CONNECT) {
        (void)socks5_send_reply(client_fd, REP_COMMAND_NOT_SUPPORTED, NULL, htons(0));
        errno = EOPNOTSUPP;
        return -1;
    }

    struct in_addr dst_addr;
    uint16_t dst_port_net;
    char domain[256];
    domain[0] = '\0';

    if (atyp == ATYP_IPV4) {
        if (read_full(client_fd, &dst_addr.s_addr, 4, HANDSHAKE_TIMEOUT_MS) != 0) {
            return -1;
        }
        if (read_full(client_fd, &dst_port_net, 2, HANDSHAKE_TIMEOUT_MS) != 0) {
            return -1;
        }
    } else if (atyp == ATYP_DOMAIN) {
        uint8_t dlen;
        if (read_full(client_fd, &dlen, 1, HANDSHAKE_TIMEOUT_MS) != 0) {
            return -1;
        }
        if (dlen == 0) {
            errno = EPROTO;
            return -1;
        }
        if (read_full(client_fd, domain, dlen, HANDSHAKE_TIMEOUT_MS) != 0) {
            return -1;
        }
        domain[dlen] = '\0';
        if (read_full(client_fd, &dst_port_net, 2, HANDSHAKE_TIMEOUT_MS) != 0) {
            return -1;
        }

        if (resolve_domain_ipv4(cfg, domain, &dst_addr) != 0) {
            (void)socks5_send_reply(client_fd, REP_HOST_UNREACHABLE, NULL, htons(0));
            errno = EHOSTUNREACH;
            return -1;
        }
    } else {
        (void)socks5_send_reply(client_fd, REP_ADDRESS_TYPE_NOT_SUPPORTED, NULL, htons(0));
        errno = EAFNOSUPPORT;
        return -1;
    }

    if (dst_port_net == 0) {
        (void)socks5_send_reply(client_fd, REP_GENERAL_FAILURE, NULL, htons(0));
        errno = EINVAL;
        return -1;
    }

    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &dst_addr, dst_ip, sizeof(dst_ip));
    if (domain[0] != '\0') {
        log_msg(cfg->verbose, "INFO", "CONNECT %s:%u (domain=%s)", dst_ip, (unsigned)ntohs(dst_port_net), domain);
    } else {
        log_msg(cfg->verbose, "INFO", "CONNECT %s:%u", dst_ip, (unsigned)ntohs(dst_port_net));
    }

    int remote_fd = connect_ipv4_with_timeout(&dst_addr, dst_port_net, CONNECT_TIMEOUT_MS);
    if (remote_fd < 0) {
        uint8_t rep = errno_to_rep(errno);
        (void)socks5_send_reply(client_fd, rep, NULL, htons(0));
        return -1;
    }

    struct sockaddr_in local;
    socklen_t llen = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(remote_fd, (struct sockaddr *)&local, &llen) != 0) {
        close(remote_fd);
        (void)socks5_send_reply(client_fd, REP_GENERAL_FAILURE, NULL, htons(0));
        return -1;
    }

    if (socks5_send_reply(client_fd, REP_SUCCEEDED, &local.sin_addr, local.sin_port) != 0) {
        close(remote_fd);
        return -1;
    }

    *out_remote_fd = remote_fd;
    return 0;
}

struct relay_buf {
    uint8_t data[16384];
    size_t off;
    size_t len;
};

static inline bool buf_pending(const struct relay_buf *b)
{
    return b->off < b->len;
}

static inline void buf_reset(struct relay_buf *b)
{
    b->off = 0;
    b->len = 0;
}

static int relay_loop(int client_fd, int remote_fd)
{
    struct relay_buf c2r = {.off = 0, .len = 0};
    struct relay_buf r2c = {.off = 0, .len = 0};

    for (;;) {
        struct pollfd pfds[2];
        pfds[0].fd = client_fd;
        pfds[0].events = 0;
        pfds[0].revents = 0;
        pfds[1].fd = remote_fd;
        pfds[1].events = 0;
        pfds[1].revents = 0;

        if (!buf_pending(&c2r)) {
            pfds[0].events |= POLLIN;
        } else {
            pfds[1].events |= POLLOUT;
        }

        if (!buf_pending(&r2c)) {
            pfds[1].events |= POLLIN;
        } else {
            pfds[0].events |= POLLOUT;
        }

        int r = poll(pfds, 2, -1);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }

        if (pfds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) {
            return 0;
        }
        if (pfds[1].revents & (POLLERR | POLLNVAL | POLLHUP)) {
            return 0;
        }

        if ((pfds[0].revents & POLLIN) && !buf_pending(&c2r)) {
            ssize_t n = recv(client_fd, c2r.data, sizeof(c2r.data), 0);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    continue;
                }
                return 0;
            }
            if (n == 0) {
                return 0;
            }
            c2r.off = 0;
            c2r.len = (size_t)n;
        }
        if ((pfds[1].revents & POLLIN) && !buf_pending(&r2c)) {
            ssize_t n = recv(remote_fd, r2c.data, sizeof(r2c.data), 0);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    continue;
                }
                return 0;
            }
            if (n == 0) {
                return 0;
            }
            r2c.off = 0;
            r2c.len = (size_t)n;
        }

        if ((pfds[1].revents & POLLOUT) && buf_pending(&c2r)) {
            ssize_t n = send(remote_fd, c2r.data + c2r.off, c2r.len - c2r.off, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    return 0;
                }
            } else {
                c2r.off += (size_t)n;
                if (!buf_pending(&c2r)) {
                    buf_reset(&c2r);
                }
            }
        }
        if ((pfds[0].revents & POLLOUT) && buf_pending(&r2c)) {
            ssize_t n = send(client_fd, r2c.data + r2c.off, r2c.len - r2c.off, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    return 0;
                }
            } else {
                r2c.off += (size_t)n;
                if (!buf_pending(&r2c)) {
                    buf_reset(&r2c);
                }
            }
        }
    }
}

static void *client_thread(void *arg)
{
    struct client_ctx *ctx = (struct client_ctx *)arg;
    const struct config *cfg = &ctx->cfg;

    char cip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ctx->client_addr.sin_addr, cip, sizeof(cip));
    log_msg(cfg->verbose, "INFO", "client %s:%u connected", cip, (unsigned)ntohs(ctx->client_addr.sin_port));

    int remote_fd = -1;

    int one = 1;
    (void)setsockopt(ctx->client_fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    (void)setsockopt(ctx->client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    if (set_nonblocking(ctx->client_fd, true) != 0) {
        log_msg(cfg->verbose, "ERROR", "set_nonblocking(client): %s", strerror(errno));
        goto out;
    }

    if (socks5_authenticate(ctx->client_fd, cfg) != 0) {
        log_msg(cfg->verbose, "INFO", "auth failed: %s", strerror(errno));
        goto out;
    }

    if (socks5_handle_connect(ctx->client_fd, cfg, &remote_fd) != 0) {
        log_msg(cfg->verbose, "INFO", "request failed: %s", strerror(errno));
        goto out;
    }

    if (set_nonblocking(remote_fd, true) != 0) {
        log_msg(cfg->verbose, "ERROR", "set_nonblocking(remote): %s", strerror(errno));
        goto out;
    }

    (void)relay_loop(ctx->client_fd, remote_fd);

out:
    if (remote_fd >= 0) {
        close(remote_fd);
    }
    close(ctx->client_fd);
    free(ctx);
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [-a listen_ip] [-p port] [-u user] [-w pass] [-d dns_ip] [-t] [-v]\n"
            "  -a <ip>    listen address (default 0.0.0.0)\n"
            "  -p <port>  listen port (default 1080)\n"
            "  -u <user>  username (default user)\n"
            "  -w <pass>  password (default pass)\n"
            "  -d <ip>    custom DNS server (IPv4, default 1.1.1.1 when auto enabled)\n"
            "  -t         use TCP for custom DNS (default UDP)\n"
            "  -v         verbose logs\n",
            prog);
}

static int parse_port(const char *s, uint16_t *out_port)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    if (v < 1 || v > 65535) {
        errno = ERANGE;
        return -1;
    }
    *out_port = (uint16_t)v;
    return 0;
}

int main(int argc, char **argv)
{
    struct config cfg;
    memset(&cfg, 0, sizeof(cfg));
    inet_pton(AF_INET, "0.0.0.0", &cfg.listen_addr);
    cfg.listen_port = 1080;
    snprintf(cfg.username, sizeof(cfg.username), "%s", "user");
    snprintf(cfg.password, sizeof(cfg.password), "%s", "pass");
    cfg.verbose = false;
    cfg.use_custom_dns = false;
    inet_pton(AF_INET, "1.1.1.1", &cfg.dns_server);
    cfg.dns_tcp = false;

    int opt;
    while ((opt = getopt(argc, argv, "a:p:u:w:d:tvh")) != -1) {
        switch (opt) {
        case 'a':
            if (inet_pton(AF_INET, optarg, &cfg.listen_addr) != 1) {
                fprintf(stderr, "invalid listen ip: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 'p':
            if (parse_port(optarg, &cfg.listen_port) != 0) {
                fprintf(stderr, "invalid port: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 'u':
            snprintf(cfg.username, sizeof(cfg.username), "%s", optarg);
            break;
        case 'w':
            snprintf(cfg.password, sizeof(cfg.password), "%s", optarg);
            break;
        case 'd':
            if (inet_pton(AF_INET, optarg, &cfg.dns_server) != 1) {
                fprintf(stderr, "invalid dns ip: %s\n", optarg);
                return EXIT_FAILURE;
            }
            cfg.use_custom_dns = true;
            break;
        case 't':
            cfg.dns_tcp = true;
            cfg.use_custom_dns = true;
            break;
        case 'v':
            cfg.verbose = true;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return (opt == 'h') ? EXIT_SUCCESS : EXIT_FAILURE;
        }
    }

    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("signal(SIGPIPE)");
        return EXIT_FAILURE;
    }

    if (!cfg.use_custom_dns && !system_dns_configured()) {
        cfg.use_custom_dns = true;
        log_msg(true, "INFO", "no system DNS detected, fallback to custom DNS 1.1.1.1");
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_fd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }
    (void)set_cloexec(listen_fd);

    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr = cfg.listen_addr;
    sa.sin_port = htons(cfg.listen_port);

    if (bind(listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        perror("bind");
        close(listen_fd);
        return EXIT_FAILURE;
    }
    if (listen(listen_fd, 64) != 0) {
        perror("listen");
        close(listen_fd);
        return EXIT_FAILURE;
    }

    char lip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &cfg.listen_addr, lip, sizeof(lip));
    if (cfg.use_custom_dns) {
        char dnsip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cfg.dns_server, dnsip, sizeof(dnsip));
        log_msg(true, "INFO", "listening on %s:%u (userpass only, IPv4 CONNECT only, dns=%s/%s)", lip,
                (unsigned)cfg.listen_port, dnsip, cfg.dns_tcp ? "tcp" : "udp");
    } else {
        log_msg(true, "INFO", "listening on %s:%u (userpass only, IPv4 CONNECT only, dns=system)", lip,
                (unsigned)cfg.listen_port);
    }

    for (;;) {
        struct client_ctx *ctx = calloc(1, sizeof(*ctx));
        if (!ctx) {
            log_msg(true, "ERROR", "calloc: %s", strerror(errno));
            break;
        }

        socklen_t slen = sizeof(ctx->client_addr);
        ctx->client_fd = accept(listen_fd, (struct sockaddr *)&ctx->client_addr, &slen);
        if (ctx->client_fd < 0) {
            int err = errno;
            free(ctx);
            if (err == EINTR) {
                continue;
            }
            log_msg(true, "ERROR", "accept: %s", strerror(err));
            break;
        }
        (void)set_cloexec(ctx->client_fd);
        ctx->cfg = cfg;

        pthread_t th;
        int pr = pthread_create(&th, NULL, client_thread, ctx);
        if (pr != 0) {
            log_msg(true, "ERROR", "pthread_create: %s", strerror(pr));
            close(ctx->client_fd);
            free(ctx);
            continue;
        }
        pthread_detach(th);
    }

    close(listen_fd);
    return EXIT_SUCCESS;
}
