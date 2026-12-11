#define _GNU_SOURCE
#include <erl_nif.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/memfd.h>
#include <sys/syscall.h>
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#endif

#if defined(__APPLE__)
#include <sys/ucred.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0
#endif

#define MAX_SHM_BYTES (512ULL * 1024ULL * 1024ULL)
#define SEND_FD_TIMEOUT_MS 2000

typedef struct {
    ErlNifRWLock *lock;
    int fd;
    size_t size;
    int sealed;
} ShmFdRes;

typedef struct {
    void *ptr;
    size_t size;
} MmapBinRes;

typedef struct {
    ErlNifRWLock *lock;
    int fd;
    char tmp_dir[128];
    char sock_path[160];
} SockRes;

static ErlNifResourceType *RES_SHM_FD = NULL;
static ErlNifResourceType *RES_MMAP_BIN = NULL;
static ErlNifResourceType *RES_SOCK = NULL;

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void shm_fd_close_locked(ShmFdRes *r) {
    if (r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
}

static void sock_close_locked(SockRes *r) {
    if (r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
    if (r->sock_path[0] != '\0') {
        unlink(r->sock_path);
        r->sock_path[0] = '\0';
    }
    if (r->tmp_dir[0] != '\0') {
        rmdir(r->tmp_dir);
        r->tmp_dir[0] = '\0';
    }
}

static void shm_fd_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    ShmFdRes *r = (ShmFdRes *)obj;
    if (r->lock) {
        enif_rwlock_rwlock(r->lock);
        shm_fd_close_locked(r);
        enif_rwlock_rwunlock(r->lock);
        enif_rwlock_destroy(r->lock);
        r->lock = NULL;
    } else {
        shm_fd_close_locked(r);
    }
}

static void mmap_bin_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    MmapBinRes *r = (MmapBinRes *)obj;
    if (r->ptr != NULL && r->ptr != MAP_FAILED && r->size > 0) {
        munmap(r->ptr, r->size);
        r->ptr = NULL;
    }
}

static void sock_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    SockRes *r = (SockRes *)obj;
    if (r->lock) {
        enif_rwlock_rwlock(r->lock);
        sock_close_locked(r);
        enif_rwlock_rwunlock(r->lock);
        enif_rwlock_destroy(r->lock);
        r->lock = NULL;
    } else {
        sock_close_locked(r);
    }
}

static ERL_NIF_TERM make_error_atom(ErlNifEnv *env, const char *name) {
    return enif_make_tuple2(env, enif_make_atom(env, "error"), enif_make_atom(env, name));
}

static ERL_NIF_TERM make_errno(ErlNifEnv *env, int err) {
    return enif_make_tuple2(
        env,
        enif_make_atom(env, "error"),
        enif_make_tuple2(env, enif_make_atom(env, "errno"), enif_make_int(env, err))
    );
}

static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

#if defined(__APPLE__)
static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void set_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}
#endif

static int poll_until_ready(int fd, short events, int64_t deadline_ms, short *out_revents) {
    while (1) {
        int64_t now = monotonic_ms();
        int64_t rem = deadline_ms - now;
        if (rem <= 0) return 0;
        int wait_ms = (rem > 60000) ? 60000 : (int)rem;

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;

        int rc = poll(&pfd, 1, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rc == 0) continue;
        if (out_revents) *out_revents = pfd.revents;
        return 1;
    }
}

static int read_random_hex(char *out, size_t nbytes) {
    unsigned char raw[16];
    if (nbytes > sizeof(raw)) return -1;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < nbytes) {
        ssize_t r = read(fd, raw + got, nbytes - got);
        if (r > 0) got += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else { close(fd); return -1; }
    }
    close(fd);
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2] = hex[raw[i] >> 4];
        out[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    out[nbytes * 2] = '\0';
    return 0;
}

/* Extracts all SCM_RIGHTS FDs from msg. Keeps at most the first in *out_fd,
   closes any extra FDs immediately, and increments *total_fds for every FD seen. */
static void harvest_scm_rights(struct msghdr *msg, int *out_fd, int *total_fds) {
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            if (cmsg->cmsg_len < CMSG_LEN(sizeof(int))) continue;
            size_t data_bytes = (size_t)cmsg->cmsg_len - (size_t)CMSG_LEN(0);
            size_t count = data_bytes / sizeof(int);
            unsigned char *data = CMSG_DATA(cmsg);
            for (size_t i = 0; i < count; i++) {
                int fd = -1;
                memcpy(&fd, data + i * sizeof(int), sizeof(int));
                if (fd < 0) continue;
                set_cloexec(fd);
                (*total_fds)++;
                if (*out_fd < 0) {
                    *out_fd = fd;
                } else {
                    close(fd);
                }
            }
        }
    }
}

/* shm_create_ro(binary) -> {:ok, shm_res, size, sealed_bool} | {:error, reason} */
static ERL_NIF_TERM nif_shm_create_ro(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 1) return enif_make_badarg(env);
    ErlNifBinary bin;
    if (!enif_inspect_binary(env, argv[0], &bin)) return enif_make_badarg(env);
    if (bin.size > MAX_SHM_BYTES) return make_error_atom(env, "shm_too_large");

    int ro_fd = -1;
    int sealed = 0;

#if defined(__linux__)
    int fd = (int)syscall(SYS_memfd_create, "zigris_shm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return make_errno(env, errno);

    if (bin.size > 0) {
        if (ftruncate(fd, (off_t)bin.size) != 0) {
            int e = errno;
            close(fd);
            return make_errno(env, e);
        }
        void *p = mmap(NULL, bin.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            int e = errno;
            close(fd);
            return make_errno(env, e);
        }
        memcpy(p, bin.data, bin.size);
        munmap(p, bin.size);
    }

    int seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    if (fcntl(fd, F_ADD_SEALS, seals) != 0) {
        int e = errno;
        close(fd);
        return make_errno(env, e);
    }
    ro_fd = fd;
    sealed = 1;
#elif defined(__APPLE__)
    char rand_hex[25];
    if (read_random_hex(rand_hex, 12) != 0) return make_error_atom(env, "urandom_failed");
    char shm_name[32];
    snprintf(shm_name, sizeof(shm_name), "/zr_%s", rand_hex);

    int rw_fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (rw_fd < 0) return make_errno(env, errno);
    set_cloexec(rw_fd);

    if (bin.size > 0) {
        if (ftruncate(rw_fd, (off_t)bin.size) != 0) {
            int e = errno;
            shm_unlink(shm_name);
            close(rw_fd);
            return make_errno(env, e);
        }
        void *p = mmap(NULL, bin.size, PROT_READ | PROT_WRITE, MAP_SHARED, rw_fd, 0);
        if (p == MAP_FAILED) {
            int e = errno;
            shm_unlink(shm_name);
            close(rw_fd);
            return make_errno(env, e);
        }
        memcpy(p, bin.data, bin.size);
        munmap(p, bin.size);
    }

    ro_fd = shm_open(shm_name, O_RDONLY, 0);
    int ro_err = errno;
    shm_unlink(shm_name);
    close(rw_fd);
    if (ro_fd < 0) return make_errno(env, ro_err);
    set_cloexec(ro_fd);
    sealed = 0;
#else
    return make_error_atom(env, "unsupported_os");
#endif

    ShmFdRes *res = (ShmFdRes *)enif_alloc_resource(RES_SHM_FD, sizeof(ShmFdRes));
    if (!res) {
        close(ro_fd);
        return make_error_atom(env, "enomem");
    }
    res->lock = enif_rwlock_create("zigris_shm_fd");
    if (!res->lock) {
        res->fd = -1;
        enif_release_resource(res);
        close(ro_fd);
        return make_error_atom(env, "enomem");
    }
    res->fd = ro_fd;
    res->size = bin.size;
    res->sealed = sealed;

    ERL_NIF_TERM term = enif_make_resource(env, res);
    enif_release_resource(res);

    return enif_make_tuple4(
        env,
        enif_make_atom(env, "ok"),
        term,
        enif_make_uint64(env, (uint64_t)bin.size),
        enif_make_atom(env, sealed ? "true" : "false")
    );
}

/* dmabuf_wrap_fd(fd_int) -> {:ok, shm_fd_res} */
static ERL_NIF_TERM nif_dmabuf_wrap_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 1) return enif_make_badarg(env);
    int raw_fd = -1;
    if (!enif_get_int(env, argv[0], &raw_fd) || raw_fd < 0) return enif_make_badarg(env);

    int dup_fd = fcntl(raw_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return make_errno(env, errno);

    ShmFdRes *res = (ShmFdRes *)enif_alloc_resource(RES_SHM_FD, sizeof(ShmFdRes));
    if (!res) {
        close(dup_fd);
        return make_error_atom(env, "enomem");
    }
    res->lock = enif_rwlock_create("zigris_dmabuf_fd");
    if (!res->lock) {
        res->fd = -1;
        enif_release_resource(res);
        close(dup_fd);
        return make_error_atom(env, "enomem");
    }
    res->fd = dup_fd;
    res->size = 0;
    res->sealed = 0;

    ERL_NIF_TERM term = enif_make_resource(env, res);
    enif_release_resource(res);
    return enif_make_tuple2(env, enif_make_atom(env, "ok"), term);
}

/* sideband_listen() -> {:ok, sock_res, env_spec_binary} */
static ERL_NIF_TERM nif_sideband_listen(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) return enif_make_badarg(env);

    char rand_hex[33];
    if (read_random_hex(rand_hex, 16) != 0) return make_error_atom(env, "urandom_failed");

#if defined(__linux__)
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return make_errno(env, errno);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    char env_spec[96];
    int n = snprintf(env_spec, sizeof(env_spec), "@zigris_%d_%s", (int)getpid(), rand_hex);
    if (n <= 1 || (size_t)n >= sizeof(sa.sun_path)) {
        close(fd);
        return make_error_atom(env, "name_too_long");
    }
    sa.sun_path[0] = '\0';
    memcpy(sa.sun_path + 1, env_spec + 1, (size_t)(n - 1));
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)n);

    if (bind(fd, (struct sockaddr *)&sa, slen) != 0 || listen(fd, 64) != 0) {
        int e = errno;
        close(fd);
        return make_errno(env, e);
    }

    SockRes *res = (SockRes *)enif_alloc_resource(RES_SOCK, sizeof(SockRes));
    if (!res) { close(fd); return make_error_atom(env, "enomem"); }
    memset(res, 0, sizeof(*res));
    res->fd = -1;
    res->lock = enif_rwlock_create("zigris_sock");
    if (!res->lock) {
        enif_release_resource(res);
        close(fd);
        return make_error_atom(env, "enomem");
    }
    res->fd = fd;

    ERL_NIF_TERM sock_term = enif_make_resource(env, res);
    enif_release_resource(res);

    ERL_NIF_TERM spec_bin;
    unsigned char *dst = enif_make_new_binary(env, (size_t)n, &spec_bin);
    memcpy(dst, env_spec, (size_t)n);

    return enif_make_tuple3(env, enif_make_atom(env, "ok"), sock_term, spec_bin);
#elif defined(__APPLE__)
    char dir_tmpl[128];
    snprintf(dir_tmpl, sizeof(dir_tmpl), "/tmp/zr_%d_XXXXXX", (int)getpid());
    if (!mkdtemp(dir_tmpl)) return make_errno(env, errno);
    chmod(dir_tmpl, 0700);

    char spath[160];
    snprintf(spath, sizeof(spath), "%s/s", dir_tmpl);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        int e = errno;
        rmdir(dir_tmpl);
        return make_errno(env, e);
    }
    set_cloexec(fd);
    set_nonblock(fd);
    set_nosigpipe(fd);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(spath) >= sizeof(sa.sun_path)) {
        close(fd);
        rmdir(dir_tmpl);
        return make_error_atom(env, "path_too_long");
    }
    strncpy(sa.sun_path, spath, sizeof(sa.sun_path) - 1);
    sa.sun_len = (uint8_t)(offsetof(struct sockaddr_un, sun_path) + strlen(spath) + 1);

    if (bind(fd, (struct sockaddr *)&sa, sa.sun_len) != 0 || listen(fd, 8) != 0) {
        int e = errno;
        close(fd);
        unlink(spath);
        rmdir(dir_tmpl);
        return make_errno(env, e);
    }

    SockRes *res = (SockRes *)enif_alloc_resource(RES_SOCK, sizeof(SockRes));
    if (!res) {
        close(fd);
        unlink(spath);
        rmdir(dir_tmpl);
        return make_error_atom(env, "enomem");
    }
    memset(res, 0, sizeof(*res));
    res->fd = -1;
    res->lock = enif_rwlock_create("zigris_sock");
    if (!res->lock) {
        enif_release_resource(res);
        close(fd);
        unlink(spath);
        rmdir(dir_tmpl);
        return make_error_atom(env, "enomem");
    }
    res->fd = fd;
    strncpy(res->tmp_dir, dir_tmpl, sizeof(res->tmp_dir) - 1);
    strncpy(res->sock_path, spath, sizeof(res->sock_path) - 1);

    ERL_NIF_TERM sock_term = enif_make_resource(env, res);
    enif_release_resource(res);

    size_t plen = strlen(spath);
    ERL_NIF_TERM spec_bin;
    unsigned char *dst = enif_make_new_binary(env, plen, &spec_bin);
    memcpy(dst, spath, plen);

    return enif_make_tuple3(env, enif_make_atom(env, "ok"), sock_term, spec_bin);
#else
    return make_error_atom(env, "unsupported_os");
#endif
}

static int verify_peer_creds(int cfd, int expected_pid) {
#if defined(__linux__)
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return -1;
    if (cred.uid != geteuid() || (int)cred.pid != expected_pid) return 0;
    return 1;
#elif defined(__APPLE__)
    uid_t peuid = 0;
    gid_t pegid = 0;
    pid_t ppid = -1;
    socklen_t plen = sizeof(ppid);
    if (getpeereid(cfd, &peuid, &pegid) != 0 ||
        getsockopt(cfd, SOL_LOCAL, LOCAL_PEERPID, &ppid, &plen) != 0) {
        return -1;
    }
    if (peuid != geteuid() || (int)ppid != expected_pid) return 0;
    return 1;
#else
    (void)cfd;
    (void)expected_pid;
    return -1;
#endif
}

/* sideband_accept(listen_res, expected_pid, timeout_ms) -> {:ok, conn_res} */
static ERL_NIF_TERM nif_sideband_accept(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 3) return enif_make_badarg(env);
    SockRes *lres = NULL;
    int expected_pid = -1;
    int timeout_ms = 2000;
    if (!enif_get_resource(env, argv[0], RES_SOCK, (void **)&lres)) return enif_make_badarg(env);
    if (!enif_get_int(env, argv[1], &expected_pid)) return enif_make_badarg(env);
    if (!enif_get_int(env, argv[2], &timeout_ms) || timeout_ms < 0) return enif_make_badarg(env);
    if (expected_pid <= 0) return make_error_atom(env, "invalid_expected_pid");

    int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
    int authed_fd = -1;

    enif_rwlock_rwlock(lres->lock);
    if (lres->fd < 0) {
        enif_rwlock_rwunlock(lres->lock);
        return make_error_atom(env, "closed");
    }

    int err_out = 0;
    const char *err_atom = NULL;

    while (1) {
        short revents = 0;
        int prc = poll_until_ready(lres->fd, POLLIN, deadline, &revents);
        if (prc == 0) {
            err_atom = "accept_timeout";
            break;
        }
        if (prc < 0) {
            err_out = errno;
            break;
        }
        if (revents & (POLLERR | POLLNVAL)) {
            err_atom = "listen_socket_error";
            break;
        }

#if defined(__linux__)
        int cfd = accept4(lres->fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
        int cfd = accept(lres->fd, NULL, NULL);
#endif
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            err_out = errno;
            break;
        }
#if !defined(__linux__)
        set_cloexec(cfd);
        set_nonblock(cfd);
        set_nosigpipe(cfd);
#endif

        /* Authenticate peer BEFORE tearing down the listener so an unprivileged
           local probe cannot DoS startup by connecting before our spawned worker. */
        int ok = verify_peer_creds(cfd, expected_pid);
        if (ok == 1) {
            authed_fd = cfd;
            break;
        }
        close(cfd);
        /* Reject rogue peer and keep listening until deadline expires */
    }

    /* Tear down listening socket and temp directory unconditionally once done */
    sock_close_locked(lres);
    enif_rwlock_rwunlock(lres->lock);

    if (authed_fd < 0) {
        if (err_atom) return make_error_atom(env, err_atom);
        return make_errno(env, err_out ? err_out : EIO);
    }

    SockRes *cres = (SockRes *)enif_alloc_resource(RES_SOCK, sizeof(SockRes));
    if (!cres) {
        close(authed_fd);
        return make_error_atom(env, "enomem");
    }
    memset(cres, 0, sizeof(*cres));
    cres->fd = -1;
    cres->lock = enif_rwlock_create("zigris_sock_conn");
    if (!cres->lock) {
        enif_release_resource(cres);
        close(authed_fd);
        return make_error_atom(env, "enomem");
    }
    cres->fd = authed_fd;

    ERL_NIF_TERM term = enif_make_resource(env, cres);
    enif_release_resource(cres);
    return enif_make_tuple2(env, enif_make_atom(env, "ok"), term);
}

/* sideband_send_fd(conn_res, shm_fd_res, tag_u64) -> :ok | {:error, reason} */
static ERL_NIF_TERM nif_sideband_send_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 3) return enif_make_badarg(env);
    SockRes *sres = NULL;
    ShmFdRes *fres = NULL;
    ErlNifUInt64 tag = 0;
    if (!enif_get_resource(env, argv[0], RES_SOCK, (void **)&sres)) return enif_make_badarg(env);
    if (!enif_get_resource(env, argv[1], RES_SHM_FD, (void **)&fres)) return enif_make_badarg(env);
    if (!enif_get_uint64(env, argv[2], &tag)) return enif_make_badarg(env);

    uint8_t tag_le[8];
    for (int i = 0; i < 8; i++) tag_le[i] = (uint8_t)((tag >> (i * 8)) & 0xFF);

    enif_rwlock_rlock(sres->lock);
    enif_rwlock_rlock(fres->lock);

    if (sres->fd < 0 || fres->fd < 0) {
        enif_rwlock_runlock(fres->lock);
        enif_rwlock_runlock(sres->lock);
        return make_error_atom(env, "closed");
    }

    int64_t deadline = monotonic_ms() + SEND_FD_TIMEOUT_MS;
    size_t sent = 0;
    int fd_attached = 0;
    int saved_errno = 0;
    const char *err_atom = NULL;

    while (sent < sizeof(tag_le)) {
        short revents = 0;
        int prc = poll_until_ready(sres->fd, POLLOUT, deadline, &revents);
        if (prc == 0) {
            err_atom = "send_fd_timeout";
            break;
        }
        if (prc < 0) {
            saved_errno = errno;
            break;
        }
        if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
            err_atom = "sideband_closed";
            break;
        }

        struct iovec iov = { .iov_base = tag_le + sent, .iov_len = sizeof(tag_le) - sent };
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        if (!fd_attached) {
            msg.msg_control = ctrl.buf;
            msg.msg_controllen = sizeof(ctrl.buf);
            struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
            cmsg->cmsg_level = SOL_SOCKET;
            cmsg->cmsg_type = SCM_RIGHTS;
            cmsg->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cmsg), &fres->fd, sizeof(int));
        }

        ssize_t rc = sendmsg(sres->fd, &msg, MSG_NOSIGNAL);
        if (rc > 0) {
            fd_attached = 1;
            sent += (size_t)rc;
        } else if (rc == 0) {
            err_atom = "sideband_closed";
            break;
        } else {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            saved_errno = errno;
            break;
        }
    }

    enif_rwlock_runlock(fres->lock);
    enif_rwlock_runlock(sres->lock);

    if (sent == sizeof(tag_le)) return enif_make_atom(env, "ok");
    if (err_atom) return make_error_atom(env, err_atom);
    return make_errno(env, saved_errno ? saved_errno : EIO);
}

/* sideband_recv_sealed_binary(conn_res, expected_tag, expected_len, timeout_ms) -> {:ok, binary} */
static ERL_NIF_TERM nif_sideband_recv_sealed_binary(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 4) return enif_make_badarg(env);
    SockRes *sres = NULL;
    ErlNifUInt64 expected_tag = 0;
    ErlNifUInt64 expected_len = 0;
    int timeout_ms = 2000;
    if (!enif_get_resource(env, argv[0], RES_SOCK, (void **)&sres)) return enif_make_badarg(env);
    if (!enif_get_uint64(env, argv[1], &expected_tag)) return enif_make_badarg(env);
    if (!enif_get_uint64(env, argv[2], &expected_len)) return enif_make_badarg(env);
    if (!enif_get_int(env, argv[3], &timeout_ms) || timeout_ms < 0) return enif_make_badarg(env);
    if (expected_len > MAX_SHM_BYTES) return make_error_atom(env, "shm_too_large");

    enif_rwlock_rlock(sres->lock);
    if (sres->fd < 0) {
        enif_rwlock_runlock(sres->lock);
        return make_error_atom(env, "closed");
    }

    int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
    uint8_t tag_le[8];
    size_t got_bytes = 0;
    int got_fd = -1;
    int total_fds = 0;
    int cmsg_truncated = 0;
    int saved_errno = 0;
    const char *err_atom = NULL;

    while (got_bytes < sizeof(tag_le)) {
        short revents = 0;
        int prc = poll_until_ready(sres->fd, POLLIN, deadline, &revents);
        if (prc == 0) {
            err_atom = "recv_fd_timeout";
            break;
        }
        if (prc < 0) {
            saved_errno = errno;
            break;
        }
        if ((revents & (POLLERR | POLLNVAL)) && !(revents & POLLIN)) {
            err_atom = "sideband_closed";
            break;
        }

        struct iovec iov = { .iov_base = tag_le + got_bytes, .iov_len = sizeof(tag_le) - got_bytes };
        union {
            char buf[CMSG_SPACE(sizeof(int) * 8)];
            struct cmsghdr align;
        } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);

        ssize_t rc = recvmsg(sres->fd, &msg, MSG_CMSG_CLOEXEC);
        if (rc < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            saved_errno = errno;
            break;
        }

        /* Always harvest & sanitize all SCM_RIGHTS FDs even on EOF/short read/truncation */
        if (msg.msg_flags & MSG_CTRUNC) {
            cmsg_truncated = 1;
        }
        harvest_scm_rights(&msg, &got_fd, &total_fds);

        if (rc == 0) {
            err_atom = "eof";
            break;
        }
        got_bytes += (size_t)rc;
    }

    enif_rwlock_runlock(sres->lock);

    if (err_atom != NULL || saved_errno != 0) {
        if (got_fd >= 0) close(got_fd);
        if (err_atom) return make_error_atom(env, err_atom);
        return make_errno(env, saved_errno);
    }

    if (cmsg_truncated) {
        if (got_fd >= 0) close(got_fd);
        return make_error_atom(env, "cmsg_truncated");
    }

    if (total_fds != 1 || got_fd < 0) {
        if (got_fd >= 0) close(got_fd);
        return make_error_atom(env, total_fds > 1 ? "unexpected_extra_fds" : "missing_scm_rights");
    }

    uint64_t got_tag = 0;
    for (int i = 0; i < 8; i++) got_tag |= ((uint64_t)tag_le[i]) << (i * 8);
    if (got_tag != expected_tag) {
        close(got_fd);
        return make_error_atom(env, "tag_mismatch");
    }

#if defined(__linux__)
    /* Kernel-enforced immutability & anti-SIGBUS verification before exposing to BEAM */
    int seals = fcntl(got_fd, F_GET_SEALS);
    int required = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (seals < 0 || (seals & required) != required) {
        close(got_fd);
        return make_error_atom(env, "unsealed_memfd");
    }
#else
    close(got_fd);
    return make_error_atom(env, "unsealed_platform");
#endif

    if (expected_len == 0) {
        close(got_fd);
        ERL_NIF_TERM empty_bin;
        enif_make_new_binary(env, 0, &empty_bin);
        return enif_make_tuple2(env, enif_make_atom(env, "ok"), empty_bin);
    }

    struct stat st;
    if (fstat(got_fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size < expected_len) {
        close(got_fd);
        return make_error_atom(env, "shm_size_mismatch");
    }

    /* MAP_PRIVATE with PROT_READ shares the exact same physical memfd pages zero-copy
       while working cleanly with F_SEAL_WRITE on Linux kernels <= 6.6 and >= 6.7. */
    void *ptr = mmap(NULL, (size_t)expected_len, PROT_READ, MAP_PRIVATE, got_fd, 0);
    int mmap_err = errno;
    /* Kernel retains backing inode reference via mmap VMA; close fd immediately so live
       zero-copy BEAM binaries consume 0 entries in BEAM's file descriptor table. */
    close(got_fd);

    if (ptr == MAP_FAILED) {
        return make_errno(env, mmap_err);
    }

    MmapBinRes *mres = (MmapBinRes *)enif_alloc_resource(RES_MMAP_BIN, sizeof(MmapBinRes));
    if (!mres) {
        munmap(ptr, (size_t)expected_len);
        return make_error_atom(env, "enomem");
    }
    mres->ptr = ptr;
    mres->size = (size_t)expected_len;

    ERL_NIF_TERM bin_term = enif_make_resource_binary(env, mres, ptr, (size_t)expected_len);
    enif_release_resource(mres);
    return enif_make_tuple2(env, enif_make_atom(env, "ok"), bin_term);
}

/* sideband_close(sock_res) -> :ok */
static ERL_NIF_TERM nif_sideband_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 1) return enif_make_badarg(env);
    SockRes *sres = NULL;
    if (!enif_get_resource(env, argv[0], RES_SOCK, (void **)&sres)) return enif_make_badarg(env);
    if (sres->lock) {
        enif_rwlock_rwlock(sres->lock);
        sock_close_locked(sres);
        enif_rwlock_rwunlock(sres->lock);
    }
    return enif_make_atom(env, "ok");
}

/* shm_fd_close(shm_fd_res) -> :ok */
static ERL_NIF_TERM nif_shm_fd_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 1) return enif_make_badarg(env);
    ShmFdRes *fres = NULL;
    if (!enif_get_resource(env, argv[0], RES_SHM_FD, (void **)&fres)) return enif_make_badarg(env);
    if (fres->lock) {
        enif_rwlock_rwlock(fres->lock);
        shm_fd_close_locked(fres);
        enif_rwlock_rwunlock(fres->lock);
    }
    return enif_make_atom(env, "ok");
}

static int on_load(ErlNifEnv *env, void **priv_data, ERL_NIF_TERM load_info) {
    (void)priv_data;
    (void)load_info;
    ErlNifResourceFlags flags = ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER;
    RES_SHM_FD = enif_open_resource_type(env, "zigris_shm", "shm_fd", shm_fd_dtor, flags, NULL);
    RES_MMAP_BIN = enif_open_resource_type(env, "zigris_shm", "mmap_bin", mmap_bin_dtor, flags, NULL);
    RES_SOCK = enif_open_resource_type(env, "zigris_shm", "sock", sock_dtor, flags, NULL);
    if (!RES_SHM_FD || !RES_MMAP_BIN || !RES_SOCK) return -1;
    return 0;
}

static int on_upgrade(ErlNifEnv *env, void **priv_data, void **old_priv_data, ERL_NIF_TERM load_info) {
    (void)old_priv_data;
    return on_load(env, priv_data, load_info);
}

static ErlNifFunc nif_funcs[] = {
    {"shm_create_ro", 1, nif_shm_create_ro, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"dmabuf_wrap_fd", 1, nif_dmabuf_wrap_fd, 0},
    {"sideband_listen", 0, nif_sideband_listen, 0},
    {"sideband_accept", 3, nif_sideband_accept, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"sideband_send_fd", 3, nif_sideband_send_fd, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"sideband_recv_sealed_binary", 4, nif_sideband_recv_sealed_binary, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"sideband_close", 1, nif_sideband_close, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"shm_fd_close", 1, nif_shm_fd_close, ERL_NIF_DIRTY_JOB_IO_BOUND}
};

ERL_NIF_INIT(Elixir.Zigris.ShmNif, nif_funcs, on_load, NULL, on_upgrade, NULL)
