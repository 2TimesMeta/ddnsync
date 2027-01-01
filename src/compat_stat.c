#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>

struct ddnsync_stat {
    uint64_t ino;
    uint64_t nlink;
    uint64_t size;
    uint64_t blksize;
    uint32_t mode;
    int64_t atime_sec;
    int64_t atime_nsec;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
};

static void fill_stat(struct ddnsync_stat *out, const struct stat *st) {
    out->ino = (uint64_t)st->st_ino;
    out->nlink = (uint64_t)st->st_nlink;
    out->size = st->st_size > 0 ? (uint64_t)st->st_size : 0;
    out->blksize = st->st_blksize > 0 ? (uint64_t)st->st_blksize : 0;
    out->mode = (uint32_t)st->st_mode;
    out->atime_sec = (int64_t)st->st_atim.tv_sec;
    out->atime_nsec = (int64_t)st->st_atim.tv_nsec;
    out->mtime_sec = (int64_t)st->st_mtim.tv_sec;
    out->mtime_nsec = (int64_t)st->st_mtim.tv_nsec;
    out->ctime_sec = (int64_t)st->st_ctim.tv_sec;
    out->ctime_nsec = (int64_t)st->st_ctim.tv_nsec;
}

int ddnsync_fstat(int fd, struct ddnsync_stat *out) {
    struct stat st;
    int rc;
    do {
        rc = fstat(fd, &st);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -errno;
    fill_stat(out, &st);
    return 0;
}

int ddnsync_fstatat(int dirfd, const char *path, int follow_symlinks, struct ddnsync_stat *out) {
    struct stat st;
    int flags = follow_symlinks ? 0 : AT_SYMLINK_NOFOLLOW;
    int rc;
    do {
        rc = fstatat(dirfd, path, &st, flags);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) return -errno;
    fill_stat(out, &st);
    return 0;
}
