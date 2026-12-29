#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define QSEECOM_IOCTL_GET_QSEOS_VERSION 0xc004970aUL
#define QSEECOM_IOCTL_QUERY_APP_LOADED  0xc048970fUL
#define QSEECOM_IOCTL_LOAD_APP_REQ      0xc0549707UL
#define QSEECOM_IOCTL_SET_MEM_PARAM     0xc0189708UL
#define QSEECOM_IOCTL_SEND_CMD_REQ      0xc0209703UL
#define QSEECOM_IOCTL_SEND_MODFD_CMD    0xc0409704UL

#define ION_IOC_ALLOC 0xc0184900UL
#define DMA_BUF_IOCTL_SYNC 0x40086200UL

#define ION_HEAP_QSECOM 27
#define ION_HEAP_QSECOM_TA 27

#define INFO_LEN 4096
#define SB_REQ_SIZE 0xa000
#define INFO_OFFSET 0

struct ion_allocation_data {
    uint64_t len;
    uint32_t heap_id_mask;
    uint32_t flags;
    int32_t fd;
    uint32_t pad;
};

struct set_mem_param {
    int32_t ifd_data_fd;
    uint32_t pad;
    void *virt_sb_base;
    uint32_t sb_len;
    uint32_t pad2;
};

struct app_query {
    char name[64];
    uint32_t app_id;
    uint32_t app_arch;
};

struct load_img_req {
    uint32_t mdt_len;
    uint32_t img_len;
    int32_t ifd_data_fd;
    char img_name[64];
    uint32_t app_arch;
    uint32_t app_id;
};

struct send_cmd_req {
    void *cmd_req_buf;
    uint32_t cmd_req_len;
    uint32_t pad;
    void *resp_buf;
    uint32_t resp_len;
    uint32_t pad2;
};

struct ion_fd_info { int32_t fd; uint32_t cmd_buf_offset; };
struct send_modfd_req {
    void *cmd_req_buf;
    uint32_t cmd_req_len;
    void *resp_buf;
    uint32_t resp_len;
    struct ion_fd_info ifd_data[4];
};
_Static_assert(offsetof(struct send_modfd_req, ifd_data) == 28, "modfd ifd offset");
_Static_assert(sizeof(struct send_modfd_req) == 64, "modfd size");

struct ion_buf {
    int sfd;
    void *map;
    size_t alloc_len;
    size_t len;
};

static void die(const char *s) { perror(s); exit(1); }

static size_t align_up(size_t v, size_t a) { return (v + a - 1) & ~(a - 1); }

static int ion_open_dev(void) {
    int fd = open("/dev/ion", O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("open /dev/ion");
    return fd;
}

static int alloc_ion(struct ion_buf *b, int heap, size_t len, int do_sync) {
    memset(b, 0, sizeof(*b));
    b->sfd = -1;
    b->len = len;
    b->alloc_len = align_up(len, 4096);
    int ionfd = ion_open_dev();
    struct ion_allocation_data a;
    memset(&a, 0, sizeof(a));
    a.len = b->alloc_len;
    a.heap_id_mask = 1u << heap;
    a.flags = 0;
    a.fd = -1;
    int rc = ioctl(ionfd, ION_IOC_ALLOC, &a);
    int e = errno;
    close(ionfd);
    if (rc < 0) {
        fprintf(stderr, "ION_ALLOC heap %d len %zu: rc=%d errno=%d (%s)\n",
                heap, b->alloc_len, rc, e, strerror(e));
        return -1;
    }
    b->sfd = a.fd;
    b->map = mmap(NULL, b->alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, b->sfd, 0);
    if (b->map == MAP_FAILED) {
        fprintf(stderr, "mmap ion: %s\n", strerror(errno));
        return -1;
    }
    if (do_sync) {
        uint64_t val = 3;
        if (ioctl(b->sfd, DMA_BUF_IOCTL_SYNC, &val) < 0)
            fprintf(stderr, "DMA_BUF sync start: %s\n", strerror(errno));
    }
    return 0;
}

static void sync_end_free_ion(struct ion_buf *b, int do_sync) {
    if (b->map && b->map != MAP_FAILED) {
        if (do_sync) {
            uint64_t val = 7;
            if (ioctl(b->sfd, DMA_BUF_IOCTL_SYNC, &val) < 0)
                fprintf(stderr, "DMA_BUF sync end: %s\n", strerror(errno));
        }
        munmap(b->map, b->alloc_len);
        b->map = NULL;
    }
    if (b->sfd >= 0) { close(b->sfd); b->sfd = -1; }
}

static uint32_t rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static int load_keymaster_elf(int qfd, const char *imgpath) {
    int fd = open(imgpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", imgpath, strerror(errno)); return -1; }
    struct stat st;
    if (fstat(fd, &st) < 0) { fprintf(stderr, "fstat: %s\n", strerror(errno)); close(fd); return -1; }
    size_t imgsz = st.st_size;
    if (S_ISBLK(st.st_mode) || imgsz == 0) imgsz = 512 * 1024;
    if (imgsz > 4*1024*1024) imgsz = 4*1024*1024;
    unsigned char *img = malloc(imgsz);
    if (!img) die("malloc img");
    ssize_t n = pread(fd, img, imgsz, 0);
    int pe = errno;
    close(fd);
    if (n < 64) { fprintf(stderr, "short keymaster read n=%zd errno=%d (%s) imgsz=%zu\n", n, pe, strerror(pe), imgsz); free(img); return -1; }
    if (memcmp(img, "\x7f""ELF", 4)) { fprintf(stderr, "not ELF\n"); free(img); return -1; }
    unsigned arch = img[4];
    uint64_t phoff = rd64(img + 32);
    uint16_t phentsize = *(uint16_t *)(img + 54);
    uint16_t phnum = *(uint16_t *)(img + 56);
    fprintf(stderr, "keymaster ELF: arch=%u phoff=%llu phentsize=%u phnum=%u\n",
            arch, (unsigned long long)phoff, phentsize, phnum);
    if (phnum == 0 || phnum > 32 || phoff + (uint64_t)phentsize * phnum > (uint64_t)n) {
        fprintf(stderr, "bad phdr table\n"); free(img); return -1;
    }
    struct seg { uint64_t off, sz; } segs[32];
    size_t total = 0;
    for (int i = 0; i < phnum; i++) {
        const unsigned char *p = img + phoff + phentsize * i;
        segs[i].off = rd64(p + 8);
        segs[i].sz = rd64(p + 32);
        if (segs[i].off + segs[i].sz > (uint64_t)n) { fprintf(stderr, "seg %d out of image\n", i); free(img); return -1; }
        total += segs[i].sz;
    }
    size_t mdt_len = segs[0].sz + segs[1].sz;
    size_t load_len = total + mdt_len;
    fprintf(stderr, "mdt_len=%zu total_segs=%zu load_len=%zu\n", mdt_len, total, load_len);
    struct ion_buf b;
    if (alloc_ion(&b, ION_HEAP_QSECOM_TA, load_len, 1) < 0) { free(img); return -1; }
    unsigned char *p = b.map;
    memcpy(p, img + segs[0].off, segs[0].sz); p += segs[0].sz;
    memcpy(p, img + segs[1].off, segs[1].sz); p += segs[1].sz;
    for (int i = 0; i < phnum; i++) {
        memcpy(p, img + segs[i].off, segs[i].sz);
        p += segs[i].sz;
    }
    struct load_img_req r;
    memset(&r, 0, sizeof(r));
    r.mdt_len = (uint32_t)mdt_len;
    r.img_len = (uint32_t)load_len;
    r.ifd_data_fd = b.sfd;
    snprintf(r.img_name, sizeof(r.img_name), "keymaster");
    r.app_arch = arch;
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_LOAD_APP_REQ, &r);
    fprintf(stderr, "LOAD_APP rc=%d errno=%d app_id=%u\n", rc, errno, r.app_id);
    sync_end_free_ion(&b, 1);
    free(img);
    if (rc < 0) return -1;
    return 0;
}

static int qsee_start(int *qfd_out, struct ion_buf *sbuf, const char *imgpath) {
    int qfd = open("/dev/qseecom", O_RDWR | O_CLOEXEC);
    if (qfd < 0) { fprintf(stderr, "open /dev/qseecom: %s\n", strerror(errno)); return -1; }
    uint32_t ver = 0;
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_GET_QSEOS_VERSION, &ver);
    fprintf(stderr, "GET_QSEOS_VERSION rc=%d errno=%d ver=0x%x\n", rc, errno, ver);
    if (rc < 0) { close(qfd); return -1; }
    if (ver > 0x13) {
        struct app_query q;
        memset(&q, 0, sizeof(q));
        snprintf(q.name, sizeof(q.name), "keymaster64");
        errno = 0;
        rc = ioctl(qfd, QSEECOM_IOCTL_QUERY_APP_LOADED, &q);
        int e = errno;
        fprintf(stderr, "QUERY_APP keymaster64 rc=%d errno=%d(%s) app_id=%u arch=%u\n",
                rc, e, strerror(e), q.app_id, q.app_arch);
        if (rc == 0) {
            fprintf(stderr, "keymaster64 not loaded; trying keymaster\n");
            memset(&q, 0, sizeof(q));
            snprintf(q.name, sizeof(q.name), "keymaster");
            errno = 0;
            rc = ioctl(qfd, QSEECOM_IOCTL_QUERY_APP_LOADED, &q);
            e = errno;
            fprintf(stderr, "QUERY_APP keymaster rc=%d errno=%d(%s) app_id=%u arch=%u\n",
                    rc, e, strerror(e), q.app_id, q.app_arch);
            if (rc < 0 && e == EEXIST) {
                fprintf(stderr, "keymaster already loaded\n");
            } else {
                fprintf(stderr, "keymaster not loaded either\n");
                close(qfd); return -1;
            }
        } else if (e == EEXIST) {
            fprintf(stderr, "keymaster64 already loaded\n");
        } else {
            fprintf(stderr, "QUERY_APP unexpected error\n");
            close(qfd); return -1;
        }
    }
    uint32_t req_sb = SB_REQ_SIZE + (ver > 0x13 ? 0x80 : 0);
    if (alloc_ion(sbuf, ION_HEAP_QSECOM, req_sb, 1) < 0) { close(qfd); return -1; }
    memset(sbuf->map, 0, sbuf->len);
    struct set_mem_param smp;
    memset(&smp, 0, sizeof(smp));
    smp.ifd_data_fd = sbuf->sfd;
    smp.virt_sb_base = sbuf->map;
    smp.sb_len = req_sb;
    errno = 0;
    rc = ioctl(qfd, QSEECOM_IOCTL_SET_MEM_PARAM, &smp);
    fprintf(stderr, "SET_MEM_PARAM fd=%d sbuf=%p len=%u rc=%d errno=%d\n",
            sbuf->sfd, sbuf->map, req_sb, rc, errno);
    if (rc < 0) { sync_end_free_ion(sbuf, 1); close(qfd); return -1; }
    *qfd_out = qfd;
    return 0;
}

static int keymaster_version(int qfd, struct ion_buf *sbuf) {
    unsigned char *base = sbuf->map;
    memset(base, 0, 128);
    uint32_t *req = (uint32_t *)(base + 0);
    req[0] = 0x200;
    struct send_cmd_req sc;
    memset(&sc, 0, sizeof(sc));
    sc.cmd_req_buf = base + 0;
    sc.cmd_req_len = 4;
    sc.resp_buf = base + 64;
    sc.resp_len = 20;
    memset(base + 64, 0, 64);
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_SEND_CMD_REQ, &sc);
    int e = errno;
    uint32_t *rsp = (uint32_t *)(base + 64);
    fprintf(stderr, "GET_VERSION rc=%d errno=%d rsp: %u %u %u %u %u\n",
            rc, e, rsp[0], rsp[1], rsp[2], rsp[3], rsp[4]);
    if (rc < 0) return -1;
    if (rsp[0] != 0) return -1;
    return 0;
}

static uint32_t alloc_phys_page(unsigned char **out) {
    void *a = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a == MAP_FAILED) return 0;
    unsigned char *p = (unsigned char *)(((uintptr_t)a + 4095) & ~4095UL);
    memset(p, 0, 4096);
    mlock(p, 4096);
    int fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint64_t ent = 0;
    ssize_t n = pread(fd, &ent, 8, ((uintptr_t)p / 4096) * 8);
    close(fd);
    if (n != 8 || !(ent >> 63)) return 0;
    uint64_t pfn = ent & ((1ULL << 55) - 1);
    if (!pfn) return 0;
    *out = p;
    fprintf(stderr, "phys page=%p pfn=%llx phys=0x%llx\n", p,
            (unsigned long long)pfn, (unsigned long long)(pfn * 4096));
    return (uint32_t)(pfn * 4096);
}

static int keymaster_read(int qfd, struct ion_buf *sbuf, uint32_t phys, unsigned char *info) {
    unsigned char *base = sbuf->map;
    memset(base, 0, 1024);
    memset(info, 0, 4096);
    uint32_t *req = (uint32_t *)(base + 0);
    uint32_t *rsp = (uint32_t *)(base + 64);
    req[0] = 0x202;
    req[1] = phys;
    req[2] = 4096;
    rsp[0] = 0x11111111; rsp[1] = 0x22222222; rsp[2] = 0x7fffffff;
    struct send_cmd_req sc;
    memset(&sc, 0, sizeof(sc));
    sc.cmd_req_buf = base + 0;
    sc.cmd_req_len = 12;
    sc.resp_buf = base + 64;
    sc.resp_len = 16;
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_SEND_CMD_REQ, &sc);
    int e = errno;
    fprintf(stderr, "READ 0x202 rc=%d errno=%d rsp: %08x %08x %08x\n",
            rc, e, rsp[0], rsp[1], rsp[2]);
    fprintf(stderr, "info[0..47]:");
    for (int i = 0; i < 48; i++) fprintf(stderr, " %02x", info[i]);
    fprintf(stderr, "\ninfo magic='%.13s' flags=%u/%u\n", (char *)info,
            *(uint32_t *)(info + 0x10), *(uint32_t *)(info + 0x18));
    int out = open("/dev/qsee_read.bin", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (out >= 0) { write(out, info, 4096); close(out); chmod("/dev/qsee_read.bin", 0666); }
    return rc ? rc : (int)rsp[2];
}

static int keymaster_read_old(int qfd, struct ion_buf *sbuf, struct ion_buf *shared) {
    unsigned char *base = sbuf->map;
    memset(base, 0, 1024);
    memset(shared->map, 0, INFO_LEN);
    uint32_t *req = (uint32_t *)(base + 0);
    uint32_t *rsp = (uint32_t *)(base + 64);
    req[0] = 0x202;
    req[1] = 0;
    req[2] = INFO_LEN;
    rsp[2] = 0x7fffffff;
    struct send_modfd_req sc;
    memset(&sc, 0, sizeof(sc));
    sc.cmd_req_buf = base + 0;
    sc.cmd_req_len = 64;
    sc.resp_buf = base + 64;
    sc.resp_len = 64;
    sc.ifd_data[0].fd = shared->sfd;
    sc.ifd_data[0].cmd_buf_offset = 4;
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_SEND_MODFD_CMD, &sc);
    int e = errno;
    fprintf(stderr, "READ 0x202 rc=%d errno=%d rsp: status=%u unk=%u rsp_status=%u (0x%x)\n",
            rc, e, rsp[0], rsp[1], rsp[2], rsp[2]);
    fprintf(stderr, "info[0..47]:");
    for (int i = 0; i < 48; i++) fprintf(stderr, " %02x", ((unsigned char *)shared->map)[i]);
    fprintf(stderr, "\ninfo magic='%.13s' flags=%u/%u\n", (char *)shared->map,
            *(uint32_t *)((unsigned char *)shared->map + 0x10),
            *(uint32_t *)((unsigned char *)shared->map + 0x18));
    int out = open("/dev/qsee_read.bin", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (out >= 0) { write(out, shared->map, INFO_LEN); close(out); chmod("/dev/qsee_read.bin", 0666); }
    return rc;
}

static void physmap(void) {
    struct ion_buf b;
    if (alloc_ion(&b, ION_HEAP_QSECOM, 4096, 1) < 0) return;
    memset(b.map, 0x41, 4096);
    int fd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    printf("map=%p len=%zu sfd=%d pagemap_fd=%d errno=%d\n",
           b.map, b.alloc_len, b.sfd, fd, errno);
    if (fd >= 0) {
        for (int pg = 0; pg < 2; pg++) {
            uint64_t ent = 0;
            off_t off = (((uintptr_t)b.map) / 4096 + pg) * 8;
            ssize_t n = pread(fd, &ent, 8, off);
            printf("pg%d n=%zd ent=%016llx pfn=%llx present=%d\n", pg, n,
                   (unsigned long long)ent,
                   (unsigned long long)(ent & ((1ULL << 55) - 1)),
                   (int)(ent >> 63));
        }
        close(fd);
    }
    int sf = open("/proc/self/status", O_RDONLY);
    if (sf >= 0) {
        char buf[4096]; ssize_t n = read(sf, buf, sizeof(buf)-1);
        if (n > 0) {
            buf[n] = 0;
            char *q = strstr(buf, "CapEff:");
            if (q) { char *e = strchr(q, '\n'); if (e) *e = 0; printf("%s\n", q); }
        }
        close(sf);
    }
    sync_end_free_ion(&b, 1);
    void *a = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a != MAP_FAILED) {
        unsigned char *al = (unsigned char *)(((uintptr_t)a + 4095) & ~4095UL);
        memset(al, 0x42, 4096);
        mlock(al, 4096);
        int pfd = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
        uint64_t ent = 0;
        off_t off = ((uintptr_t)al / 4096) * 8;
        ssize_t n = pfd >= 0 ? pread(pfd, &ent, 8, off) : -1;
        printf("anon=%p aligned=%p n=%zd ent=%016llx pfn=%llx present=%d\n",
               a, al, n, (unsigned long long)ent,
               (unsigned long long)(ent & ((1ULL << 55) - 1)), (int)(ent >> 63));
        if (pfd >= 0) close(pfd);
    }
}

static void queryapps(void) {
    int qfd = open("/dev/qseecom", O_RDWR | O_CLOEXEC);
    if (qfd < 0) { perror("open /dev/qseecom"); return; }
    const char *names[] = {"keymaster64", "keymaster", "keymaster_new", "keymaster_ta"};
    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        struct app_query q;
        memset(&q, 0, sizeof(q));
        snprintf(q.name, sizeof(q.name), "%s", names[i]);
        errno = 0;
        int rc = ioctl(qfd, QSEECOM_IOCTL_QUERY_APP_LOADED, &q);
        printf("QUERY %-14s rc=%d errno=%d(%s) app_id=%u arch=%u\n",
               names[i], rc, errno, strerror(errno), q.app_id, q.app_arch);
    }
    close(qfd);
}

static void heapinfo(void) {
    int fd = open("/dev/ion", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/ion"); return; }
    struct { uint32_t cnt, r0; void *heaps; uint32_t r1, r2; } q;
    memset(&q, 0, sizeof(q));
    errno = 0;
    int rc = ioctl(fd, 0xc0184908UL, &q);
    printf("query count rc=%d errno=%d cnt=%u\n", rc, errno, q.cnt);
    if (rc < 0 || q.cnt == 0 || q.cnt > 64) { close(fd); return; }
    unsigned char *buf = calloc(q.cnt, 52);
    q.r0 = q.r1 = q.r2 = 0;
    q.heaps = buf;
    errno = 0;
    rc = ioctl(fd, 0xc0184908UL, &q);
    printf("query heaps rc=%d errno=%d cnt=%u\n", rc, errno, q.cnt);
    for (unsigned i = 0; i < q.cnt; i++) {
        unsigned char *e = buf + i * 52;
        printf("heap[%u] id=%u type=%u name='%s'\n", i,
               *(uint32_t *)(e + 36), *(uint32_t *)(e + 32), (char *)e);
    }
    free(buf);
    close(fd);
}

static void iontest(void) {
    int fd = open("/dev/ion", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/ion"); return; }
    for (int heap = 0; heap < 32; heap++) {
        for (int k = 0; k < 2; k++) {
            struct ion_allocation_data a;
            memset(&a, 0, sizeof(a));
            a.len = k ? 229376 : 4096;
            a.heap_id_mask = 1u << heap;
            a.flags = 0;
            a.fd = -1;
            errno = 0;
            int rc = ioctl(fd, ION_IOC_ALLOC, &a);
            if (rc == 0) {
                printf("heap %2d len %6llu OK fd=%d\n", heap,
                       (unsigned long long)a.len, a.fd);
                close(a.fd);
            } else if (errno != ENODEV) {
                printf("heap %2d len %6llu rc=%d errno=%d (%s)\n", heap,
                       (unsigned long long)a.len, rc, errno, strerror(errno));
            }
        }
    }
    close(fd);
}

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "read";
    const char *imgpath = argc > 2 ? argv[2] : "/dev/block/mmcblk0p21";
    if (!strcmp(cmd, "warm")) return 0;
    if (!strcmp(cmd, "iontest")) { iontest(); return 0; }
    if (!strcmp(cmd, "heapinfo")) { heapinfo(); return 0; }
    if (!strcmp(cmd, "queryapps")) { queryapps(); return 0; }
    if (!strcmp(cmd, "physmap")) { physmap(); return 0; }
    int qfd = -1;
    struct ion_buf sbuf, shared;
    memset(&sbuf, 0, sizeof(sbuf));
    memset(&shared, 0, sizeof(shared));
    if (qsee_start(&qfd, &sbuf, imgpath) < 0) {
        fprintf(stderr, "qsee_start failed\n");
        return 1;
    }
    if (keymaster_version(qfd, &sbuf) < 0) {
        fprintf(stderr, "GET_VERSION failed\n");
        return 1;
    }
    if (!strcmp(cmd, "version")) return 0;
    if (!strcmp(cmd, "write")) {
        unsigned char *info = NULL;
        uint32_t phys = alloc_phys_page(&info);
        if (!phys) { fprintf(stderr, "no phys page\n"); return 1; }
        memcpy(info, "/dev/qsee_read.bin", 0); /* placeholder */
        int fd = open("/dev/qsee_read.bin", O_RDONLY);
        if (fd < 0 || read(fd, info, 4096) != 4096) { fprintf(stderr, "no read state file\n"); return 1; }
        if (fd >= 0) close(fd);
        *(uint32_t *)(info + 0x10) = 1;
        *(uint32_t *)(info + 0x18) = 1;
        unsigned char *base = sbuf.map;
        memset(base, 0, 1024);
        uint32_t *req = (uint32_t *)(base + 0);
        uint32_t *rsp = (uint32_t *)(base + 64);
        req[0] = 0x203; req[1] = phys; req[2] = 4096;
        rsp[0] = 0x11111111; rsp[1] = 0x22222222; rsp[2] = 0x7fffffff;
        struct send_cmd_req sc;
        memset(&sc, 0, sizeof(sc));
        sc.cmd_req_buf = base; sc.cmd_req_len = 12;
        sc.resp_buf = base + 64; sc.resp_len = 16;
        errno = 0;
        int rc = ioctl(qfd, QSEECOM_IOCTL_SEND_CMD_REQ, &sc);
        fprintf(stderr, "WRITE 0x203 rc=%d errno=%d rsp: %08x %08x %08x\n",
                rc, errno, rsp[0], rsp[1], rsp[2]);
        return 0;
    }
    (void)shared;
    unsigned char *info = NULL;
    uint32_t phys = alloc_phys_page(&info);
    if (!phys) { fprintf(stderr, "no phys page\n"); return 1; }
    keymaster_read(qfd, &sbuf, phys, info);
    return 0;
}
