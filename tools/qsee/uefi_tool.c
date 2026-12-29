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
#define QSEECOM_IOCTL_SET_MEM_PARAM     0xc0189708UL
#define QSEECOM_IOCTL_SEND_CMD_REQ      0xc0209703UL

#define ION_IOC_ALLOC 0xc0184900UL
#define DMA_BUF_IOCTL_SYNC 0x40086200UL
#define ION_HEAP_QSECOM 27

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
struct send_cmd_req {
    void *cmd_req_buf;
    uint32_t cmd_req_len;
    uint32_t pad;
    void *resp_buf;
    uint32_t resp_len;
    uint32_t pad2;
};
struct ion_buf {
    int sfd;
    void *map;
    size_t alloc_len;
    size_t len;
};

static void die(const char *s) { perror(s); exit(1); }
static size_t align_up(size_t v, size_t a) { return (v + a - 1) & ~(a - 1); }

static int alloc_ion(struct ion_buf *b, int heap, size_t len, int do_sync) {
    memset(b, 0, sizeof(*b));
    b->sfd = -1;
    b->len = len;
    b->alloc_len = align_up(len, 4096);
    int ionfd = open("/dev/ion", O_RDONLY | O_CLOEXEC);
    if (ionfd < 0) die("open /dev/ion");
    struct ion_allocation_data a;
    memset(&a, 0, sizeof(a));
    a.len = b->alloc_len;
    a.heap_id_mask = 1u << heap;
    a.flags = 0;
    a.fd = -1;
    errno = 0;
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
    if (b->map == MAP_FAILED) { perror("mmap ion"); return -1; }
    if (do_sync) {
        uint64_t val = 3;
        if (ioctl(b->sfd, DMA_BUF_IOCTL_SYNC, &val) < 0)
            perror("DMA_BUF sync start");
    }
    return 0;
}

static void sync_end_free_ion(struct ion_buf *b, int do_sync) {
    if (b->map && b->map != MAP_FAILED) {
        if (do_sync) {
            uint64_t val = 7;
            if (ioctl(b->sfd, DMA_BUF_IOCTL_SYNC, &val) < 0)
                perror("DMA_BUF sync end");
        }
        munmap(b->map, b->alloc_len);
        b->map = NULL;
    }
    if (b->sfd >= 0) { close(b->sfd); b->sfd = -1; }
}

static int parse_hex(const char *s, unsigned char *out, size_t n) {
    if (strlen(s) != n * 2) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned x;
        if (sscanf(s + 2*i, "%2x", &x) != 1) return -1;
        out[i] = (unsigned char)x;
    }
    return 0;
}

static int qsee_open_uefi(int *qfd_out, struct ion_buf *sbuf) {
    int qfd = open("/dev/qseecom", O_RDWR | O_CLOEXEC);
    if (qfd < 0) { perror("open /dev/qseecom"); return -1; }
    uint32_t ver = 0;
    if (ioctl(qfd, QSEECOM_IOCTL_GET_QSEOS_VERSION, &ver) < 0) {
        perror("GET_QSEOS_VERSION"); close(qfd); return -1;
    }
    fprintf(stderr, "QSEOS version 0x%x\n", ver);
    struct app_query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.name, sizeof(q.name), "qcom.tz.uefisecapp");
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_QUERY_APP_LOADED, &q);
    int e = errno;
    fprintf(stderr, "QUERY_APP uefisecapp rc=%d errno=%d(%s) app_id=%u arch=%u\n",
            rc, e, strerror(e), q.app_id, q.app_arch);
    if (!((rc < 0 && e == EEXIST) || rc == 0)) {
        fprintf(stderr, "uefisecapp TA not available\n");
        close(qfd); return -1;
    }
    const size_t SB_SIZE = 0x20000;
    if (alloc_ion(sbuf, ION_HEAP_QSECOM, SB_SIZE, 1) < 0) { close(qfd); return -1; }
    memset(sbuf->map, 0, sbuf->len);
    struct set_mem_param smp;
    memset(&smp, 0, sizeof(smp));
    smp.ifd_data_fd = sbuf->sfd;
    smp.virt_sb_base = sbuf->map;
    smp.sb_len = SB_SIZE;
    errno = 0;
    rc = ioctl(qfd, QSEECOM_IOCTL_SET_MEM_PARAM, &smp);
    e = errno;
    fprintf(stderr, "SET_MEM_PARAM rc=%d errno=%d(%s)\n", rc, e, strerror(e));
    if (rc < 0) { sync_end_free_ion(sbuf, 1); close(qfd); return -1; }
    *qfd_out = qfd;
    return 0;
}

/* Send request at sbuf->map, response at sbuf->map + 0x10000 */
static int uefi_send(int qfd, struct ion_buf *sbuf, uint32_t req_len, uint32_t resp_len) {
    unsigned char *base = sbuf->map;
    struct send_cmd_req sc;
    memset(&sc, 0, sizeof(sc));
    sc.cmd_req_buf = base;
    sc.cmd_req_len = req_len;
    sc.resp_buf = base + 0x10000;
    sc.resp_len = resp_len;
    memset(base + 0x10000, 0, resp_len > 0x100 ? resp_len : 0x100);
    uint32_t *rsp = (uint32_t *)(base + 0x10000);
    rsp[0] = 0xdeadbeef; rsp[1] = 0x11111111;
    errno = 0;
    int rc = ioctl(qfd, QSEECOM_IOCTL_SEND_CMD_REQ, &sc);
    int e = errno;
    fprintf(stderr, "SEND_CMD rc=%d errno=%d(%s)\n", rc, e, strerror(e));
    return rc;
}

static void dump_words(const char *tag, const void *p, size_t n) {
    const uint32_t *w = p;
    printf("%s:", tag);
    for (size_t i = 0; i < n/4; i++) printf(" %08x", w[i]);
    printf("\n");
}

static void dump_hex(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02x", p[i]);
        if (i % 32 == 31) printf("\n"); else if (i % 2 == 1) printf(" ");
    }
    if (n % 32) printf("\n");
}

static int cmd_get(int qfd, struct ion_buf *sbuf, const char *name, const char *guid_hex) {
    unsigned char *base = sbuf->map;
    unsigned char *rsp = base + 0x10000;
    unsigned char guid[16];
    if (parse_hex(guid_hex, guid, 16) < 0) {
        fprintf(stderr, "bad guid hex (need 32 hex chars)\n");
        return -1;
    }
    memset(base, 0, 0x1000);
    size_t nchars = strlen(name);
    size_t name_len = (nchars + 1) * 2;
    uint32_t name_off = 0x1c;
    uint32_t guid_off = name_off + name_len;
    uint32_t total = guid_off + 16;
    uint32_t *hdr = (uint32_t *)base;
    hdr[0] = 0x8000;        /* GetVariable */
    hdr[1] = total;
    hdr[2] = name_off;
    hdr[3] = name_len;
    hdr[4] = guid_off;
    hdr[5] = 0x10;
    hdr[6] = 0x1000;        /* requested buffer size */
    for (size_t i = 0; i < nchars; i++) {
        base[name_off + 2*i] = (unsigned char)name[i];
        base[name_off + 2*i + 1] = 0;
    }
    memcpy(base + guid_off, guid, 16);
    int rc = uefi_send(qfd, sbuf, total, 0x4000);
    if (rc < 0) return -1;
    uint32_t *r = (uint32_t *)rsp;
    printf("RESP hdr: %08x %08x %08x %08x %08x %08x\n", r[0], r[1], r[2], r[3], r[4], r[5]);
    dump_words("raw words", rsp, 0x30);
    uint32_t status = r[2];
    uint32_t attr = r[3];
    uint32_t data_off = r[4];
    uint32_t data_len = r[5];
    printf("GET '%s' status=0x%08x attr=0x%08x off=0x%x len=%u\n",
           name, status, attr, data_off, data_len);
    if (status == 0 && data_len > 0 && data_off + data_len <= 0x4000) {
        printf("DATA: ");
        for (uint32_t i = 0; i < data_len; i++) {
            printf("%02x ", rsp[data_off + i]);
            if ((i & 15) == 15) printf("\n      ");
        }
        printf("\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s get <name> <guid32hex>\n", argv[0]);
        return 2;
    }
    int qfd = -1;
    struct ion_buf sbuf;
    memset(&sbuf, 0, sizeof(sbuf));
    if (qsee_open_uefi(&qfd, &sbuf) < 0) return 1;
    int rc = 1;
    if (!strcmp(argv[1], "get") && argc >= 4) {
        rc = cmd_get(qfd, &sbuf, argv[2], argv[3]);
    } else {
        fprintf(stderr, "unknown cmd\n");
    }
    sync_end_free_ion(&sbuf, 1);
    close(qfd);
    return rc ? 1 : 0;
}
