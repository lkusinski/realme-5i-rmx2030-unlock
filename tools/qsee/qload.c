#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define QSEECOM_IOCTL_LOAD_APP_REQ 0xc0549707UL
#define ION_IOC_ALLOC 0xc0184900UL
#define DMA_BUF_IOCTL_SYNC 0x40086200UL
#define ION_HEAP_QSECOM 27
struct ion_allocation_data { uint64_t len; uint32_t heap_id_mask; uint32_t flags; int32_t fd; uint32_t pad; };
struct load_img_req { uint32_t mdt_len; uint32_t img_len; int32_t ifd_data_fd; char img_name[64]; uint32_t app_arch; uint32_t app_id; };
static size_t align_up(size_t v,size_t a){return (v+a-1)&~(a-1);}
int main(int argc,char**argv){
 if(argc<4){fprintf(stderr,"usage: %s <file> <name> <mdt_len>\n",argv[0]);return 2;}
 const char*fn=argv[1],*name=argv[2]; uint32_t mdt=strtoul(argv[3],0,0);
 int fd=open(fn,O_RDONLY); if(fd<0){perror("open");return 1;}
 struct stat st; fstat(fd,&st); size_t sz=st.st_size; uint8_t*img=malloc(sz); if(pread(fd,img,sz,0)!=(ssize_t)sz){perror("read");return 1;} close(fd);
 int ionfd=open("/dev/ion",O_RDONLY|O_CLOEXEC); if(ionfd<0){perror("ion");return 1;}
 struct ion_allocation_data a; memset(&a,0,sizeof(a)); a.len=align_up(sz,4096); a.heap_id_mask=1u<<ION_HEAP_QSECOM; a.fd=-1;
 if(ioctl(ionfd,ION_IOC_ALLOC,&a)<0){perror("ion alloc");return 1;} close(ionfd);
 uint8_t*map=mmap(NULL,a.len,PROT_READ|PROT_WRITE,MAP_SHARED,a.fd,0); memcpy(map,img,sz);
 uint64_t val=3; ioctl(a.fd,DMA_BUF_IOCTL_SYNC,&val);
 int qfd=open("/dev/qseecom",O_RDWR|O_CLOEXEC); if(qfd<0){perror("qseecom");return 1;}
 struct load_img_req r; memset(&r,0,sizeof(r)); r.mdt_len=mdt; r.img_len=sz; r.ifd_data_fd=a.fd; snprintf(r.img_name,64,"%s",name); r.app_arch=img[4];
 errno=0; int rc=ioctl(qfd,QSEECOM_IOCTL_LOAD_APP_REQ,&r); int e=errno;
 printf("LOAD file=%s size=%zu name=%s mdt=%u arch=%u rc=%d errno=%d(%s) app_id=%u\n",fn,sz,name,mdt,r.app_arch,rc,e,strerror(e),r.app_id);
 close(qfd); munmap(map,a.len); close(a.fd); free(img); return 0;
}
