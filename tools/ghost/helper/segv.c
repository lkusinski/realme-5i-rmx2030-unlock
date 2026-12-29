#include <sys/resource.h>
int main(){struct rlimit r={1024*1024,1024*1024};setrlimit(RLIMIT_CORE,&r);*(volatile int*)0=0;return 0;}
