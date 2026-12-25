#define _GNU_SOURCE
#include <linux/input.h>
#include <poll.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#define HOLD_MS 4000
static int64_t deadline;
static void handle(unsigned type, unsigned code, int value, int64_t now) {
    if(type==EV_SYN && code==SYN_DROPPED) deadline=0;
    if(type!=EV_KEY || code!=KEY_POWER) return;
    if(value==0) deadline=0;
    if(value==1 && !deadline) deadline=now+HOLD_MS;
}
static int due(int64_t now,int pressed) {
    if(!deadline || now<deadline) return 0;
    deadline=0;
    return pressed==1;
}
#ifdef SELFTEST
#include <assert.h>
int main(void) {
    assert(!due(10000,1));
    handle(EV_KEY,114,1,1); assert(!due(5000,1));
    handle(EV_KEY,116,1,100);handle(EV_KEY,116,0,4099);assert(!due(4100,1));
    handle(EV_KEY,116,1,100);handle(EV_KEY,116,2,3300);
    assert(!due(4099,1));assert(due(4100,1));assert(!due(8200,1));
    handle(EV_KEY,116,1,100);assert(!due(4200,0));
    handle(EV_KEY,116,1,100);assert(!due(4200,-1));
    handle(EV_KEY,116,1,100);handle(EV_SYN,SYN_DROPPED,0,200);assert(!due(4200,1));
    puts("KEY TESTS PASS");
}
#else
static int64_t ms(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) _exit(1);
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int down(int fd) {
    unsigned char keys[(KEY_MAX+8)/8]={0};
    if(ioctl(fd,EVIOCGKEY(sizeof keys),keys)<0) return -1;
    return !!(keys[KEY_POWER/8] & (1u<<(KEY_POWER%8)));
}
int main(void) {
    int fd=open("/dev/input/event0",O_RDONLY|O_NONBLOCK|O_CLOEXEC);
    if(fd<0) return 1;
    unsigned char caps[(KEY_MAX+8)/8]={0};
    if(ioctl(fd,EVIOCGBIT(EV_KEY,sizeof caps),caps)<0 ||
        !(caps[KEY_POWER/8] & (1u<<(KEY_POWER%8)))) return 1;
    int ignore=down(fd);
    if(ignore<0) return 1;
    struct pollfd p={fd,POLLIN,0};
    for(;;) {
        int64_t left=deadline-ms();
        int n=poll(&p,1,deadline?(left>0?(int)left:0):-1);
        if(n<0 && errno==EINTR) continue;
        if(n<0 || (p.revents&(POLLHUP|POLLERR|POLLNVAL))) return 1;
        if(n) {
            struct input_event ev[16];
            ssize_t len=read(fd,ev,sizeof ev);
            if(len<0 && (errno==EINTR || errno==EAGAIN)) continue;
            if(len<=0 || len%sizeof(*ev)) return 1;
            for(unsigned i=0;i<len/sizeof(*ev);i++) {
                if(ev[i].type==EV_SYN && ev[i].code==SYN_DROPPED) return 1;
                if(ignore) {
                    if(ev[i].type==EV_KEY && ev[i].code==KEY_POWER && !ev[i].value) ignore=0;
                } else handle(ev[i].type,ev[i].code,ev[i].value,ms());
            }
            continue;
        }
        int pressed=down(fd);
        if(pressed<0) return 1;
        if(due(ms(),pressed)) {
            execl("/bin/systemctl","systemctl","--no-block","poweroff",(char*)0);
            return 1;
        }
    }
}
#endif
