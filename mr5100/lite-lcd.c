/* lite-lcd: sharp framebuffer status UI for MR5100 (240x320 RGB565).
 * Uses Terminus 8x16 font (font8x16.h). Parses /run/lcd-status.txt key=value. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/fb.h>
#include "font8x16.h"

static unsigned short *fb;      /* live framebuffer (mmap) */
static unsigned short *dbuf;    /* off-screen back buffer */
static int W = 240, H = 320, stride = 240;
static void px(int x,int y,unsigned short c){ if(x>=0&&x<W&&y>=0&&y<H) dbuf[y*stride+x]=c; }
static void rect(int x0,int y0,int w,int h,unsigned short c){ for(int y=y0;y<y0+h;y++) for(int x=x0;x<x0+w;x++) px(x,y,c); }
static void hline(int x0,int y,int w,unsigned short c){ rect(x0,y,w,1,c); }
static void chr(int x,int y,char ch,unsigned short c,int sc){
    const unsigned char *g=font8x16[(unsigned char)ch&0x7F];
    for(int r=0;r<16;r++) for(int b=0;b<8;b++) if(g[r]&(0x80>>b))
        for(int sy=0;sy<sc;sy++) for(int sx=0;sx<sc;sx++) px(x+b*sc+sx,y+r*sc+sy,c);
}
static int text(int x,int y,const char *s,unsigned short c,int sc){
    int cx=x; for(;*s;s++){ if(*s=='\n'){cx=x;y+=16*sc+2;continue;} chr(cx,y,*s,c,sc); cx+=8*sc; if(cx>W-8*sc){cx=x;y+=16*sc+2;} }
    return cx;
}
static int textw(const char *s,int sc){ return strlen(s)*8*sc; }

static char BAT[16]="?",CHG[24]="",SIM[16]="?",NET[16]="...",SIG[8]="0",OP[40]="",IP[40]="...",SSID[64]="...",VPN[8]="OFF",CLI[8]="0";
static void parse(void){
    FILE *f=fopen("/run/lcd-status.txt","r"); if(!f) return;
    char line[256];
    while(fgets(line,sizeof line,f)){
        line[strcspn(line,"\r\n")]=0; char *eq=strchr(line,'='); if(!eq) continue;
        *eq=0; char *k=line,*v=eq+1;
        if(!strcmp(k,"BAT")) snprintf(BAT,sizeof BAT,"%s",v);
        else if(!strcmp(k,"CHG")) snprintf(CHG,sizeof CHG,"%s",v);
        else if(!strcmp(k,"SIM")) snprintf(SIM,sizeof SIM,"%s",v);
        else if(!strcmp(k,"NET")) snprintf(NET,sizeof NET,"%s",v);
        else if(!strcmp(k,"SIG")) snprintf(SIG,sizeof SIG,"%s",v);
        else if(!strcmp(k,"OP")) snprintf(OP,sizeof OP,"%s",v);
        else if(!strcmp(k,"IP")) snprintf(IP,sizeof IP,"%s",v);
        else if(!strcmp(k,"SSID")) snprintf(SSID,sizeof SSID,"%s",v);
        else if(!strcmp(k,"VPN")) snprintf(VPN,sizeof VPN,"%s",v);
        else if(!strcmp(k,"CLI")) snprintf(CLI,sizeof CLI,"%s",v);
    }
    fclose(f);
}
static void battery(int x,int y){
    if(!strcmp(BAT,"USB")){ text(x-textw("USB",1),y+2,"USB",0x07FF,1); return; }
    int pct=atoi(BAT); if(pct<0)pct=0; if(pct>100)pct=100;
    unsigned short col = pct>50?0x07E0:(pct>20?0xFFE0:0xF800);
    rect(x,y,30,14,0xFFFF); rect(x+30,y+3,3,8,0xFFFF);
    rect(x+2,y+2,26,10,0x0000);
    rect(x+2,y+2,(26*pct)/100,10,col);
    char s[24]; snprintf(s,sizeof s,"%s%%",BAT);
    text(x-4-textw(s,1),y,s,0xFFFF,1);
}
static void sigbars(int x,int y){
    int csq=atoi(SIG); if(csq<0)csq=0; if(csq>31)csq=31;
    int bars=(csq*5+15)/31; if(csq==0||csq==99)bars=0;
    for(int i=0;i<5;i++){ int bh=5+i*4; unsigned short c=(i<bars)?0x07FF:0x4208; rect(x+i*11,y+(25-bh),7,bh,c); }
}
int main(void){
    int fd=open("/dev/fb0",O_RDWR); if(fd<0){perror("fb0");return 1;}
    struct fb_var_screeninfo vi; if(ioctl(fd,FBIOGET_VSCREENINFO,&vi)==0){W=vi.xres;H=vi.yres;}
    struct fb_fix_screeninfo fi; if(ioctl(fd,FBIOGET_FSCREENINFO,&fi)==0) stride=fi.line_length/2;
    size_t len=(size_t)stride*H*2;
    fb=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0); if(fb==MAP_FAILED){perror("mmap");return 1;}
    dbuf=malloc(len); if(!dbuf){perror("malloc");return 1;}
    unsigned short bg=0x0841,hdr=0x19E7,white=0xFFFF,gray=0x8410,cyan=0x07FF,green=0x07E0,dim=0x4208;
    FILE *nu=fopen("/sys/module/ntgr_st7789s/parameters/noupdate","w"); if(nu){fputs("0",nu);fclose(nu);}
    char lastsig[600]="";
    for(;;){
        parse();
        char sig[600];
        snprintf(sig,sizeof sig,"%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",BAT,CHG,SIM,NET,SIG,OP,IP,SSID,VPN,CLI);
        if(strcmp(sig,lastsig)==0){ sleep(2); continue; }
        strcpy(lastsig,sig);
        rect(0,0,W,H,bg);
        rect(0,0,W,26,hdr); hline(0,26,W,cyan);
        text(6,5,"MR5100",white,1);
        battery(W-40,6);
        /* network badge */
        unsigned short nc = !strcmp(NET,"5G")?cyan:(!strcmp(NET,"4G")?green:(!strcmp(NET,"No SIM")?0xF800:(!strcmp(NET,"3G")?0xFFE0:gray)));
        rect(8,34,86,44,nc); rect(11,37,80,38,bg);
        int nw=textw(NET,2); if(nw>78) nw=textw(NET,1);
        int nsc = (textw(NET,2)<=78)?2:1;
        text(8+(86-textw(NET,nsc))/2,34+(44-16*nsc)/2,NET,nc,nsc);
        if(OP[0]){ char op[18]; snprintf(op,sizeof op,"%.16s",OP); text(102,38,op,white,1); }
        text(102,56,"Signal",gray,1); sigbars(102,66);
        hline(8,86,W-16,dim);
        char ssid[28]; snprintf(ssid,sizeof ssid,"%.24s",SSID);
        int y=92; char l[128];
        snprintf(l,sizeof l,"SIM  %s",SIM); text(8,y,l,!strcmp(SIM,"No SIM")?0xF800:(!strcmp(SIM,"Ready")?green:white),1); y+=18;
        snprintf(l,sizeof l,"LAN  %s",IP); text(8,y,l,white,1); y+=18;
        snprintf(l,sizeof l,"WiFi %s",ssid); text(8,y,l,cyan,1); y+=18;
        snprintf(l,sizeof l,"VPN  %s",VPN); text(8,y,l,!strcmp(VPN,"ON")?green:gray,1); y+=18;
        snprintf(l,sizeof l,"Clients %s",CLI); text(8,y,l,white,1); y+=18;
        if(!strcmp(BAT,"USB")) snprintf(l,sizeof l,"Power: USB");
        else snprintf(l,sizeof l,"Batt %s%% %.10s",BAT,CHG);
        text(8,y,l,gray,1); y+=18;
        hline(8,y+2,W-16,dim);
        text(8,y+10,"Dashboard :8787",gray,1);
        memcpy(fb,dbuf,len);
        msync(fb,len,MS_SYNC);
        sleep(2);
    }
    return 0;
}
