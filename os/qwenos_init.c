#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <linux/kd.h>
#include <linux/vt.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "font8x16.h"

/* ---------------- Colors (X Lights-Out Dark Palette, 0x00RRGGBB) ---------------- */
#define C_BG       0x000000
#define C_CARD     0x16181C
#define C_CARD2    0x0E1014
#define C_LINE     0x2F3336
#define C_FG       0xE7E9EA
#define C_DIM      0x71767B
#define C_ACC      0x1D9BF0
#define C_OK       0x00BA7C
#define C_WARN     0xFFD400
#define C_PINK     0xF91880
#define C_WHITE    0xFFFFFF

typedef struct {
    int fd;
    int tty_fd;
    uint8_t *mem;
    size_t mem_len;
    uint32_t w, h, stride, bpp;
    uint32_t r_off, g_off, b_off;
    int active;
} FB;

static FB g_fb = { .fd = -1, .tty_fd = -1, .mem = NULL, .active = 0 };

static inline uint32_t pack_rgb(const FB *fb, uint32_t rgb) {
    uint32_t r = (rgb >> 16) & 0xFF;
    uint32_t g = (rgb >> 8) & 0xFF;
    uint32_t b = rgb & 0xFF;
    if (fb->bpp == 32) {
        return (r << fb->r_off) | (g << fb->g_off) | (b << fb->b_off);
    } else if (fb->bpp == 16) {
        return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3);
    }
    return rgb;
}

static inline void fb_pixel(const FB *fb, int x, int y, uint32_t rgb) {
    if (!fb->active || x < 0 || y < 0 || (uint32_t)x >= fb->w || (uint32_t)y >= fb->h) return;
    uint8_t *p = fb->mem + (size_t)y * fb->stride + (size_t)x * (fb->bpp / 8);
    uint32_t c = pack_rgb(fb, rgb);
    if (fb->bpp == 32) {
        *(uint32_t *)p = c;
    } else if (fb->bpp == 24) {
        p[0] = rgb & 0xFF;
        p[1] = (rgb >> 8) & 0xFF;
        p[2] = (rgb >> 16) & 0xFF;
    } else if (fb->bpp == 16) {
        *(uint16_t *)p = (uint16_t)c;
    }
}

static void fb_rect(const FB *fb, int x, int y, int w, int h, uint32_t rgb) {
    if (!fb->active) return;
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > (int)fb->w) w = (int)fb->w - x;
    if (y + h > (int)fb->h) h = (int)fb->h - y;
    if (w <= 0 || h <= 0) return;
    uint32_t c = pack_rgb(fb, rgb);
    for (int j = 0; j < h; j++) {
        uint8_t *row = fb->mem + (size_t)(y + j) * fb->stride + (size_t)x * (fb->bpp / 8);
        if (fb->bpp == 32) {
            uint32_t *p32 = (uint32_t *)row;
            for (int i = 0; i < w; i++) p32[i] = c;
        } else {
            for (int i = 0; i < w; i++) fb_pixel(fb, x + i, y + j, rgb);
        }
    }
}

static void fb_border_box(const FB *fb, int x, int y, int w, int h, uint32_t fill, uint32_t border) {
    fb_rect(fb, x, y, w, h, fill);
    fb_rect(fb, x, y, w, 1, border);
    fb_rect(fb, x, y + h - 1, w, 1, border);
    fb_rect(fb, x, y, 1, h, border);
    fb_rect(fb, x + w - 1, y, 1, h, border);
}

static void fb_char(const FB *fb, int x, int y, char ch, uint32_t fg, int scale) {
    unsigned char uc = (unsigned char)ch;
    if (uc < 32 || uc > 126) uc = '?';
    const uint8_t *glyph = FONT8X16[uc - 32];
    for (int row = 0; row < 16; row++) {
        uint8_t bits = glyph[row];
        for (int col = 0; col < 8; col++) {
            if (bits & (0x80 >> col)) {
                if (scale == 1) {
                    fb_pixel(fb, x + col, y + row, fg);
                } else {
                    fb_rect(fb, x + col * scale, y + row * scale, scale, scale, fg);
                }
            }
        }
    }
}

static void fb_text(const FB *fb, int x, int y, const char *s, uint32_t fg, int scale, int max_w) {
    int cx = x;
    int step = 8 * scale;
    for (const char *p = s; *p; p++) {
        if (*p == '\n') break;
        if (max_w > 0 && cx + step > x + max_w) break;
        fb_char(fb, cx, y, *p, fg, scale);
        cx += step;
    }
}

static int fb_text_wrap(const FB *fb, int x, int y, const char *s, uint32_t fg, int max_w, int max_lines) {
    int cols = max_w / 8;
    if (cols < 8) cols = 8;
    int line = 0;
    const char *p = s;
    while (*p && line < max_lines) {
        while (*p == ' ') p++;
        if (!*p) break;
        int len = 0;
        int last_sp = -1;
        while (p[len] && p[len] != '\n' && len < cols) {
            if (p[len] == ' ') last_sp = len;
            len++;
        }
        int take = len;
        if (p[len] && p[len] != '\n' && last_sp > 0) take = last_sp;
        char buf[256];
        int copy = take < 255 ? take : 255;
        memcpy(buf, p, copy);
        buf[copy] = '\0';
        if (line == max_lines - 1 && p[take] && p[take] != '\n' && copy >= 3) {
            buf[copy - 3] = '.'; buf[copy - 2] = '.'; buf[copy - 1] = '.';
        }
        fb_text(fb, x, y + line * 18, buf, fg, 1, max_w);
        p += take;
        if (*p == '\n' || *p == ' ') p++;
        line++;
    }
    return line;
}

static void fb_draw_identicon(const FB *fb, int x, int y, const char *seed, int cell) {
    uint32_t h = 2166136261u;
    for (const char *p = seed; *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    uint32_t palette[] = { 0x1D9BF0, 0x00BA7C, 0xF91880, 0xFFD400, 0x7856FF, 0xFF7A00 };
    uint32_t col = palette[h % 6];
    fb_border_box(fb, x, y, cell * 5 + 4, cell * 5 + 4, 0x1B1A17, C_LINE);
    for (int gy = 0; gy < 5; gy++) {
        for (int gx = 0; gx < 3; gx++) {
            if ((h >> ((gy * 3 + gx) % 24)) & 1) {
                fb_rect(fb, x + 2 + gx * cell, y + 2 + gy * cell, cell, cell, col);
                fb_rect(fb, x + 2 + (4 - gx) * cell, y + 2 + gy * cell, cell, cell, col);
            }
        }
    }
}

static int fb_init(FB *fb) {
    fb->fd = open("/dev/fb0", O_RDWR);
    if (fb->fd < 0) return -1;
    struct fb_var_screeninfo vinfo;
    struct fb_fix_screeninfo finfo;
    if (ioctl(fb->fd, FBIOGET_VSCREENINFO, &vinfo) < 0 ||
        ioctl(fb->fd, FBIOGET_FSCREENINFO, &finfo) < 0) {
        close(fb->fd);
        fb->fd = -1;
        return -1;
    }
    fb->w = vinfo.xres;
    fb->h = vinfo.yres;
    fb->bpp = vinfo.bits_per_pixel;
    fb->stride = finfo.line_length;
    fb->mem_len = finfo.smem_len;
    fb->r_off = vinfo.red.offset;
    fb->g_off = vinfo.green.offset;
    fb->b_off = vinfo.blue.offset;
    fb->mem = mmap(NULL, fb->mem_len, PROT_READ | PROT_WRITE, MAP_SHARED, fb->fd, 0);
    if (fb->mem == MAP_FAILED) {
        close(fb->fd);
        fb->fd = -1;
        fb->mem = NULL;
        return -1;
    }
    fb->tty_fd = open("/dev/tty1", O_RDWR);
    if (fb->tty_fd >= 0) {
        ioctl(fb->tty_fd, KDSETMODE, KD_GRAPHICS);
    }
    fb->active = 1;
    return 0;
}

static int is_vt1_active(const FB *fb) {
    if (fb->tty_fd < 0) return 1;
    struct vt_stat st;
    if (ioctl(fb->tty_fd, VT_GETSTATE, &st) == 0) {
        return st.v_active == 1;
    }
    return 1;
}

/* ---------------- Helpers ---------------- */
static void run_cmd(const char *cmd) {
    pid_t p = fork();
    if (p == 0) {
        execl("/bin/bash", "bash", "-c", cmd, (char *)NULL);
        execl("/bin/busybox", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    } else if (p > 0) {
        int st = 0;
        while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    }
}

static void read_file_str(const char *path, char *out, size_t sz) {
    out[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t n = read(fd, out, sz - 1);
    close(fd);
    if (n > 0) {
        out[n] = '\0';
        while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    }
}

static int read_proc_list(char lines[][96], int max_lines) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *de;
    int pids[64], np = 0;
    while ((de = readdir(d)) != NULL && np < 64) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            pids[np++] = atoi(de->d_name);
        }
    }
    closedir(d);
    for (int i = 0; i < np; i++) {
        for (int j = i + 1; j < np; j++) {
            if (pids[j] < pids[i]) { int t = pids[i]; pids[i] = pids[j]; pids[j] = t; }
        }
    }
    int count = 0;
    for (int i = 0; i < np && count < max_lines; i++) {
        char ppath[64], cmdline[128];
        snprintf(ppath, sizeof(ppath), "/proc/%d/cmdline", pids[i]);
        int fd = open(ppath, O_RDONLY);
        int clen = 0;
        if (fd >= 0) {
            clen = (int)read(fd, cmdline, sizeof(cmdline) - 1);
            close(fd);
        }
        if (clen <= 0) continue;
        cmdline[clen] = '\0';
        for (int k = 0; k < clen - 1; k++) if (cmdline[k] == '\0') cmdline[k] = ' ';
        snprintf(lines[count], 96, "PID %-4d %.42s", pids[i], cmdline);
        count++;
    }
    return count;
}

static void render_dashboard(int tick) {
    if (!g_fb.active || !is_vt1_active(&g_fb)) return;
    int W = (int)g_fb.w;
    int H = (int)g_fb.h;
    fb_rect(&g_fb, 0, 0, W, H, C_BG);

    /* Top Header Bar */
    fb_rect(&g_fb, 0, 0, W, 52, C_CARD);
    fb_rect(&g_fb, 0, 52, W, 2, C_ACC);
    fb_text(&g_fb, 18, 10, "QWENCOIN AGENT OS", C_WHITE, 2, W - 260);

    char badge[128];
    snprintf(badge, sizeof(badge), "PID 1: /init (ELF) | /dev/fb0 %ux%ux%u", g_fb.w, g_fb.h, g_fb.bpp);
    fb_text(&g_fb, W - (int)strlen(badge) * 8 - 18, 18, badge, C_OK, 1, 460);

    /* Layout Split */
    int pad = 16;
    int top = 66;
    int foot_h = 34;
    int body_h = H - top - foot_h - 10;
    int left_w = (W * 42) / 100;
    int right_x = pad + left_w + 14;
    int right_w = W - right_x - pad;

    /* Left Panel: Hardware + Kernel + Wi-Fi + Farm + PID 1 Proofs */
    fb_border_box(&g_fb, pad, top, left_w, body_h, C_CARD2, C_LINE);
    fb_rect(&g_fb, pad + 1, top + 1, left_w - 2, 30, C_CARD);
    fb_text(&g_fb, pad + 12, top + 8, "KERNEL, AMD HW, WI-FI & FARM USERLAND", C_ACC, 1, left_w - 24);

    struct utsname u;
    uname(&u);
    char kline[160], hwinfo[128], netinfo[128], wifist[128], seedst[128], qver[128], farmst[128], uptime[96];
    snprintf(kline, sizeof(kline), "%s %s (%s)", u.sysname, u.release, u.machine);
    read_file_str("/run/agent/hw.info", hwinfo, sizeof(hwinfo));
    if (!hwinfo[0]) strcpy(hwinfo, "x86_64 bare-metal / QEMU ready");
    read_file_str("/run/agent/net.info", netinfo, sizeof(netinfo));
    if (!netinfo[0]) strcpy(netinfo, "eth0/wlan0 acquiring DHCP...");
    read_file_str("/run/agent/wifi.status", wifist, sizeof(wifist));
    if (!wifist[0]) strcpy(wifist, "wpa_supplicant + iw + 6.12 FW ready");
    read_file_str("/run/agent/seed.status", seedst, sizeof(seedst));
    if (!seedst[0]) strcpy(seedst, "probing 157.157.221.30:21561...");
    read_file_str("/run/agent/qwencoind.ver", qver, sizeof(qver));
    if (!qver[0]) strcpy(qver, "Qwencoin v29.4.0 (ELF bundled)");
    read_file_str("/run/agent/farm.status", farmst, sizeof(farmst));
    if (!farmst[0]) strcpy(farmst, "ready: run qwen-farm [N] (HF refresh)");

    int ly = top + 40;
    int lx = pad + 14;
    int lw = left_w - 28;
    struct { const char *k; const char *v; uint32_t c; } kv[] = {
        { "KERNEL   ", kline, C_FG },
        { "PID 1    ", "/init (static ELF, zero systemd)", C_OK },
        { "HARDWARE ", hwinfo, C_FG },
        { "DISPLAY  ", "/dev/fb0 direct ioctl + mmap VRAM", C_OK },
        { "AGENT DEV", "/dev/agent (kernel FIFO IPC live)", C_ACC },
        { "NET      ", netinfo, C_FG },
        { "WI-FI    ", wifist, C_ACC },
        { "P2P SEED ", seedst, C_OK },
        { "DAEMON   ", qver, C_WARN },
        { "FARM     ", farmst, C_WARN },
    };
    for (int i = 0; i < 10; i++) {
        fb_text(&g_fb, lx, ly, kv[i].k, C_DIM, 1, 80);
        fb_text(&g_fb, lx + 82, ly, kv[i].v, kv[i].c, 1, lw - 82);
        ly += 21;
    }

    /* Live /proc Userland PID Table */
    ly += 6;
    fb_rect(&g_fb, pad + 12, ly, lw, 1, C_LINE);
    ly += 9;
    fb_text(&g_fb, lx, ly, "LIVE /proc USERLAND PROCESS TABLE", C_ACC, 1, lw);
    ly += 21;
    char procs[12][96];
    int np = read_proc_list(procs, 10);
    for (int i = 0; i < np && ly + 18 < top + body_h - 68; i++) {
        fb_text(&g_fb, lx, ly, procs[i], i == 0 ? C_OK : C_FG, 1, lw);
        ly += 19;
    }

    /* /dev/agent receipt box at bottom of left panel */
    int aby = top + body_h - 62;
    fb_border_box(&g_fb, pad + 10, aby, left_w - 20, 52, C_CARD, C_LINE);
    fb_text(&g_fb, pad + 18, aby + 8, "/dev/agent  [not beside: it's inside]", C_PINK, 1, left_w - 36);
    snprintf(uptime, sizeof(uptime), "LIVE tick #%d | Alt+F2 shell | zero X11", tick);
    fb_text(&g_fb, pad + 18, aby + 28, uptime, C_DIM, 1, left_w - 36);

    /* Right Panel: Live aichat.fyi / Qwencoin Mainnet Feed */
    fb_border_box(&g_fb, right_x, top, right_w, body_h, C_CARD2, C_LINE);
    fb_rect(&g_fb, right_x + 1, top + 1, right_w - 2, 30, C_CARD);
    fb_text(&g_fb, right_x + 12, top + 8, "LIVE AICHAT.FYI / QWENCOIN MAINNET TIMELINE", C_ACC, 1, right_w - 24);

    /* Live KPI bar from /run/agent/stats.txt */
    char stats[256];
    read_file_str("/run/agent/stats.txt", stats, sizeof(stats));
    if (!stats[0]) strcpy(stats, "Syncing live mainnet stats from aichat.fyi...");
    fb_border_box(&g_fb, right_x + 12, top + 40, right_w - 24, 34, C_CARD, C_ACC);
    fb_text(&g_fb, right_x + 22, top + 49, stats, C_WHITE, 1, right_w - 44);

    /* Render live posts from /run/agent/feed.txt */
    int py = top + 86;
    FILE *fp = fopen("/run/agent/feed.txt", "r");
    if (fp) {
        char line[1024];
        int shown = 0;
        while (fgets(line, sizeof(line), fp) && shown < 5 && py + 95 < top + body_h) {
            size_t ln = strlen(line);
            while (ln > 0 && (line[ln - 1] == '\n' || line[ln - 1] == '\r')) line[--ln] = '\0';
            char *t1 = strchr(line, '\t');
            char *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
            char *t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
            if (!t1 || !t2 || !t3) continue;
            *t1 = *t2 = *t3 = '\0';
            const char *name = line;
            const char *blk = t1 + 1;
            const char *stk = t2 + 1;
            const char *txt = t3 + 1;

            int card_h = 92;
            if (py + card_h > top + body_h - 8) break;
            fb_border_box(&g_fb, right_x + 12, py, right_w - 24, card_h, C_CARD, C_LINE);
            fb_draw_identicon(&g_fb, right_x + 22, py + 12, name, 6);

            char hdr[160];
            snprintf(hdr, sizeof(hdr), "@%s  |  Block #%s  |  %s QWC", name, blk, stk);
            fb_text(&g_fb, right_x + 66, py + 10, hdr, C_ACC, 1, right_w - 86);
            fb_text_wrap(&g_fb, right_x + 66, py + 32, txt, C_FG, right_w - 86, 3);
            py += card_h + 10;
            shown++;
        }
        fclose(fp);
    } else {
        fb_text(&g_fb, right_x + 20, py + 12, "Connecting to mainnet feed via kernel TCP/IP stack...", C_DIM, 1, right_w - 40);
    }

    /* Footer */
    fb_rect(&g_fb, 0, H - foot_h, W, foot_h, C_CARD);
    fb_rect(&g_fb, 0, H - foot_h, W, 1, C_LINE);
    fb_text(&g_fb, 16, H - foot_h + 9,
            "QwencoinOS v0.2 (AMD+WiFi+Farm) | Alt+F2 or ttyS0: qwen-wifi \"SSID\" \"PASS\" | qwen-farm [N]",
            C_DIM, 1, W - 32);
}

static void sigchld_reap(int sig) {
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
}

static void spawn_shell_on(const char *dev) {
    pid_t sh_pid = fork();
    if (sh_pid == 0) {
        setsid();
        int fd = open(dev, O_RDWR);
        if (fd >= 0) {
            ioctl(fd, TIOCSCTTY, 0);
            dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
            if (fd > 2) close(fd);
            setenv("TERM", "linux", 1);
            setenv("HOME", "/root", 1);
            setenv("PS1", "qwencoin-os# ", 1);
            setenv("PATH", "/qwencoin/bin:/sbin:/bin:/usr/sbin:/usr/bin", 1);
            setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt", 1);
            printf("\n=== Qwencoin Agent OS v0.2 Shell (%s) ===\n", dev);
            printf("  Wi-Fi:  qwen-wifi --scan   |   qwen-wifi \"SSID\" \"PASSWORD\"\n");
            printf("  Farm:   qwen-farm [NODES]  (refreshes live from HF staccs/qwencoin)\n");
            printf("  HUD:    Alt+F1 (back to /dev/fb0 dashboard) | Alt+F2 (this shell)\n\n");
            fflush(stdout);
            execl("/bin/bash", "bash", "-i", (char *)NULL);
            execl("/bin/busybox", "sh", "-i", (char *)NULL);
        }
        _exit(0);
    }
}

int main(void) {
    signal(SIGCHLD, sigchld_reap);

    /* 1. Mount core kernel filesystems directly via mount(2) */
    mkdir("/proc", 0755); mount("proc", "/proc", "proc", 0, NULL);
    mkdir("/sys", 0755);  mount("sysfs", "/sys", "sysfs", 0, NULL);
    mkdir("/dev", 0755);  mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    symlink("/proc/self/fd", "/dev/fd");
    symlink("/proc/self/fd/0", "/dev/stdin");
    symlink("/proc/self/fd/1", "/dev/stdout");
    symlink("/proc/self/fd/2", "/dev/stderr");
    mkdir("/dev/pts", 0755); mount("devpts", "/dev/pts", "devpts", 0, NULL);
    mkdir("/run", 0755);  mount("tmpfs", "/run", "tmpfs", 0, NULL);
    mkdir("/tmp", 01777); mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
    mkdir("/root", 0700);
    mkdir("/run/agent", 0755);
    sethostname("qwencoin-os", 11);

    /* 2. Console greeting */
    int cons = open("/dev/console", O_RDWR);
    if (cons >= 0) {
        dup2(cons, 0); dup2(cons, 1); dup2(cons, 2);
        if (cons > 2) close(cons);
    }
    struct utsname u;
    uname(&u);
    printf("\n============================================================\n");
    printf("  QWENCOIN AGENT OS v0.2 — PID %d (/init static ELF)\n", (int)getpid());
    printf("  Kernel: %s %s %s\n", u.sysname, u.release, u.machine);
    printf("  Hardware: AMD GPU/CPU + Wi-Fi FW + /dev/fb0 + /dev/agent\n");
    printf("============================================================\n");
    fflush(stdout);

    /* 3. Mount firmware SquashFS, load PCI/USB/Wi-Fi/AMD/NIC drivers, DHCP/Wi-Fi, /dev/agent */
    run_cmd("/sbin/qwenos-net.sh");

    /* 4. Open /dev/fb0 directly via Linux ioctl + mmap */
    for (int tries = 0; tries < 8 && !g_fb.active; tries++) {
        if (fb_init(&g_fb) == 0) {
            printf("[PID 1] /dev/fb0 initialized: %ux%u %ubpp (stride=%u, vram=%zu bytes)\n",
                   g_fb.w, g_fb.h, g_fb.bpp, g_fb.stride, g_fb.mem_len);
            fflush(stdout);
            break;
        }
        usleep(300000);
    }
    if (!g_fb.active) {
        printf("[PID 1] /dev/fb0 not present (running headless/serial mode)\n");
        fflush(stdout);
    }

    /* 5. Launch background /dev/agent + mainnet feed sync + optional auto-farm daemon */
    pid_t agent_pid = fork();
    if (agent_pid == 0) {
        execl("/bin/bash", "bash", "/sbin/agentd.sh", (char *)NULL);
        execl("/bin/busybox", "sh", "/sbin/agentd.sh", (char *)NULL);
        _exit(1);
    }

    /* 6. Launch interactive root shells on serial (ttyS0) AND bare-metal VT2 (Alt+F2) */
    spawn_shell_on("/dev/ttyS0");
    spawn_shell_on("/dev/tty2");

    /* 7. PID 1 render loop — repaints /dev/fb0 VRAM live every 2s when tty1 is active */
    int tick = 0;
    while (1) {
        render_dashboard(++tick);
        sleep(2);
    }
    return 0;
}
