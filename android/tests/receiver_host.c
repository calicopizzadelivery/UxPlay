/*
 * The AirPlay protocol library on an ordinary Linux PC, for test_receiver.py.
 *
 * It starts lib/ exactly as android/uxplay_jni.c does on the box -- same
 * feature bits, same call order, PIN and open-audio settings from the command
 * line -- but the callbacks print one line each instead of calling into Java.
 * There is no renderer: a test looks at which callbacks fired and with what.
 *
 *   receiver_host [--pin] [--closed-audio] [--known PK64]... [--keyfile FILE]
 *
 * stdout, one event per line:
 *   PORT <n>             ready
 *   EV <callback> ...    a callback ran
 *   LOG <level> <text>   what the library logged
 *   STOPPED              a clean shutdown finished
 *   EXITED               something in the library called exit()
 *   SIGNALLED <n>        every thread has had a signal
 *
 * stdin: "quit" shuts down cleanly, "signal" interrupts every thread. Built
 * with AddressSanitizer, so the exit status and stderr then also say whether
 * anything leaked.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "dns_sd.h"
#include "dnssd.h"
#include "logger.h"
#include "raop.h"

static pthread_mutex_t g_out = PTHREAD_MUTEX_INITIALIZER;
static volatile bool g_quitting;

#define MAX_KNOWN 32
static char g_known[MAX_KNOWN][64];
static int g_known_count;

static void say(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    pthread_mutex_lock(&g_out);
    vprintf(fmt, ap);
    putchar('\n');
    fflush(stdout);
    pthread_mutex_unlock(&g_out);
    va_end(ap);
}

static void at_exit(void) {
    if (!g_quitting) say("EXITED");
}

/* One token per value, so a test can split on spaces. */
static const char *token(const char *s, char *buf, size_t size) {
    size_t n = 0;
    if (s == NULL || *s == '\0') return "-";
    for (; *s && n + 1 < size; s++) buf[n++] = ((unsigned char) *s <= ' ' || *s == 0x7f) ? '_' : *s;
    buf[n] = '\0';
    return buf;
}

static void cb_log(void *cls, int level, const char *msg) {
    (void) cls;
    char line[512];
    size_t n = 0;
    for (; *msg && n + 1 < sizeof(line); msg++) line[n++] = (*msg == '\n' || *msg == '\r') ? ' ' : *msg;
    line[n] = '\0';
    say("LOG %d %s", level, line);
}

static void cb_conn_init(void *cls) { (void) cls; say("EV conn_init"); }
static void cb_conn_destroy(void *cls) { (void) cls; say("EV conn_destroy"); }
static void cb_session_start(void *cls, const char *name) {
    (void) cls;
    char a[80];
    say("EV session_start %s", token(name, a, sizeof(a)));
}
static void cb_session_end(void *cls) { (void) cls; say("EV session_end"); }
static void cb_conn_reset(void *cls, int reason) { (void) cls; say("EV conn_reset %d", reason); }
static void cb_conn_feedback(void *cls) { (void) cls; }
static void cb_audio_process(void *cls, raop_ntp_t *ntp, audio_decode_struct *d) {
    (void) cls; (void) ntp;
    /* Touch every byte: the renderer does, so ASan should see it here too. */
    unsigned sum = 0;
    for (int i = 0; i < d->data_len; i++) sum += d->data[i];
    say("EV audio %d %u %u", d->data_len, d->seqnum, sum);
}
static void cb_video_process(void *cls, raop_ntp_t *ntp, video_decode_struct *d) {
    (void) cls; (void) ntp;
    unsigned sum = 0;
    for (int i = 0; i < d->data_len; i++) sum += d->data[i];
    say("EV video %d %d %u", d->data_len, d->nal_count, sum);
}
static void cb_audio_flush(void *cls) { (void) cls; say("EV audio_flush"); }
static void cb_video_flush(void *cls) { (void) cls; say("EV video_flush"); }
static void cb_video_pause(void *cls) { (void) cls; say("EV video_pause"); }
static void cb_video_resume(void *cls) { (void) cls; say("EV video_resume"); }
static void cb_video_reset(void *cls, reset_type_t type) { (void) cls; say("EV video_reset %d", (int) type); }
static double cb_client_volume(void *cls) { (void) cls; return -15.0; }
static void cb_set_volume(void *cls, float v) { (void) cls; say("EV volume %f", v); }
static void cb_audio_format(void *cls, unsigned char *ct, unsigned short *spf, bool *screen, bool *media,
                            uint64_t *format) {
    (void) cls; (void) format;
    say("EV audio_format %u %u %d %d", *ct, *spf, *screen, *media);
}
static void cb_video_size(void *cls, float *ws, float *hs, float *w, float *h) {
    (void) cls;
    say("EV video_size %.0f %.0f %.0f %.0f", *ws, *hs, *w, *h);
}
static void cb_metadata(void *cls, const void *b, int n) { (void) cls; (void) b; say("EV metadata %d", n); }
static void cb_coverart(void *cls, const void *b, int n) { (void) cls; (void) b; say("EV coverart %d", n); }
static void cb_progress(void *cls, uint32_t *s, uint32_t *c, uint32_t *e) {
    (void) cls;
    say("EV progress %u %u %u", *s, *c, *e);
}
static void cb_remote_id(void *cls, const char *d, const char *a) { (void) cls; (void) d; (void) a; }
static void cb_export_dacp(void *cls, const char *a, const char *d) { (void) cls; (void) a; (void) d; }
static void cb_client(void *cls, char *id, char *model, char *name, bool *admit) {
    (void) cls;
    char a[80], b[80], c[80];
    *admit = true;
    say("EV client %s %s %s", token(id, a, sizeof(a)), token(model, b, sizeof(b)), token(name, c, sizeof(c)));
}
static int cb_codec(void *cls, video_codec_t codec) { (void) cls; say("EV codec %d", (int) codec); return 0; }
static void cb_mirror_running(void *cls, bool on) { (void) cls; say("EV mirror_running %d", on); }
static void cb_pin(void *cls, char *pin) { (void) cls; say("EV pin %s", pin ? pin : "-"); }
static void cb_pin_rejected(void *cls, int left) { (void) cls; say("EV pin_rejected %d", left); }
static void cb_register(void *cls, const char *id, const char *pk, const char *name) {
    (void) cls;
    char a[80], c[80];
    if (pk && g_known_count < MAX_KNOWN) snprintf(g_known[g_known_count++], sizeof(g_known[0]), "%s", pk);
    say("EV register %s %s %s", token(id, a, sizeof(a)), pk ? pk : "-", token(name, c, sizeof(c)));
}
static bool cb_is_registered(void *cls, const char *pk) {
    (void) cls;
    for (int i = 0; pk && i < g_known_count; i++)
        if (!strcmp(g_known[i], pk)) return true;
    return false;
}

static int g_service_id;
static int nsd_register(const char *name, const char *type, int port, const void *txt, int len) {
    (void) txt; (void) len; (void) port;
    say("EV advertise %s %s", type, name);
    return ++g_service_id;
}
static void nsd_unregister(int id) { say("EV unadvertise %d", id); }

/* A signal to each thread in turn, as Android's own stack dumps send one. */
static void on_signal(int sig) { (void) sig; }
static void signal_threads(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    int n = 0;
    DIR *d = opendir("/proc/self/task");
    for (struct dirent *e; d && (e = readdir(d));) {
        int tid = atoi(e->d_name);
        if (tid > 0 && tid != getpid() && syscall(SYS_tgkill, getpid(), tid, SIGUSR1) == 0) n++;
    }
    if (d) closedir(d);
    say("SIGNALLED %d", n);
}

int main(int argc, char **argv) {
    bool pin = false, open_audio = true;
    const char *keyfile = "";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pin")) pin = true;
        else if (!strcmp(argv[i], "--closed-audio")) open_audio = false;
        else if (!strcmp(argv[i], "--known") && i + 1 < argc && g_known_count < MAX_KNOWN)
            snprintf(g_known[g_known_count++], sizeof(g_known[0]), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--keyfile") && i + 1 < argc) keyfile = argv[++i];
        else {
            fprintf(stderr, "receiver_host: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    atexit(at_exit);

    const char name[] = "Host test";
    const char mac[] = "02:00:00:00:00:01";
    const char hw[6] = {0x02, 0, 0, 0, 0, 0x01};
    int err = 0;
    uxplay_dnssd_set_hooks(nsd_register, nsd_unregister);
    dnssd_t *dnssd = dnssd_init(name, (int) strlen(name), hw, sizeof(hw), &err, pin ? 1 : 0);
    if (dnssd == NULL || err) return 3;
    /* the same bits as set_features() in uxplay_jni.c */
    static const signed char bits[32] = {
        0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0,
    };
    for (int i = 0; i < 32; i++) dnssd_set_airplay_features(dnssd, i, bits[i]);

    raop_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.conn_init = cb_conn_init;
    cbs.conn_destroy = cb_conn_destroy;
    cbs.session_start = cb_session_start;
    cbs.session_end = cb_session_end;
    cbs.conn_reset = cb_conn_reset;
    cbs.conn_feedback = cb_conn_feedback;
    cbs.audio_process = cb_audio_process;
    cbs.video_process = cb_video_process;
    cbs.audio_flush = cb_audio_flush;
    cbs.video_flush = cb_video_flush;
    cbs.video_pause = cb_video_pause;
    cbs.video_resume = cb_video_resume;
    cbs.video_reset = cb_video_reset;
    cbs.audio_set_client_volume = cb_client_volume;
    cbs.audio_set_volume = cb_set_volume;
    cbs.audio_get_format = cb_audio_format;
    cbs.video_report_size = cb_video_size;
    cbs.audio_set_metadata = cb_metadata;
    cbs.audio_set_coverart = cb_coverart;
    cbs.audio_set_progress = cb_progress;
    cbs.audio_remote_control_id = cb_remote_id;
    cbs.report_client_request = cb_client;
    cbs.export_dacp = cb_export_dacp;
    cbs.video_set_codec = cb_codec;
    cbs.mirror_video_running = cb_mirror_running;
    cbs.display_pin = cb_pin;
    cbs.pin_rejected = cb_pin_rejected;
    cbs.register_client = cb_register;
    cbs.check_register = cb_is_registered;

    raop_t *raop = raop_init(&cbs);
    if (raop == NULL) return 4;
    raop_set_log_callback(raop, cb_log, NULL);
    raop_set_log_level(raop, LOGGER_INFO);
    if (raop_init2(raop, 1, mac, keyfile)) return 5;
    raop_set_plist(raop, "width", 1920);
    raop_set_plist(raop, "height", 1080);
    if (pin) raop_set_plist(raop, "pin", 0);
    raop_set_plist(raop, "open_audio", open_audio ? 1 : 0);
    unsigned short tcp[3] = {0, 0, 0}, udp[3] = {0, 0, 0};
    raop_set_tcp_ports(raop, tcp);
    raop_set_udp_ports(raop, udp);
    raop_set_dnssd(raop, dnssd);
    unsigned short port = raop_get_port(raop);
    if (raop_start_httpd(raop, &port) < 0) return 6;
    raop_set_port(raop, port);
    dnssd_register_raop(dnssd, port);
    dnssd_register_airplay(dnssd, port);
    say("PORT %u", port);

    char line[128];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (!strncmp(line, "quit", 4)) break;
        if (!strncmp(line, "signal", 6)) signal_threads();
    }

    raop_stop_httpd(raop);   /* first, as the app does: it answers from what these free */
    dnssd_unregister_raop(dnssd);
    dnssd_unregister_airplay(dnssd);
    raop_destroy(raop);
    dnssd_destroy(dnssd);
    uxplay_dnssd_set_hooks(NULL, NULL);
    g_quitting = true;
    say("STOPPED");
    return 0;
}
