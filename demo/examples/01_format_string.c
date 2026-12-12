/* CWE-134: chuoi dinh dang. log_bad: that (dinh dang lay tu nguoi dung). log_ok: sai (dinh dang la hang). */
#include <stdio.h>

void log_bad(const char *user_msg) {
    fprintf(stderr, user_msg);
}

void log_ok(const char *user_msg) {
    fprintf(stderr, "%s\n", user_msg);
}

int main(int argc, char **argv) {
    if (argc > 1) { log_bad(argv[1]); log_ok(argv[1]); }
    return 0;
}
